// Package sftpflux implements an opt-in, public-key-only SSH subsystem.
package sftpflux

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/transfer"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const globalConnections=64
var connectionBudget=make(chan struct{},globalConnections)

type Instance struct {
	id string
	p runtime.PreparedFile
	db *store.Store
	vault *store.Vault
	manager *transfer.Manager
	mu sync.Mutex
	run *serverRun
}
type serverRun struct{
	listener net.Listener
	ctx context.Context
	cancel context.CancelFunc
	done chan struct{}
	mu sync.Mutex
	conns map[net.Conn]bool
	wg sync.WaitGroup
	stopping bool
	pin store.SFTPHostPin
	config *ssh.ServerConfig
}
func New(id string,p runtime.PreparedFile,db *store.Store,v *store.Vault,m *transfer.Manager)(*Instance,error){
	if db==nil||v==nil||m==nil{return nil,storage.ErrDenied}
	return &Instance{id:id,p:p,db:db,vault:v,manager:m},nil
}
func(i *Instance) Start(ctx context.Context)error{
	i.mu.Lock();defer i.mu.Unlock()
	if i.run!=nil{return nil}
	if e:=ctx.Err();e!=nil{return e}
	rec,e:=i.db.Flux(ctx,i.id);if e!=nil{return e}
	settings,e:=flux.FileSettingsFor(rec.Definition)
	if e!=nil||!rec.Definition.Enabled||rec.Definition.Type!=flux.SFTPType||!reflect.DeepEqual(settings,i.p.Settings){return storage.ErrDenied}
	pin:=store.SFTPHostPin{FluxID:i.id,FluxRevision:rec.Revision,KeyRef:settings.HostKeyRef,KeyVersion:settings.HostKeyVersion}
	signer,pin,e:=i.vault.LoadSFTPHost(ctx,pin,time.Now());if e!=nil{return e}
	runCtx,cancel:=context.WithCancel(context.Background())
	r:=&serverRun{ctx:runCtx,cancel:cancel,done:make(chan struct{}),conns:map[net.Conn]bool{},pin:pin}
	r.config=&ssh.ServerConfig{
		MaxAuthTries:3,
		PublicKeyAuthAlgorithms:[]string{ssh.KeyAlgoED25519},
		PublicKeyCallback:func(meta ssh.ConnMetadata,key ssh.PublicKey)(*ssh.Permissions,error){
			if key.Type()!=ssh.KeyAlgoED25519{return nil,errors.New("permission denied")}
			fp:=store.SSHFingerprint(key)
			call,cancel:=context.WithTimeout(runCtx,5*time.Second);defer cancel()
			if e:=i.db.CheckSFTPKey(call,pin,meta.User(),fp,key,"",time.Now());e!=nil{return nil,errors.New("permission denied")}
			return &ssh.Permissions{Extensions:map[string]string{"fingerprint":fp}},nil
		},
	}
	r.config.AddHostKey(signer)
	l,e:=net.Listen("tcp",settings.Bind);if e!=nil{cancel();return storage.ErrUnavailable}
	r.listener=l;i.run=r
	go i.accept(r)
	return nil
}
func(i *Instance) Stop(ctx context.Context)error{
	i.mu.Lock();defer i.mu.Unlock()
	r:=i.run;if r==nil{return nil}
	r.mu.Lock();r.stopping=true;r.cancel();_ = r.listener.Close()
	for c:=range r.conns{_ = c.Close()};r.mu.Unlock()
	select{case <-r.done:i.run=nil;return nil;case <-ctx.Done(): return ctx.Err()}
}
func(i *Instance) accept(r *serverRun){
	defer close(r.done);defer r.wg.Wait()
	for{
		conn,e:=r.listener.Accept();if e!=nil{return}
		r.mu.Lock()
		if r.stopping||len(r.conns)>=min(16,i.p.Settings.MaxConcurrentTransfers){r.mu.Unlock();conn.Close();continue}
		select{case connectionBudget<-struct{}{}:default:r.mu.Unlock();conn.Close();continue}
		r.conns[conn]=true;r.wg.Add(1);r.mu.Unlock()
		go func(){
			defer r.wg.Done();defer func(){conn.Close();r.mu.Lock();delete(r.conns,conn);r.mu.Unlock();<-connectionBudget}()
			i.connection(r,conn)
		}()
	}
}
func minTime(a,b time.Time)time.Time{if a.Before(b){return a};return b}

func(i *Instance) connection(r *serverRun,raw net.Conn){
	ctx,cancel:=context.WithTimeout(r.ctx,time.Duration(i.p.Settings.MaxDurationSeconds)*time.Second);defer cancel()
	// Closing the TCP connection interrupts blocked SSH operations on stop.
	stopped:=make(chan struct{});defer close(stopped)
	go func(){select{case <-ctx.Done():raw.Close();case <-stopped:}}()
	check,cancelCheck:=context.WithTimeout(ctx,5*time.Second)
	e:=i.db.CheckSFTPHost(check,r.pin,time.Now());cancelCheck();if e!=nil{return}
	end,_:=ctx.Deadline()
	// A hard handshake deadline independent of client byte trickling.
	handshakeEnd:=minTime(end,time.Now().Add(10*time.Second))
	_ = raw.SetDeadline(handshakeEnd)
	conn,chans,requests,e:=ssh.NewServerConn(raw,r.config);if e!=nil{return}
	defer conn.Close()
	_ = raw.SetDeadline(time.Time{})
	idle:=time.Duration(i.p.Settings.IdleSeconds)*time.Second
	// The SSH transport retains raw, so run an explicit activity timer on
	// subsystem request/response packets as well as a total connection cap.
	if conn.Permissions==nil{return}
	client,fp:=conn.User(),conn.Permissions.Extensions["fingerprint"]
	check,cancelCheck=context.WithTimeout(ctx,5*time.Second)
	e=i.db.CheckSFTPKey(check,r.pin,client,fp,nil,"",time.Now());cancelCheck();if e!=nil{return}
	go ssh.DiscardRequests(requests)
	pins:=i.p.Configuration
	a:=transfer.Admission{Actor:store.FileTransferActor{FluxID:i.id,FluxRevision:r.pin.FluxRevision,ShareID:pins.ShareID,ShareRevision:pins.ShareRevision,StorageID:pins.StorageID,StorageRevision:pins.StorageRevision,ClientID:client,CredentialKind:"ssh-key",CredentialID:fp,Protocol:"sftp"},
		Authorize:func(call context.Context,op storage.FileOperation)error{
			return i.db.CheckSFTPKey(call,r.pin,client,fp,nil,op.Operation,time.Now())
		}}
	// One session channel only; no exec, shell, pty, agent or forwarding.
	_ = raw.SetReadDeadline(minTime(end,time.Now().Add(idle)))
	var channel ssh.Channel;var reqs <-chan *ssh.Request
	for incoming:=range chans{
		if incoming.ChannelType()!="session"{_ = incoming.Reject(ssh.Prohibited,"subsystem only");continue}
		channel,reqs,e=incoming.Accept();if e!=nil{return};break
	}
	if channel==nil{return}
	defer channel.Close()
	go func(){for incoming:=range chans{_ = incoming.Reject(ssh.Prohibited,"one session only")}}()
	accepted:=false
	for req:=range reqs {
		var payload struct{Name string}
		if req.Type=="subsystem"&&ssh.Unmarshal(req.Payload,&payload)==nil&&payload.Name=="sftp"{
			if req.WantReply{if req.Reply(true,nil)!=nil{return}}
			accepted=true;break
		}
		if req.WantReply{_ = req.Reply(false,nil)}
	}
	if !accepted{return}
	go ssh.DiscardRequests(reqs)
	_ = raw.SetDeadline(time.Time{})
	h:=&handlers{ctx:ctx,a:a,m:i.manager,limit:min(32,i.p.Settings.MaxConcurrentTransfers)}
	gate:=newPacketGate(ctx,channel,raw,idle,end)
	defer gate.Close()
	// The explicit one-request gate bounds pipelining and ensures SFTP
	// write offsets are processed in wire order.
	srv:=sftp.NewRequestServer(gate,sftp.Handlers{FileGet:h,FilePut:h,FileCmd:h,FileList:h})
	e=srv.Serve()
	if e!=nil&&!errors.Is(e,io.EOF){return}
}
