package updater

import (
	"context"
	"crypto/sha256"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/updatecontrol"
)

const controlInterval = 24*time.Hour

type controlBroker struct {
	mu sync.Mutex
	status updatecontrol.Status
	busy bool
	root,state,database,key string
	github GitHub
	service Systemd
}

func (b *controlBroker) saveLocked() error {
	f,e:=os.CreateTemp(b.state,".control-");if e!=nil{return e}
	defer os.Remove(f.Name())
	e=json.NewEncoder(f).Encode(b.status);if e==nil{e=f.Sync()}
	closeErr:=f.Close();if e!=nil{return e};if closeErr!=nil{return closeErr}
	if e=os.Rename(f.Name(),filepath.Join(b.state,"control.json"));e!=nil{return e}
	return syncDir(b.state)
}

func (b *controlBroker) load() error {
	b.status.Channel="stable";b.status.Automatic="disabled"
	raw,e:=readBounded(filepath.Join(b.state,"control.json"),1<<20)
	if os.IsNotExist(e){return nil};if e!=nil{return e}
	if e=json.Unmarshal(raw,&b.status);e!=nil{return e}
	if !validChannel(b.status.Channel)||!validAutomatic(b.status.Automatic){return errors.New("invalid update control settings")}
 if o:=b.status.Combined;o!=nil&&o.Finished==0{
  if validCombined(o)&&b.status.Job.Action=="install-plan"&&b.status.Job.Started==o.Started&&b.status.Job.Finished==0{
   if o.Phase=="handoff"{
    b.busy=true
    // Resume after opening the socket; supervisor health verification must
    // be able to query status while its replacement is still starting.
    return nil
   }
   if o.Phase=="core"{
    h,he:=ReadHistory(b.root,b.state)
    if he==nil&&h.Current==o.Plan.CoreVersion&&h.Pending!=nil&&h.Pending.Previous==o.Plan.CoreFrom&&h.Pending.Next==o.Plan.CoreVersion&&h.Pending.PreviousSchema==o.Plan.SourceSchema&&h.Pending.NextSchema==o.Plan.TargetSchema&&h.Pending.Phase=="committed"&&h.Pending.PlanID==o.Plan.ID{
     correctUpdater:=BuildVersion==o.Plan.UpdaterFrom
     if o.Plan.UpgradeUpdater{t,te:=readReplacement(b.state);ok,oe:=handoffOutcome(*o,t,BuildVersion);correctUpdater=te==nil&&oe==nil&&ok}
     if correctUpdater{return b.finishCombined(nil)}
    }
   }
  }
  // Never replay preparation or an interrupted writable Core activation.
  b.status.Plan=nil;b.status.Candidate=nil;b.status.Staged="";b.status.UpdaterCandidate=nil;o.Phase="interrupted";o.Error="Inspect component and Core transaction history before retrying."
  o.Finished=time.Now().Unix();b.status.Job.Phase=o.Phase;b.status.Job.Finished=o.Finished;b.status.Job.Error=o.Error
  b.status.Automatic="disabled";b.status.NextCheck=0
  return b.saveLocked()
 }
	if b.status.Job.Started!=0&&b.status.Job.Finished==0 {
		b.status.Job.Phase="interrupted";b.status.Job.Finished=time.Now().Unix();b.status.Job.Error="check transaction history before retrying"
		// Do not permit scheduled activation after an interrupted broker job.
		b.status.Automatic="disabled";b.status.NextCheck=0
		return b.saveLocked()
	}
	return nil
}

func validChannel(c string)bool{return c=="stable"||c=="development"}
func validAutomatic(a string)bool{return a=="disabled"||a=="check"||a=="install"}

func (b *controlBroker) publicKey() ([]byte,error) {
	i,e:=os.Lstat(b.key);if e!=nil{return nil,e}
	st,ok:=i.Sys().(*syscall.Stat_t)
	if !ok||st.Uid!=0||!i.Mode().IsRegular()||i.Mode().Perm()&0022!=0{return nil,errors.New("untrusted key file")}
	raw,e:=readBounded(b.key,4096);if e!=nil{return nil,e}
	block,_:=pem.Decode(raw);if block==nil{return nil,errors.New("invalid public key")}
	k,e:=x509.ParsePKIXPublicKey(block.Bytes);if e!=nil{return nil,e}
	if _,ok:=k.(ed25519.PublicKey);!ok{return nil,errors.New("invalid public key type")}
	return raw,nil
}
func summarize(t Transaction)updatecontrol.Transaction{return updatecontrol.Transaction{Previous:t.Previous,Next:t.Next,Phase:t.Phase,PreviousSchema:t.PreviousSchema,NextSchema:t.NextSchema}}

func (b *controlBroker) snapshotLocked() updatecontrol.Status {
	s:=b.status
	s.ComponentPlanProtocol=updatecontrol.ComponentPlanProtocol
 s.PlanInstallable=false
 s.SupervisorVersion=b.supervisorIdentity()
 s.UpdaterVersion=BuildVersion
	s.ReplacementProtocol=ReplacementProtocol
	if t,e:=readReplacement(b.state);e==nil&&t!=nil{x:=t.UpdaterReplacement;s.UpdaterReplacement=&x}else if e!=nil{s.UpdaterReplacement=&updatecontrol.UpdaterReplacement{Phase:"manual-recovery",Error:"Invalid replacement journal; local inspection required."}}
	if s.UpdaterCandidate!=nil&&checkUpgrade(BuildVersion,s.UpdaterCandidate.Version)!=nil{s.UpdaterCandidate=nil}
	s.UpdateProtocol=UpdateProtocol
	s.MigrationProtocol=MigrationProtocol
	_,e:=b.publicKey();s.KeyReady=e==nil
	s.History=[]updatecontrol.Transaction{}
	h,e:=ReadHistory(b.root,b.state)
	if e==nil {
		s.Current=h.Current
		if h.Pending!=nil {x:=summarize(*h.Pending);s.Transaction=&x}
		for _,t:=range h.Completed{s.History=append(s.History,summarize(t))}
	} else {s.Current="";s.Transaction=nil}
 if s.Plan!=nil&&s.Plan.CoreFrom==s.Current&&s.Plan.UpdaterFrom==BuildVersion&&s.Plan.SupervisorFrom==s.SupervisorVersion&&s.Channel=="stable"{s.PlanInstallable=installablePlan(*s.Plan)}
	return s
}
func (b *controlBroker) snapshot()updatecontrol.Status{b.mu.Lock();defer b.mu.Unlock();return b.snapshotLocked()}

func (b *controlBroker) phase(phase string)error{b.mu.Lock();defer b.mu.Unlock();b.status.Job.Phase=phase;return b.saveLocked()}

func (b *controlBroker) release(ctx context.Context, channel, version string)(Release,Manifest,Asset,*updatecontrol.Candidate,error){
	var r Release;var m Manifest;var a Asset
	var e error
	key,e:=b.publicKey();if e!=nil{return r,m,a,nil,e}
	if version==""{r,e=b.github.Channel(ctx,channel)}else{r,e=b.github.ByTag(ctx,version)}
	if e!=nil{return r,m,a,nil,e}
	if r.Draft||r.Prerelease!=(channel=="development"){return r,m,a,nil,errors.New("release channel mismatch")}
	raw,e:=b.github.Download(ctx,r,"manifest.json",1<<20);if e!=nil{return r,m,a,nil,e}
	sig,e:=b.github.Download(ctx,r,"manifest.sig",64);if e!=nil{return r,m,a,nil,e}
	m,a,e=Verify(raw,sig,key);if e!=nil{return r,m,a,nil,e}
	actual:=m.Channel;if actual==""{actual="stable"}
	if actual!=channel||m.Version!=r.Tag||strings.Contains(m.Version,"-")||(version!=""&&version!=m.Version){return r,m,a,nil,errors.New("signed release channel or version mismatch")}
	notes:=r.Body;if len(notes)>8192{notes=notes[:8192]}
	hash:=sha256.Sum256(raw)
	c:=&updatecontrol.Candidate{Version:m.Version,Schema:m.Schema,Channel:channel,Digest:hex.EncodeToString(hash[:]),Notes:notes,MigrationProtocol:m.MigrationProtocol,MinimumSourceSchema:m.MinimumSourceSchema}
	return r,m,a,c,nil
}

func (b *controlBroker) currentSchema(ctx context.Context)(int,error){
	client:=&http.Client{Timeout:3*time.Second,Transport:&http.Transport{},CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
	defer client.CloseIdleConnections()
	var ready struct{Status string `json:"status"`; Schema int `json:"database_schema"`}
	if e:=readProbe(ctx,client,b.service.address,"/internal/ready",&ready);e!=nil||ready.Status!="ok"||!validSchema(ready.Schema){return 0,errors.New("current readiness unavailable")}
	return ready.Schema,nil
}
func (b *controlBroker) apply(ctx context.Context,c updatecontrol.Candidate,install bool)error{
 return b.applyWithPlan(ctx,c,install,"")
}
func (b *controlBroker) applyWithPlan(ctx context.Context,c updatecontrol.Candidate,install bool,planID string)error{
	r,m,a,verified,e:=b.release(ctx,c.Channel,c.Version);if e!=nil{return e}
	if c.Digest!=verified.Digest{return errors.New("release changed; check again")}
	current,e:=currentVersion(b.root);if e!=nil{return e}
	if e=checkUpgrade(current,c.Version);e!=nil{return e}
	actual,e:=b.currentSchema(ctx);if e!=nil{return e}
	if e=compatible(m,actual);e!=nil{return e}
	if e=b.phase("downloading");e!=nil{return e}
	data,e:=b.github.Download(ctx,r,a.Name,a.Size);if e!=nil{return e}
	if e=b.phase("staging");e!=nil{return e}
	if e=StageVerified(b.root,m,a,data);e!=nil{return e}
	b.mu.Lock();b.status.Staged=c.Version;e=b.saveLocked();b.mu.Unlock();if e!=nil{return e}
	if !install{return nil}
	if e=b.phase("activating");e!=nil{return e}
	return activateManifestWithPlan(ctx,b.root,b.state,b.database,m,b.service,prepareMigration,planID)
}

func (b *controlBroker) perform(req updatecontrol.Request, c *updatecontrol.Candidate, scheduled bool) {
	// The web process may stop during activation; this context is independent.
	ctx,cancel:=context.WithTimeout(context.Background(),20*time.Minute);defer cancel()
	time.Sleep(750*time.Millisecond)
	var e error
	switch req.Action {
	case "check":
		e=b.phase("checking")
		if e==nil{
 var manifest Manifest
 _,manifest,_,c,e=b.release(ctx,req.Channel,"")
 if e==nil{actual,ce:=b.currentSchema(ctx);switch{case ce!=nil:c.Compatibility="unknown";case compatible(manifest,actual)!=nil:c.Compatibility="incompatible";case actual!=manifest.Schema:c.Compatibility="migration-required";default:c.Compatibility="same-schema"}}
 }
		if e==nil {
			current,ce:=currentVersion(b.root);if ce!=nil{e=ce}else if checkUpgrade(current,c.Version)!=nil{c=nil}
		}
		b.mu.Lock()
		if e==nil {b.status.Candidate=c;b.status.LastCheck=time.Now().Unix();if c==nil||b.status.Staged!=c.Version{b.status.Staged=""}}
		se:=b.saveLocked();b.mu.Unlock();if e==nil{e=se}
		if e==nil&&scheduled&&req.Automatic=="install"&&c!=nil {
			actual,ce:=b.currentSchema(ctx)
			// A scheduled installation cannot migrate a database or install preview builds.
			if ce!=nil{e=ce}else if c.Schema==actual&&c.Channel=="stable"{e=b.apply(ctx,*c,true)}
		}
	case "check-plan":
        e=b.phase("checking-plan")
        if e==nil{
         var discovered planDiscovery
         discovered,e=b.checkPlan(ctx)
         if e==nil{
          b.mu.Lock()
          b.status.Plan=&discovered.plan
          b.status.Candidate=discovered.core
          b.status.UpdaterCandidate=discovered.updater
          b.status.LastCheck=time.Now().Unix()
          if discovered.core==nil||b.status.Staged!=discovered.core.Version{b.status.Staged=""}
          e=b.saveLocked();b.mu.Unlock()
         }
        }
    case "check-updater":
        e=b.phase("checking-updater")
        if e==nil{var candidate *updatecontrol.UpdaterCandidate;candidate,e=b.checkUpdater(ctx);if e==nil{b.mu.Lock();b.status.UpdaterCandidate=candidate;e=b.saveLocked();b.mu.Unlock()}}
    case "stage","install":
		e=b.apply(ctx,*c,req.Action=="install")
	}
	b.mu.Lock();defer b.mu.Unlock()
	b.busy=false;b.status.Job.Finished=time.Now().Unix()
	if e!=nil {log.Printf("update %s failed: %v",req.Action,e);b.status.Job.Phase="failed";b.status.Job.Error="Update failed; inspect transaction status and updater journal."} else {
		b.status.Job.Phase="completed"
		if c!=nil {if current,ce:=currentVersion(b.root);ce==nil&&current==c.Version{b.status.Candidate=nil;b.status.Staged=""}}
	}
	if se:=b.saveLocked();se!=nil{log.Printf("cannot persist update outcome: %v",se);b.status.Automatic="disabled"}
}

func (b *controlBroker) request(req updatecontrol.Request,scheduled bool)(updatecontrol.Status,int){
	b.mu.Lock();defer b.mu.Unlock()
	if req.Action=="status"{if req.Version!=""||req.Channel!=""||req.Automatic!=""||req.PlanID!=""{return updatecontrol.Status{},400};return b.snapshotLocked(),200}
	if b.busy||LocalInstallPending(b.root)||b.status.Combined!=nil&&b.status.Combined.Finished==0{return updatecontrol.Status{},409}
	if e:=replacementPending(b.state);e!=nil{return updatecontrol.Status{},409}
	if scheduled&&(b.status.Automatic=="disabled"||b.status.NextCheck==0||time.Now().Unix()<b.status.NextCheck){return updatecontrol.Status{},409}
	if req.Action!="install-plan"&&req.PlanID!=""{return updatecontrol.Status{},400}
	if req.Action=="settings" {
		if req.Version!=""||!validChannel(req.Channel)||!validAutomatic(req.Automatic)||(req.Channel=="development"&&req.Automatic=="install"){return updatecontrol.Status{},400}
		old:=b.status
		if b.status.Channel!=req.Channel{b.status.Candidate=nil;b.status.Staged="";b.status.Plan=nil}
		b.status.Channel=req.Channel;b.status.Automatic=req.Automatic;b.status.NextCheck=0
		if req.Automatic!="disabled"{b.status.NextCheck=time.Now().Add(controlInterval).Unix()}
		if e:=b.saveLocked();e!=nil{b.status=old;return updatecontrol.Status{},503}
		return b.snapshotLocked(),200
	}
	if req.Action!="check"&&req.Action!="stage"&&req.Action!="install"&&req.Action!="check-updater"&&req.Action!="install-updater"&&req.Action!="check-plan"&&req.Action!="install-plan"{return updatecontrol.Status{},400}
	if !scheduled&&(req.Channel!=""||req.Automatic!=""){return updatecontrol.Status{},400}
	h,e:=ReadHistory(b.root,b.state);if e!=nil{return updatecontrol.Status{},503}
	if h.Pending!=nil&&h.Pending.Phase!="committed"&&h.Pending.Phase!="rolled-back" {return updatecontrol.Status{},409}
	if _,e=b.publicKey();e!=nil{return updatecontrol.Status{},503}
	req.Channel=b.status.Channel;req.Automatic=b.status.Automatic
	var c *updatecontrol.Candidate
 var selectedPlan *updatecontrol.ComponentPlan
 if req.Action=="check-plan"||req.Action=="install-plan"{
  if scheduled||req.Channel!="stable"{return updatecontrol.Status{},409}
  if req.Action=="install-plan"{
   p:=b.status.Plan
   if p==nil||req.Version!=p.Release||req.PlanID!=p.ID||!installablePlan(*p){return updatecontrol.Status{},409}
   copy:=*p;selectedPlan=&copy
  }else if req.Version!=""{return updatecontrol.Status{},400}
 }else if req.Action=="check"||req.Action=="check-updater" {
		if req.Version!=""{return updatecontrol.Status{},400}
	} else if req.Action=="install-updater"{
        if scheduled||b.status.UpdaterCandidate==nil||req.Version!=b.status.UpdaterCandidate.Version||checkUpgrade(BuildVersion,req.Version)!=nil{return updatecontrol.Status{},409}
    } else {
		if b.status.Candidate==nil||b.status.Candidate.Compatibility=="incompatible"||req.Version!=b.status.Candidate.Version{return updatecontrol.Status{},409}
		copy:=*b.status.Candidate;c=&copy
	}
	// Serialize approval publication with the local installer's shared lock.
 // The durable unfinished control job fences later installer attempts.
 if selectedPlan!=nil{
  lock,le:=lockUpdates(b.root);if le!=nil{return updatecontrol.Status{},409}
  defer unlockUpdates(lock)
  if LocalInstallPending(b.root)||replacementPending(b.state)!=nil{return updatecontrol.Status{},409}
  h,he:=ReadHistory(b.root,b.state);if he!=nil{return updatecontrol.Status{},503}
  if h.Current!=selectedPlan.CoreFrom||BuildVersion!=selectedPlan.UpdaterFrom||b.supervisorIdentity()!=selectedPlan.SupervisorFrom||h.Pending!=nil&&(h.Pending.Phase!="committed"&&h.Pending.Phase!="rolled-back"){return updatecontrol.Status{},409}
 }
 old:=b.status
	b.status.Job=updatecontrol.Job{Action:req.Action,Phase:"queued",Started:time.Now().Unix()}
 if req.Action=="check-plan"||req.Action=="install"||req.Action=="install-updater"||(!scheduled&&(req.Action=="check"||req.Action=="check-updater")){b.status.Plan=nil}
 if req.Action=="check-plan"{b.status.Candidate=nil;b.status.UpdaterCandidate=nil}
 if !scheduled&&req.Action=="check"{b.status.Candidate=nil}
 if req.Action=="check-updater"{b.status.UpdaterCandidate=nil}
 if selectedPlan!=nil{
  b.status.Combined=&updatecontrol.CombinedOperation{Plan:*selectedPlan,Phase:"preparing",Started:b.status.Job.Started}
  b.status.Plan=nil
  if selectedPlan.UpgradeUpdater{b.status.Automatic="disabled";b.status.NextCheck=0}
 }
	if scheduled {b.status.NextCheck=time.Now().Add(controlInterval).Unix()}
	if e=b.saveLocked();e!=nil{b.status=old;return updatecontrol.Status{},503}
	b.busy=true
    if selectedPlan!=nil{operation:=*b.status.Combined;go b.performCombined(operation)}else if req.Action=="install-updater"{candidate:=*b.status.UpdaterCandidate;go b.performUpdater(candidate)}else{go b.perform(req,c,scheduled)}
	return b.snapshotLocked(),202
}

func (b *controlBroker) handler(w http.ResponseWriter,r *http.Request) {
	if r.Method!="POST"||r.URL.Path!="/v1/control"||r.URL.RawQuery!="" {http.NotFound(w,r);return}
	d:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));d.DisallowUnknownFields()
	var req updatecontrol.Request
	if d.Decode(&req)!=nil||d.Decode(new(any))!=io.EOF {w.WriteHeader(400);return}
	s,code:=b.request(req,false)
	w.Header().Set("Content-Type","application/json");w.Header().Set("Cache-Control","no-store");w.WriteHeader(code)
	if code==200||code==202{_ = json.NewEncoder(w).Encode(s)}
}

// Restrict accepted connections to the service UID or root. Filesystem
// permissions alone are insufficient if a socket is accidentally exposed.
type credentialListener struct{*net.UnixListener; uid uint32}
func (l credentialListener) Accept()(net.Conn,error){
	for {
		c,e:=l.AcceptUnix();if e!=nil{return nil,e}
		var cred *syscall.Ucred;var ce error
		raw,re:=c.SyscallConn()
		if re==nil {re=raw.Control(func(fd uintptr){cred,ce=syscall.GetsockoptUcred(int(fd),syscall.SOL_SOCKET,syscall.SO_PEERCRED)})}
		if re==nil&&ce==nil&&cred!=nil&&(cred.Uid==l.uid||cred.Uid==0){return c,nil}
		c.Close()
	}
}

func ServeControl(ctx context.Context, root,state,database,key string,g GitHub,svc Systemd)error{
	if os.Geteuid()!=0{return errors.New("updater control requires root")}
	u,e:=user.Lookup("conflux");if e!=nil{return e}
	id,e:=strconv.ParseUint(u.Uid,10,32);if e!=nil{return e}
	gid,e:=strconv.Atoi(u.Gid);if e!=nil{return e}
	b:=&controlBroker{root:root,state:state,database:database,key:key,github:g,service:svc}
	if e=b.load();e!=nil{return e}
	path:=updatecontrol.Socket
	if info,e:=os.Lstat(path);e==nil {
		if info.Mode()&os.ModeSocket==0{return errors.New("control path is not a socket")}
		if e=os.Remove(path);e!=nil{return e}
	}else if !os.IsNotExist(e){return e}
	listener,e:=net.ListenUnix("unix",&net.UnixAddr{Name:path,Net:"unix"});if e!=nil{return e}
	defer listener.Close()
	if e=os.Chown(path,0,gid);e!=nil{return e}
	if e=os.Chmod(path,0660);e!=nil{return e}
	server:=&http.Server{Handler:http.HandlerFunc(b.handler),ReadHeaderTimeout:2*time.Second,ReadTimeout:5*time.Second,WriteTimeout:5*time.Second,IdleTimeout:5*time.Second,MaxHeaderBytes:4096}
 if b.busy&&b.status.Combined!=nil{
  operation:=*b.status.Combined
  go b.resumeCombined(operation)
 }
	go func(){
		t:=time.NewTicker(time.Minute);defer t.Stop()
		for {select{
		case <-ctx.Done():return
		case <-t.C:
			s:=b.snapshot()
			if s.Automatic!="disabled"&&s.NextCheck>0&&time.Now().Unix()>=s.NextCheck{
				_,code:=b.request(updatecontrol.Request{Action:"check"},true)
				if code!=202&&code!=409 {
 b.mu.Lock();if b.status.Automatic!="disabled"{b.status.NextCheck=time.Now().Add(controlInterval).Unix();_ = b.saveLocked()};b.mu.Unlock()
 log.Printf("scheduled update check unavailable (%d)",code)
 }
			}
		}}
	}()
	go func(){<-ctx.Done();cancel,c:=context.WithTimeout(context.Background(),5*time.Second);defer c();_ = server.Shutdown(cancel)}()
	e=server.Serve(credentialListener{listener,uint32(id)})
	if errors.Is(e,http.ErrServerClosed){return nil}
	return fmt.Errorf("update control: %w",e)
}

func (b *controlBroker) updaterRelease(ctx context.Context,tag string)(Release,Manifest,Asset,[]byte,[]byte,error){
 var r Release;var m Manifest;var a Asset
 key,e:=b.publicKey();if e!=nil{return r,m,a,nil,nil,e}
 if tag==""{r,e=b.github.Channel(ctx,"stable")}else{r,e=b.github.ByTag(ctx,tag)}
 if e!=nil{return r,m,a,nil,nil,e}
 if r.Draft||r.Prerelease{return r,m,a,nil,nil,errors.New("stable updater release required")}
 raw,e:=b.github.Download(ctx,r,"manifest.json",1<<20);if e!=nil{return r,m,a,nil,nil,e}
 sig,e:=b.github.Download(ctx,r,"manifest.sig",64);if e!=nil{return r,m,a,nil,nil,e}
 m,a,e=VerifyUpdater(raw,sig,key);if e!=nil{return r,m,a,nil,nil,e}
 if r.Tag!=m.Version||(tag!=""&&tag!=m.Version){return r,m,a,nil,nil,errors.New("signed updater release tag mismatch")}
 return r,m,a,raw,sig,nil
}
func(b *controlBroker)checkUpdater(ctx context.Context)(*updatecontrol.UpdaterCandidate,error){
 _,m,_,raw,_,e:=b.updaterRelease(ctx,"");if e!=nil{return nil,e}
 if e=checkUpgrade(BuildVersion,m.Updater.Version);e!=nil{return nil,nil}
 return &updatecontrol.UpdaterCandidate{Version:m.Updater.Version,Release:m.Version,Digest:hashBytes(raw)},nil
}
func(b *controlBroker)performUpdater(c updatecontrol.UpdaterCandidate){
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Minute);defer cancel()
 time.Sleep(750*time.Millisecond)
 e:=b.phase("downloading-updater")
 if e==nil{
  var r Release;var m Manifest;var a Asset;var raw,sig,data,key []byte
  r,m,a,raw,sig,e=b.updaterRelease(ctx,c.Release)
  if e==nil&&(m.Updater.Version!=c.Version||hashBytes(raw)!=c.Digest){e=errors.New("updater release changed; check again")}
  if e==nil{data,e=b.github.Download(ctx,r,a.Name,a.Size)}
  if e==nil{key,e=b.publicKey()}
  if e==nil{e=QueueUpdater(b.root,b.state,raw,sig,key,data)}
 }
 // Persist the handoff before the supervisor can stop this process.
 b.mu.Lock()
 b.busy=false;b.status.Job.Finished=time.Now().Unix()
 if e==nil{b.status.Job.Phase="handoff";b.status.Automatic="disabled";b.status.NextCheck=0}else{b.status.Job.Phase="failed";b.status.Job.Error="Updater preparation failed; inspect local updater journal."}
 se:=b.saveLocked();b.mu.Unlock()
 if e==nil&&se==nil{e=DispatchUpdater(ctx)}
 if e!=nil||se!=nil{log.Printf("updater handoff failed: %v %v",e,se)}
}
