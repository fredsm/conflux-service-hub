//go:build linux

package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func TestLiveSFTPFileService(t *testing.T){
	ctx:=context.Background()
	state,root:=t.TempDir(),t.TempDir()
	db:=filepath.Join(state,"db")
	socket,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
	addr:=netip.MustParseAddrPort(socket.Addr().String());socket.Close()
	app,e:=OpenWithSFTP(ctx,db,vault.DefaultKeyDir(db),nil,[]string{root},nil,true,[]string{root},[]netip.AddrPort{addr})
	if e!=nil{t.Fatal(e)};defer app.Close()
	now:=time.Now().Truncate(time.Second)
	if e=app.Store.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	cred,e:=app.Store.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	actor:=store.SessionActor{UserID:cred.UserID,TokenHash:[]byte("session-hash")}
	if _,e=app.Store.CompleteLogin(ctx,cred,"session",actor.TokenHash,now);e!=nil{t.Fatal(e)}
	if _,e=app.Store.CreateClient(ctx,actor,"watch","Watch","",now);e!=nil{t.Fatal(e)}
	on:=true;if _,e=app.Store.UpdateClient(ctx,actor,"watch",store.ClientUpdate{Enabled:&on},now);e!=nil{t.Fatal(e)}
	_,hostPrivate,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
	hostSigner,e:=ssh.NewSignerFromKey(hostPrivate);if e!=nil{t.Fatal(e)}
	block,e:=ssh.MarshalPrivateKey(hostPrivate,"test host");if e!=nil{t.Fatal(e)}
	hostJSON,e:=json.Marshal(string(pem.EncodeToMemory(block)));if e!=nil{t.Fatal(e)}
	if _,e=app.Vault.Create(ctx,actor,store.VaultCreate{ID:"ssh-host",Type:"ssh-host-key",Name:"Host",Value:hostJSON},now);e!=nil{t.Fatal(e)}
	clear(hostJSON)
	if e=app.Vault.SetGrant(ctx,actor,"ssh-host","sftp-files",true,now);e!=nil{t.Fatal(e)}
	_,clientPrivate,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
	signer,e:=ssh.NewSignerFromKey(clientPrivate);if e!=nil{t.Fatal(e)}
	scopes:=[]security.Scope{{Resource:"flux:sftp-files",Action:"read"},{Resource:"flux:sftp-files",Action:"write"}}
	enrolled,e:=app.Store.EnrollSSHKey(ctx,actor,"watch",store.SSHKeyEnrollment{Label:"Watch",PublicKey:string(ssh.MarshalAuthorizedKey(signer.PublicKey())),Scopes:scopes},time.Hour,now)
	if e!=nil{t.Fatal(e)}
	policy:=store.PolicyChange{ClientID:"watch",Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"SFTP",Rules:[]security.Rule{{Effect:"allow",Scope:scopes[0]},{Effect:"allow",Scope:scopes[1]}}}}
	if _,e=app.Store.PutPolicy(ctx,actor,"sftp-policy",policy,now);e!=nil{t.Fatal(e)}
	rootDef:=connectivity.Definition{ID:"files-root",Name:"Root",Kind:connectivity.StorageKind,Configuration:connectivity.Configuration{Storage:&connectivity.Storage{Root:root,Writable:true}}}
	ops:=[]string{"read","stat","list","create","overwrite","delete","mkdir","rename","rmdir"}
	share:=connectivity.Definition{ID:"files-share",Name:"Share",Kind:connectivity.FileShareKind,Configuration:connectivity.Configuration{FileShare:&connectivity.FileShare{StorageID:rootDef.ID,Writable:true,Quota:connectivity.FileQuota{MaxBytes:1<<20,MaxFiles:100,MaxPendingBytes:1<<20},Grants:[]connectivity.FileGrant{{ClientID:"watch",Effect:"allow",Operations:ops}}}}}
	for _,d:=range []connectivity.Definition{rootDef,share}{if _,e=app.Store.PutConnectivity(ctx,actor,d,0,now);e!=nil{t.Fatal(e)}}
	def:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"sftp-files",Name:"SFTP",Type:flux.SFTPType,Runtime:flux.Embedded,Enabled:true,ResourceRefs:[]string{share.ID},SecretRefs:[]string{"vault://ssh-host"},Settings:json.RawMessage(fmt.Sprintf(`{"share_id":"files-share","operations":["read","stat","list","create","overwrite","delete","mkdir","rename","rmdir"],"max_file_bytes":1048576,"bind":%q,"host_key_ref":"vault://ssh-host","host_key_version":1}`,addr.String()))}
	if _,e=app.Orchestrator.Apply(ctx,def,0);e!=nil{t.Fatal(e)}
	config:=func(user string,auth ssh.AuthMethod)*ssh.ClientConfig{return &ssh.ClientConfig{User:user,Auth:[]ssh.AuthMethod{auth},HostKeyCallback:ssh.FixedHostKey(hostSigner.PublicKey()),Timeout:5*time.Second}}
	if conn,e:=ssh.Dial("tcp",addr.String(),config("watch",ssh.Password("test")));e==nil{conn.Close();t.Fatal("password accepted")}
	if conn,e:=ssh.Dial("tcp",addr.String(),config("other",ssh.PublicKeys(signer)));e==nil{conn.Close();t.Fatal("wrong username accepted")}
	dial:=func()(*ssh.Client,*sftp.Client){
		t.Helper()
		conn,e:=ssh.Dial("tcp",addr.String(),config("watch",ssh.PublicKeys(signer)));if e!=nil{t.Fatal(e)}
		cl,e:=sftp.NewClient(conn);if e!=nil{conn.Close();t.Fatal(e)}
		return conn,cl
	}
	conn,cl:=dial();defer conn.Close();defer cl.Close()
	probe:=newFileCacheProbe(t,app,actor,now)
 writeProbe:=func(value string){
  t.Helper()
  f,e:=cl.OpenFile("/cdn-visible",os.O_WRONLY|os.O_CREATE|os.O_TRUNC);if e!=nil{t.Fatal(e)}
  if _,e=f.Write([]byte(value));e!=nil{t.Fatal(e)}
  if e=f.Close();e!=nil{t.Fatal(e)}
 }
 writeProbe("old");probe.warm(t,"cdn-visible","old")
 writeProbe("new");probe.retired(t);probe.warm(t,"cdn-visible","new")
 if e=cl.Remove("/cdn-visible");e!=nil{t.Fatal(e)}
 probe.retired(t);probe.read(t,"cdn-visible","",404)
 if e=cl.Mkdir("/maps");e!=nil{t.Fatal(e)}
	f,e:=cl.OpenFile("/maps/map data",os.O_WRONLY|os.O_CREATE|os.O_TRUNC);if e!=nil{t.Fatal(e)}
	if _,e=f.Write([]byte("abcdef"));e!=nil{t.Fatal(e)}
	if _,e=os.Stat(filepath.Join(root,"maps","map data"));!os.IsNotExist(e){t.Fatal("partial file visible")}
	if _,e=f.Write([]byte("ghi"));e!=nil{t.Fatal(e)}
	if e=f.Close();e!=nil{t.Fatal(e)}
	f,e=cl.Open("/maps/map data");if e!=nil{t.Fatal(e)}
	b,e:=io.ReadAll(f);f.Close();if e!=nil||string(b)!="abcdefghi"{t.Fatalf("read %q %v",b,e)}
	entries,e:=cl.ReadDir("/maps");if e!=nil||len(entries)!=1||entries[0].Name()!="map data"{t.Fatalf("list %v %v",entries,e)}
	f,e=cl.OpenFile("/maps/map data",os.O_WRONLY|os.O_CREATE|os.O_TRUNC);if e!=nil{t.Fatal(e)}
	if _,e=f.Write([]byte("replaced"));e!=nil{t.Fatal(e)};if e=f.Close();e!=nil{t.Fatal(e)}
	if e=cl.Rename("/maps/map data","/maps/renamed");e!=nil{t.Fatal(e)}
	q,e:=app.Store.FileQuota(ctx,share.ID);if e!=nil||q.CommittedBytes!=8||q.PendingBytes!=0{t.Fatalf("quota %+v %v",q,e)}
	if e=cl.Remove("/maps/renamed");e!=nil{t.Fatal(e)}
	if e=cl.RemoveDirectory("/maps");e!=nil{t.Fatal(e)}
	// A dropped session does not commit an unclosed file handle.
	drop,dropSFTP:=dial()
	pending,e:=dropSFTP.OpenFile("/unfinished",os.O_WRONLY|os.O_CREATE|os.O_TRUNC);if e!=nil{t.Fatal(e)}
	if _,e=pending.Write([]byte("partial"));e!=nil{t.Fatal(e)}
	drop.Close()
	until:=time.Now().Add(5*time.Second)
	for time.Now().Before(until){
		q,e=app.Store.FileQuota(ctx,share.ID);if e==nil&&q.PendingBytes==0{break};time.Sleep(25*time.Millisecond)
	}
	if q.PendingBytes!=0{t.Fatalf("pending quota after disconnect: %+v",q)}
	if _,e=os.Stat(filepath.Join(root,"unfinished"));!os.IsNotExist(e){t.Fatal("interrupted upload published")}
	if e=app.Store.RevokeSSHKey(ctx,actor,"watch",enrolled.Fingerprint,time.Now());e!=nil{t.Fatal(e)}
	if _,e=cl.Stat("/");e==nil{t.Fatal("revoked key still admitted")}
	if conn,e:=ssh.Dial("tcp",addr.String(),config("watch",ssh.PublicKeys(signer)));e==nil{conn.Close();t.Fatal("revoked key authenticated")}
}
