//go:build linux

package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/storage"
 "github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func fixture(t *testing.T)(*store.Store,*storage.Service,Admission,string,string){
	t.Helper()
	ctx:=context.Background();now:=time.Now()
	state,root:=t.TempDir(),t.TempDir()
	path:=filepath.Join(state,"db")
	db,e:=store.Open(ctx,path);if e!=nil{t.Fatal(e)}
	t.Cleanup(func(){db.Close()})
	if e=db.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	admin,e:=db.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	actor:=store.SessionActor{UserID:admin.UserID,TokenHash:[]byte("session-hash")}
	if _,e=db.CompleteLogin(ctx,admin,"session",actor.TokenHash,now);e!=nil{t.Fatal(e)}
	rootDef:=connectivity.Definition{ID:"files-root",Name:"Root",Kind:connectivity.StorageKind,Configuration:connectivity.Configuration{Storage:&connectivity.Storage{Root:root,Writable:true}}}
	if _,e=db.PutConnectivity(ctx,actor,rootDef,0,now);e!=nil{t.Fatal(e)}
	if _,e=db.CreateClient(ctx,actor,"watch","Watch","",now);e!=nil{t.Fatal(e)}
	enabled:=true
	if _,e=db.UpdateClient(ctx,actor,"watch",store.ClientUpdate{Enabled:&enabled},now);e!=nil{t.Fatal(e)}
	ops:=[]string{connectivity.FileRead,connectivity.FileCreate,connectivity.FileDelete,connectivity.FileMkdir,connectivity.FileRmdir}
	share:=connectivity.Definition{ID:"files-share",Name:"Files",Kind:connectivity.FileShareKind,Configuration:connectivity.Configuration{FileShare:&connectivity.FileShare{
		StorageID:rootDef.ID,Writable:true,Quota:connectivity.FileQuota{MaxBytes:16,MaxFiles:4,MaxPendingBytes:16,MaxClientBytes:12},
		Grants:[]connectivity.FileGrant{{ClientID:"watch",Effect:"allow",Operations:ops}},
	}}}
	if _,e=db.PutConnectivity(ctx,actor,share,0,now);e!=nil{t.Fatal(e)}
	d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"files",Name:"Files",Type:flux.FileServiceType,Runtime:flux.Embedded,Enabled:true,
		ResourceRefs:[]string{share.ID},Settings:json.RawMessage(`{"share_id":"files-share","operations":["read","create","delete","mkdir","rmdir"],"max_file_bytes":16,"resume_retention_seconds":3600}`)}
	raw,e:=json.Marshal(d);if e!=nil{t.Fatal(e)}
	// Fixtures only: no production route, SaveFlux or runtime activation bypass.
	conn,e:=sql.Open("sqlite",path);if e!=nil{t.Fatal(e)}
	if _,e=conn.Exec("INSERT INTO fluxes(id,revision,definition) VALUES(?,1,?)",d.ID,raw);e!=nil{conn.Close();t.Fatal(e)}
	if _,e=conn.Exec("INSERT INTO client_credentials(id,client_id,token_hash,label,scopes,created_at,expires_at) VALUES(?,?,?,?,?,?,?)","cred","watch",make([]byte,32),"test",[]byte("[]"),now.Unix(),now.Add(time.Hour).Unix());e!=nil{conn.Close();t.Fatal(e)}
	conn.Close()
 if _,e=db.PutPolicy(ctx,actor,"files-policy",store.PolicyChange{Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"Files",Rules:[]security.Rule{{Effect:"allow",Scope:security.Scope{Resource:"flux:files",Action:"read"}},{Effect:"allow",Scope:security.Scope{Resource:"flux:files",Action:"write"}}}}},now);e!=nil{t.Fatal(e)}
 if e=db.SetClientPolicy(ctx,actor,"watch","files-policy",true,now);e!=nil{t.Fatal(e)}
	service,e:=storage.NewServiceWithWritableRoots([]string{root},[]string{root},[]string{state});if e!=nil{t.Fatal(e)}
	a:=Admission{Actor:store.FileTransferActor{FluxID:d.ID,FluxRevision:1,ShareID:share.ID,ShareRevision:1,StorageID:rootDef.ID,StorageRevision:1,ClientID:"watch",CredentialKind:"bearer",CredentialID:"cred",Protocol:"https"},Authorize:func(context.Context,storage.FileOperation)error{return nil}}
	return db,service,a,root,filepath.Join(state,"spool")
}

func TestUploadRestartQuotaAndPublication(t *testing.T){
	ctx:=context.Background()
	db,service,a,root,path:=fixture(t)
	m,e:=New(ctx,db,service,path);if e!=nil{t.Fatal(e)}
	defer func(){m.Close(ctx)}()
	sum:=sha256.Sum256([]byte("abcdef"))
	u,e:=m.StartUpload(ctx,a,UploadOptions{Name:"data",ExpectedBytes:6,ExpectedSHA256:sum[:]});if e!=nil{t.Fatal(e)}
	if _,e=m.StartUpload(ctx,a,UploadOptions{Name:"overflow",ExpectedBytes:7});!errors.Is(e,storage.ErrLimit){t.Fatalf("client quota: %v",e)}
	if _,e=m.Append(ctx,a,u.ID,1,3,strings.NewReader("abc"));!errors.Is(e,storage.ErrConflict){t.Fatalf("offset: %v",e)}
	if _,e=m.Append(ctx,a,u.ID,0,3,strings.NewReader("abc"));e!=nil{t.Fatal(e)}
	if _,e=os.Stat(filepath.Join(root,"data"));!os.IsNotExist(e){t.Fatalf("partial object visible: %v",e)}
	// Simulate a crash between spool fsync and checkpoint commit.
	row,e:=db.FileUpload(ctx,u.ID);if e!=nil{t.Fatal(e)}
	f,e:=m.spool.open(row.StagingID);if e!=nil{t.Fatal(e)}
	if _,e=f.WriteAt([]byte("unacknowledged"),3);e!=nil{t.Fatal(e)}
	if e=f.Sync();e!=nil{t.Fatal(e)};f.Close()
	if e=m.Close(ctx);e!=nil{t.Fatal(e)}
	m,e=New(ctx,db,service,path);if e!=nil{t.Fatal(e)}
	u,e=m.Status(ctx,a,u.ID);if e!=nil||u.State!="interrupted"||u.ReceivedBytes!=3{t.Fatalf("recovered: %+v %v",u,e)}
	if _,e=m.Append(ctx,a,u.ID,3,3,strings.NewReader("def"));e!=nil{t.Fatal(e)}
	r,e:=m.Commit(ctx,a,u.ID);if e!=nil||r.SHA256!=sum||r.Metadata.Size!=6{t.Fatalf("commit: %+v %v",r,e)}
	data,e:=os.ReadFile(filepath.Join(root,"data"));if e!=nil||string(data)!="abcdef"{t.Fatalf("data: %q %v",data,e)}
	var out bytes.Buffer
	if _,e=m.Download(ctx,a,"data",1,3,&out);e!=nil||out.String()!="bcd"{t.Fatalf("range: %q %v",out.String(),e)}
	q,e:=db.FileQuota(ctx,a.Actor.ShareID);if e!=nil||q.CommittedBytes!=6||q.CommittedFiles!=1||q.PendingBytes!=0||q.Dirty{t.Fatalf("quota: %+v %v",q,e)}
	if e=m.Mutate(ctx,a,storage.FileOperation{Operation:connectivity.FileDelete,Name:"data"});e!=nil{t.Fatal(e)}
	q,e=db.FileQuota(ctx,a.Actor.ShareID);if e!=nil||q.CommittedBytes!=0||q.CommittedFiles!=0{t.Fatalf("delete quota: %+v %v",q,e)}
	if _,e=m.StartUpload(ctx,a,UploadOptions{Name:"overflow",ExpectedBytes:7});!errors.Is(e,storage.ErrLimit){t.Fatalf("client charge must remain conservative: %v",e)}
}

func TestCancelAndShortChunk(t *testing.T){
	ctx:=context.Background()
	db,service,a,_,path:=fixture(t)
	m,e:=New(ctx,db,service,path);if e!=nil{t.Fatal(e)};defer m.Close(ctx)
	u,e:=m.StartUpload(ctx,a,UploadOptions{Name:"data",ExpectedBytes:8});if e!=nil{t.Fatal(e)}
	if _,e=m.Append(ctx,a,u.ID,0,4,strings.NewReader("ab"));e==nil{t.Fatal("accepted short chunk")}
	u,e=m.Status(ctx,a,u.ID);if e!=nil||u.ReceivedBytes!=0||u.State!="interrupted"{t.Fatalf("status: %+v %v",u,e)}
	if e=m.Cancel(ctx,a,u.ID);e!=nil{t.Fatal(e)}
	q,e:=db.FileQuota(ctx,a.Actor.ShareID);if e!=nil||q.PendingBytes!=0{t.Fatalf("reservation: %+v %v",q,e)}
}

func TestUncertainPublicationRetainsReservation(t *testing.T){
	ctx:=context.Background()
	db,service,a,_,path:=fixture(t)
	m,e:=New(ctx,db,service,path);if e!=nil{t.Fatal(e)}
	defer func(){m.Close(ctx)}()
	u,e:=m.StartUpload(ctx,a,UploadOptions{Name:"data",ExpectedBytes:1});if e!=nil{t.Fatal(e)}
	if _,e=m.Append(ctx,a,u.ID,0,1,strings.NewReader("x"));e!=nil{t.Fatal(e)}
	row,e:=db.VerifyFileUpload(ctx,u.ID,a.Actor,time.Now());if e!=nil{t.Fatal(e)}
	req:=storage.ReservationRequest{Operation:row.Operation(),ExpectedBytes:1}
	if e=db.PrepareFileMutation(ctx,u.ID,u.ID,a.Actor,row.StorageIdentity,req,store.FileCapacity{SpoolAvailable:1<<30,StorageAvailable:1<<30},time.Now());e!=nil{t.Fatal(e)}
	// Simulate termination after the journal commits but before the outcome.
	if e=m.Close(ctx);e!=nil{t.Fatal(e)}
	m,e=New(ctx,db,service,path);if e!=nil{t.Fatal(e)}
	q,e:=db.FileQuota(ctx,a.Actor.ShareID);if e!=nil||!q.Dirty||q.PendingBytes!=1{t.Fatalf("lost uncertainty: %+v %v",q,e)}
	u,e=m.Status(ctx,a,u.ID);if e!=nil||u.State!="committing"{t.Fatalf("state: %+v %v",u,e)}
	if e=m.Cancel(ctx,a,u.ID);!errors.Is(e,storage.ErrConflict){t.Fatalf("canceled uncertain mutation: %v",e)}
	if _,e=m.StartUpload(ctx,a,UploadOptions{Name:"another",ExpectedBytes:1});!errors.Is(e,storage.ErrConflict){t.Fatalf("dirty quota: %v",e)}
}

func TestFileStatusInventoryAndRevokedSweep(t *testing.T){
 ctx:=context.Background()
 db,service,a,root,path:=fixture(t)
 m,e:=New(ctx,db,service,path);if e!=nil{t.Fatal(e)};defer m.Close(ctx)
 u,e:=m.StartUpload(ctx,a,UploadOptions{Name:"data",ExpectedBytes:2});if e!=nil{t.Fatal(e)}
 if _,e=m.Append(ctx,a,u.ID,0,2,strings.NewReader("ab"));e!=nil{t.Fatal(e)}
 status,e:=db.FileServiceLedger(ctx);if e!=nil||status.PendingUploads!=1||status.PendingBytes!=2{t.Fatalf("%+v %v",status,e)}
 if inventory,e:=m.CheckInventory(ctx,a.Actor.ShareID);e!=nil||inventory.Code!="busy_or_uncertain"{t.Fatalf("inventory %+v %v",inventory,e)}
 if _,e=m.Commit(ctx,a,u.ID);e!=nil{t.Fatal(e)}
 inventory,e:=m.CheckInventory(ctx,a.Actor.ShareID);if e!=nil||inventory.Code!="inventory_matches"||inventory.ActualBytes!=2{t.Fatalf("inventory %+v %v",inventory,e)}
 if e=os.WriteFile(filepath.Join(root,"external"),[]byte("extra"),0600);e!=nil{t.Fatal(e)}
 inventory,e=m.CheckInventory(ctx,a.Actor.ShareID);if e!=nil||inventory.Code!="inventory_drift"||inventory.LedgerBytes!=2||inventory.ActualBytes!=7{t.Fatalf("drift %+v %v",inventory,e)}
 q,e:=db.FileShareStatus(ctx,a.Actor.ShareID);if e!=nil||q.CommittedBytes!=2||q.Dirty{t.Fatalf("diagnostics changed ledger %+v %v",q,e)}
 if e=os.Remove(filepath.Join(root,"external"));e!=nil{t.Fatal(e)}
 u,e=m.StartUpload(ctx,a,UploadOptions{Name:"pending",ExpectedBytes:1});if e!=nil{t.Fatal(e)}
 conn,e:=sql.Open("sqlite",filepath.Join(filepath.Dir(path),"db"));if e!=nil{t.Fatal(e)}
 if _,e=conn.Exec("UPDATE client_credentials SET revoked_at=? WHERE id=?",time.Now().Unix(),a.Actor.CredentialID);e!=nil{conn.Close();t.Fatal(e)};conn.Close()
 if e=m.Sweep(ctx);e!=nil{t.Fatal(e)}
 status,e=db.FileServiceLedger(ctx);if e!=nil||status.PendingUploads!=0{t.Fatalf("revoked staging remained %+v %v",status,e)}
 row,e:=db.FileUpload(ctx,u.ID);if e!=nil||row.State!="failed"{t.Fatalf("revoked session %+v %v",row,e)}
 metrics:=m.RuntimeStatus();if metrics.Publications!=1||metrics.Protocols[0].BytesReceived!=2||metrics.Protocols[0].UploadsCommitted!=1||metrics.LastSweepAt==0{t.Fatalf("metrics %+v",metrics)}
}

func TestPublicationHookAndDurableScope(t *testing.T){
 ctx:=context.Background()
 db,service,a,_,path:=fixture(t)
 calls:=0
 m,e:=NewWithPublicationHook(ctx,db,service,path,func(){calls++});if e!=nil{t.Fatal(e)};defer m.Close(ctx)
 u,e:=m.StartUpload(ctx,a,UploadOptions{Name:"discard",ExpectedBytes:1});if e!=nil{t.Fatal(e)}
 if _,e=m.Append(ctx,a,u.ID,0,1,strings.NewReader("x"));e!=nil{t.Fatal(e)}
 if e=m.Cancel(ctx,a,u.ID);e!=nil||calls!=0{t.Fatalf("unpublished invalidation %d %v",calls,e)}
 u,e=m.StartUpload(ctx,a,UploadOptions{Name:"published",ExpectedBytes:1});if e!=nil{t.Fatal(e)}
 if _,e=m.Append(ctx,a,u.ID,0,1,strings.NewReader("x"));e!=nil{t.Fatal(e)}
 if _,e=m.Commit(ctx,a,u.ID);e!=nil||calls!=1{t.Fatalf("publication %d %v",calls,e)}
 if e=m.Mutate(ctx,a,storage.FileOperation{Operation:connectivity.FileDelete,Name:"published"});e!=nil||calls!=2{t.Fatalf("delete %d %v",calls,e)}
 conn,e:=sql.Open("sqlite",filepath.Join(filepath.Dir(path),"db"));if e!=nil{t.Fatal(e)}
 if _,e=conn.Exec("DELETE FROM client_policy_assignments WHERE client_id=? AND policy_id=?","watch","files-policy");e!=nil{conn.Close();t.Fatal(e)};conn.Close()
 if _,e=m.StartUpload(ctx,a,UploadOptions{Name:"forbidden",ExpectedBytes:1});!errors.Is(e,store.ErrDenied){t.Fatalf("durable scope bypass: %v",e)}
 if calls!=2{t.Fatal("denial invalidated cache")}
}
