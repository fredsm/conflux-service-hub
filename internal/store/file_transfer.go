package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

const MaxPendingFileSessions = 1024
const MaxPendingFileBytes int64 = 1 << 40

// FileTransferActor is a server-established identity, never a request body.
// The adapter must independently recheck its live admission/credential scope.
type FileTransferActor struct {
	FluxID string
	FluxRevision uint64
	ShareID string
	ShareRevision int64
	StorageID string
	StorageRevision int64
	ClientID string
	CredentialKind string
	CredentialID string
	Protocol string
	// Method is request-bound, never durable upload ownership.
	Method string `json:"-"`
}

type FileTransferPlan struct {
	Storage storage.Resource
	Share storage.ShareResource
	Settings flux.FileSettings
}

func (a FileTransferActor) valid() bool {
	return connectivity.ValidID(a.FluxID) && a.FluxRevision>0 && a.FluxRevision<1<<63 &&
		connectivity.ValidID(a.ShareID) && a.ShareRevision>0 && connectivity.ValidID(a.StorageID) && a.StorageRevision>0 &&
		connectivity.ValidID(a.ClientID) && len(a.CredentialID)>0 && len(a.CredentialID)<=128
}

func checkFileTransferTx(ctx context.Context,tx *sql.Tx,a FileTransferActor,op storage.FileOperation,now time.Time)(FileTransferPlan,error) {
	var p FileTransferPlan
	if !a.valid() || !op.Valid(true) { return p,ErrDenied }
	var raw []byte
	var revision uint64
	if err:=tx.QueryRowContext(ctx,"SELECT revision,definition FROM fluxes WHERE id=?",a.FluxID).Scan(&revision,&raw); err!=nil { return p,err }
	var d flux.Definition
	if json.Unmarshal(raw,&d)!=nil || d.ID!=a.FluxID || revision!=a.FluxRevision || !d.Enabled { return p,ErrDenied }
	kind:=""
	switch a.Protocol {
	case "https": kind=flux.FileServiceType
	case "sftp": kind=flux.SFTPType
	case "webdav": kind=flux.WebDAVType
	default: return p,ErrDenied
	}
	if d.Type!=kind { return p,ErrDenied }
	s,err:=flux.FileSettingsFor(d)
	if err!=nil || s.ShareID!=a.ShareID || !slices.Contains(s.Operations,op.Operation) { return p,ErrDenied }
	share,err:=getConnectivity(ctx,tx,a.ShareID)
	if err!=nil { return p,err }
	f:=share.Definition.FileShare
	if share.Revision!=a.ShareRevision || f==nil || f.StorageID!=a.StorageID ||
		!f.Allows(a.ClientID,op.Name,op.Operation) || (op.Destination!="" && !f.Allows(a.ClientID,op.Destination,op.Operation)) { return p,ErrDenied }
	root,err:=getConnectivity(ctx,tx,a.StorageID)
	if err!=nil { return p,err }
	if root.Revision!=a.StorageRevision || root.Definition.Storage==nil || (f.Writable && !root.Definition.Storage.Writable) { return p,ErrDenied }
	client,err:=clientByID(ctx,tx,a.ClientID)
	if err!=nil || !client.Enabled { return p,ErrDenied }
	var query string
	switch a.CredentialKind {
	case "bearer":
		if a.Protocol=="sftp" { return p,ErrDenied }
		query="SELECT 1 FROM client_credentials WHERE id=? AND client_id=? AND revoked_at IS NULL AND expires_at>? AND created_at<=? AND scopes=X'5B5D'"
	case "mtls":
		if a.Protocol=="sftp" { return p,ErrDenied }
		query="SELECT 1 FROM client_certificates WHERE fingerprint=? AND client_id=? AND revoked_at IS NULL AND expires_at>? AND created_at<=? AND scopes=X'5B5D'"
	case "ssh-key":
		if a.Protocol!="sftp" { return p,ErrDenied }
		key,e:=scanSSH(tx.QueryRowContext(ctx,"SELECT "+sshColumns+" FROM client_ssh_keys WHERE fingerprint=? AND client_id=?",a.CredentialID,a.ClientID))
		if e!=nil||key.RevokedAt!=nil||key.CreatedAt>now.Unix()||key.ExpiresAt<=now.Unix(){return p,ErrDenied}
		req:=sftpRequest(a.FluxID,op.Operation)
		decision,e:=evaluateClientPolicies(ctx,tx,a.ClientID,req)
		if e!=nil||!decision.Allowed{return p,ErrDenied}
		return FileTransferPlan{Storage:storage.Resource{ID:a.StorageID,Revision:a.StorageRevision,Definition:*root.Definition.Storage},Share:storage.ShareResource{ID:a.ShareID,Revision:a.ShareRevision,Definition:*f},Settings:s},nil
	default: return p,ErrDenied // WebDAV-specific credentials are a later adapter.
	}
	var active int
 if err=tx.QueryRowContext(ctx,query,a.CredentialID,a.ClientID,now.Unix(),now.Unix()).Scan(&active);errors.Is(err,sql.ErrNoRows){return p,ErrDenied}else if err!=nil{return p,err}
 resource:="flux:"+a.FluxID
 action:="read";if connectivity.FileMutation(op.Operation){action="write"}
 // DAV internal stat is part of the original admitted method, not an
 // independently authorized GET. Preserve its exact policy action.
 if a.Protocol=="webdav" && a.Method!="" {action=connectivity.DAVAction(a.Method)}
 methods:=[]string{a.Method}
 if a.Method=="" {
  // Durable upload recovery has no live HTTP request. Retain an upload
  // only if some method can still authorize its operation; actual
  // publication always uses a live request-bound method and recheck.
  methods=[]string{"GET","HEAD","POST","PUT","PATCH","DELETE","PROPFIND","MKCOL","MOVE"}
 }
 allowed:=false
 for _,method:=range methods{
  decision,e:=evaluateClientPolicies(ctx,tx,a.ClientID,security.AccessRequest{Scope:security.Scope{Resource:resource,Action:action},Method:method})
  if e!=nil{return p,e};if decision.Allowed{allowed=true;break}
 }
 if !allowed{return p,ErrDenied}
	return FileTransferPlan{Storage:storage.Resource{ID:a.StorageID,Revision:a.StorageRevision,Definition:*root.Definition.Storage},
		Share:storage.ShareResource{ID:a.ShareID,Revision:a.ShareRevision,Definition:*f},Settings:s},nil
}

func (s *Store) CheckFileTransfer(ctx context.Context,a FileTransferActor,op storage.FileOperation,now time.Time)(FileTransferPlan,error) {
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return FileTransferPlan{},err};defer tx.Rollback()
	p,err:=checkFileTransferTx(ctx,tx,a,op,now);if err!=nil{return p,err};return p,tx.Commit()
}

type FileUpload struct {
	ID string
	Actor FileTransferActor
	Name string
	StagingID string
	StorageIdentity string
	DestinationVersion string
	ExpectedBytes int64
	ReceivedBytes int64
	ExpectedSHA256 []byte
	Overwrite bool
	State string
	CreatedAt int64
	UpdatedAt int64
	ExpiresAt int64
}

func (u FileUpload) Operation() storage.FileOperation {
	op:=connectivity.FileCreate
	if u.Overwrite { op=connectivity.FileOverwrite }
	return storage.FileOperation{Operation:op,Name:u.Name}
}

func validTransferID(id string) bool {
	if len(id)!=32 || id!=strings.ToLower(id) {return false}
	_,err:=hex.DecodeString(id);return err==nil
}

const uploadColumns="id,flux_id,flux_revision,share_id,share_revision,storage_id,storage_revision,client_id,credential_kind,credential_id,protocol,object_path,staging_id,storage_identity,destination_version,expected_bytes,received_bytes,expected_sha256,overwrite,state,created_at,updated_at,expires_at"

func scanUpload(r interface{Scan(...any)error})(FileUpload,error) {
	var u FileUpload; a:=&u.Actor
	err:=r.Scan(&u.ID,&a.FluxID,&a.FluxRevision,&a.ShareID,&a.ShareRevision,&a.StorageID,&a.StorageRevision,&a.ClientID,&a.CredentialKind,&a.CredentialID,&a.Protocol,
		&u.Name,&u.StagingID,&u.StorageIdentity,&u.DestinationVersion,&u.ExpectedBytes,&u.ReceivedBytes,&u.ExpectedSHA256,&u.Overwrite,&u.State,&u.CreatedAt,&u.UpdatedAt,&u.ExpiresAt)
	if errors.Is(err,sql.ErrNoRows){err=ErrNotFound}
	if err==nil && (!validTransferID(u.ID)||!validTransferID(u.StagingID)||!a.valid()||!u.Operation().Valid(true)){err=ErrDenied}
	return u,err
}

func uploadTx(ctx context.Context,tx *sql.Tx,id string)(FileUpload,error) {
	return scanUpload(tx.QueryRowContext(ctx,"SELECT "+uploadColumns+" FROM file_upload_sessions WHERE id=?",id))
}

func (s *Store) FileUpload(ctx context.Context,id string)(FileUpload,error) {
	if !validTransferID(id){return FileUpload{},ErrDenied}
	return scanUpload(s.db.QueryRowContext(ctx,"SELECT "+uploadColumns+" FROM file_upload_sessions WHERE id=?",id))
}

func ownedUpload(ctx context.Context,tx *sql.Tx,id string,a FileTransferActor,now time.Time)(FileUpload,FileTransferPlan,error) {
	u,err:=uploadTx(ctx,tx,id);if err!=nil{return u,FileTransferPlan{},err}
	owner:=a;owner.Method=""
	if u.Actor!=owner || now.Unix()>=u.ExpiresAt {return FileUpload{},FileTransferPlan{},ErrDenied}
	p,err:=checkFileTransferTx(ctx,tx,a,u.Operation(),now)
	u.Actor.Method=a.Method
	return u,p,err
}

func (s *Store) OwnedFileUpload(ctx context.Context,id string,a FileTransferActor,now time.Time)(FileUpload,FileTransferPlan,error) {
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return FileUpload{},FileTransferPlan{},err};defer tx.Rollback()
	u,p,err:=ownedUpload(ctx,tx,id,a,now);if err!=nil{return FileUpload{},FileTransferPlan{},err};return u,p,tx.Commit()
}

func terminalUpload(state string) bool { return state=="completed"||state=="canceled"||state=="expired"||state=="failed" }

func (s *Store) PendingFileUploads(ctx context.Context)([]FileUpload,error) {
	rows,err:=s.db.QueryContext(ctx,"SELECT "+uploadColumns+" FROM file_upload_sessions WHERE id IN (SELECT upload_id FROM file_transfer_reservations) ORDER BY id LIMIT ?",MaxPendingFileSessions+1)
	if err!=nil{return nil,err};defer rows.Close()
	var out []FileUpload
	for rows.Next(){u,e:=scanUpload(rows);if e!=nil{return nil,e};out=append(out,u)}
	if err=rows.Err();err!=nil{return nil,err};if len(out)>MaxPendingFileSessions{return nil,storage.ErrLimit};return out,nil
}

func (s *Store) HasFileStaging(ctx context.Context,id string)(bool,error) {
	if !validTransferID(id){return false,ErrDenied}
	var n int;err:=s.db.QueryRowContext(ctx,"SELECT count(*) FROM file_upload_sessions WHERE staging_id=? AND id IN (SELECT upload_id FROM file_transfer_reservations)",id).Scan(&n)
	return n>0,err
}
