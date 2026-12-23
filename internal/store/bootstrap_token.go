package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

const bootstrapTokenKey = "security.bootstrap-token.v1"
const BootstrapTokenLifetime = 30 * time.Minute

type bootstrapTokenRecord struct {
	Digest []byte `json:"digest"`
	Issued int64 `json:"issued"`
	Expires int64 `json:"expires"`
}

// IssueBootstrapToken is restricted to the local provisioning command.
// The raw secret never enters SQLite. A new issuance revokes the previous one.
func (s *Store) IssueBootstrapToken(ctx context.Context, now time.Time) (string, error) {
	raw, err := security.RandomToken()
	if err != nil { return "", err }
	digest, _ := security.TokenHash(raw)
	value, err := json.Marshal(bootstrapTokenRecord{Digest:digest, Issued:now.Unix(), Expires:now.Add(BootstrapTokenLifetime).Unix()})
	if err != nil { return "", err }
	tx, err := s.db.BeginTx(ctx,nil)
	if err != nil { return "", err }
	defer tx.Rollback()
	var count int
	if err = tx.QueryRowContext(ctx,"SELECT count(*) FROM users").Scan(&count); err != nil { return "", err }
	if count != 0 { return "", ErrDenied }
	if _, err = tx.ExecContext(ctx,"INSERT INTO platform_settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",bootstrapTokenKey,string(value)); err != nil { return "", err }
	if err = auditLocal(ctx,tx,now.UTC().Format(time.RFC3339Nano),"administrator.setup-token.issue",""); err != nil { return "", err }
	if err = tx.Commit(); err != nil { return "", err }
	return raw,nil
}

func activeBootstrapToken(ctx context.Context,q queryer,now time.Time)(bootstrapTokenRecord,error) {
	var value string
	err:=q.QueryRowContext(ctx,"SELECT value FROM platform_settings WHERE key=? AND NOT EXISTS(SELECT 1 FROM users)",bootstrapTokenKey).Scan(&value)
	if errors.Is(err,sql.ErrNoRows){return bootstrapTokenRecord{},ErrDenied}
	if err!=nil{return bootstrapTokenRecord{},err}
	var record bootstrapTokenRecord
	if json.Unmarshal([]byte(value),&record)!=nil || len(record.Digest)!=32 || record.Issued>now.Unix() || record.Expires<=now.Unix() || record.Expires-record.Issued!=int64(BootstrapTokenLifetime/time.Second){return bootstrapTokenRecord{},ErrDenied}
	return record,nil
}

func (s *Store) BootstrapTokenActive(ctx context.Context,now time.Time)(bool,error){
	_,err:=activeBootstrapToken(ctx,s.db,now)
	if errors.Is(err,ErrDenied){return false,nil}
	return err==nil,err
}

// ConsumeBootstrapToken rechecks expiry, exact digest and empty users table
// in the same transaction as password-hash insertion and token deletion.
func (s *Store) ConsumeBootstrapToken(ctx context.Context,raw,id,name,passwordHash string,now time.Time)error{
	digest,ok:=security.TokenHash(raw)
	if !ok || !security.ValidUsername(name) || id=="" || passwordHash==""{return ErrDenied}
	tx,err:=s.db.BeginTx(ctx,nil)
	if err!=nil{return err}
	defer tx.Rollback()
	record,err:=activeBootstrapToken(ctx,tx,now)
	if err!=nil{return err}
	if subtle.ConstantTimeCompare(digest,record.Digest)!=1{return ErrDenied}
	if _,err=tx.ExecContext(ctx,"DELETE FROM platform_settings WHERE key=?",bootstrapTokenKey);err!=nil{return err}
	if err=insertInitialAdministrator(ctx,tx,id,name,passwordHash,now);err!=nil{return err}
	return tx.Commit()
}
