package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

func(s *Store) ListSessions(ctx context.Context,a SessionActor,all bool,after string,limit int,now time.Time)([]Session,error){
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return nil,err};defer tx.Rollback()
	permission:=security.Permission("");if all{permission=security.SessionRead}
	if _,err=requireActor(ctx,tx,a,permission,false,now);err!=nil{return nil,err}
	q:="SELECT s.id,s.user_id,s.created_at,s.expires_at,s.last_seen,s.authenticated_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.enabled=1 AND s.expires_at>? AND s.last_seen>? AND s.id>?"
	args:=[]any{now.Unix(),now.Unix()-int64(SessionIdle/time.Second),after}
	if !all{q+=" AND s.user_id=?";args=append(args,a.UserID)}
	q+=" ORDER BY s.id LIMIT ?";args=append(args,boundedLimit(limit))
	rows,err:=tx.QueryContext(ctx,q,args...);if err!=nil{return nil,err};defer rows.Close()
	out:=[]Session{}
	for rows.Next(){var v Session;if err=rows.Scan(&v.ID,&v.UserID,&v.CreatedAt,&v.ExpiresAt,&v.LastSeen,&v.AuthenticatedAt);err!=nil{return nil,err};out=append(out,v)}
	if err=rows.Err();err!=nil{return nil,err}
	if err=rows.Close();err!=nil{return nil,err}
	return out,tx.Commit()
}
func(s *Store) RevokeSession(ctx context.Context,a SessionActor,id string,now time.Time)error{
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,"",false,now);err!=nil{return err}
	var owner string
	err=tx.QueryRowContext(ctx,"SELECT user_id FROM sessions WHERE id=?",id).Scan(&owner)
	if errors.Is(err,sql.ErrNoRows){return ErrNotFound};if err!=nil{return err}
	if owner!=a.UserID{
		if _,err=requireActor(ctx,tx,a,security.SessionRevoke,true,now);err!=nil{return err}
		actor,e:=userByID(ctx,tx,a.UserID);if e!=nil{return e}
		target,e:=userByID(ctx,tx,owner);if e!=nil{return e}
		if !manageable(actor.Role,target.Role){return ErrDenied}
	}
	if _,err=tx.ExecContext(ctx,"DELETE FROM sessions WHERE id=?",id);err!=nil{return err}
	if err=audit(ctx,tx,now,"human",a.UserID,"session.revoke",id,"success");err!=nil{return err}
	return tx.Commit()
}

type AuditEvent struct {
	ID int64 `json:"id"`
	OccurredAt string `json:"occurred_at"`
	ActorKind string `json:"actor_kind"`
	ActorID string `json:"actor_id"`
	Action string `json:"action"`
	TargetID string `json:"target_id"`
	Outcome string `json:"outcome"`
}

// audit persists metadata in the same transaction as security mutations.
// Prune periodically to bound local storage; no payloads or credentials.
func audit(ctx context.Context,tx *sql.Tx,now time.Time,kind,actor,action,target,outcome string)error{
	res,err:=tx.ExecContext(ctx,"INSERT INTO audit_events(occurred_at,actor_kind,actor_id,action,target_id,outcome) VALUES (?,?,?,?,?,?)",now.UTC().Format(time.RFC3339Nano),kind,actor,action,target,outcome)
	if err!=nil{return err}
	id,err:=res.LastInsertId();if err!=nil{return err}
	if id%128==0{
		_,err=tx.ExecContext(ctx,"DELETE FROM audit_events WHERE id<=? OR occurred_at<?",id-100000,now.Add(-90*24*time.Hour).UTC().Format(time.RFC3339Nano))
	}
	return err
}

// AuditDenied only accepts structured action labels from trusted handlers.
func(s *Store) AuditDenied(ctx context.Context,actor,action string,now time.Time)error{
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	if err=audit(ctx,tx,now,"human",actor,action,"","denied");err!=nil{return err}
	return tx.Commit()
}
func(s *Store) ListAudit(ctx context.Context,before int64,limit int)([]AuditEvent,error){
	if before<=0{before=1<<63-1}
	rows,err:=s.db.QueryContext(ctx,"SELECT id,occurred_at,actor_kind,actor_id,action,target_id,outcome FROM audit_events WHERE id<? ORDER BY id DESC LIMIT ?",before,boundedLimit(limit))
	if err!=nil{return nil,err};defer rows.Close()
	out:=[]AuditEvent{}
	for rows.Next(){var e AuditEvent;if err=rows.Scan(&e.ID,&e.OccurredAt,&e.ActorKind,&e.ActorID,&e.Action,&e.TargetID,&e.Outcome);err!=nil{return nil,err};out=append(out,e)}
	return out,rows.Err()
}

func(s *Store) RevokeUserSessions(ctx context.Context,a SessionActor,id string,now time.Time)error{
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.SessionRevoke,true,now);err!=nil{return err}
	actor,e:=userByID(ctx,tx,a.UserID);if e!=nil{return e}
	target,e:=userByID(ctx,tx,id);if e!=nil{return e}
	if a.UserID!=id&&!manageable(actor.Role,target.Role){return ErrDenied}
	if _,err=tx.ExecContext(ctx,"DELETE FROM sessions WHERE user_id=?",id);err!=nil{return err}
	if err=audit(ctx,tx,now,"human",a.UserID,"session.revoke_all",id,"success");err!=nil{return err}
	return tx.Commit()
}
