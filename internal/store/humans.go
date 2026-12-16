package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

var (
	ErrDenied = errors.New("access denied")
	ErrNotFound = errors.New("not found")
	ErrUserConflict = errors.New("conflict")
	ErrReauthenticate = errors.New("reauthentication required")
	ErrSessionLimit = errors.New("active session limit reached")
)

type User struct {
	ID string `json:"id"`
	Username string `json:"username"`
	Enabled bool `json:"enabled"`
	Role string `json:"role"`
	CreatedAt string `json:"created_at"`
	LastLogin *int64 `json:"last_login,omitempty"`
	FailedLogins int64 `json:"failed_logins"`
}

type Credential struct {
	UserID string
	PasswordHash string `json:"-"`
	Enabled bool
}

type Session struct {
	ID string `json:"id"`
	UserID string `json:"user_id"`
	CreatedAt int64 `json:"created_at"`
	ExpiresAt int64 `json:"expires_at"`
	LastSeen int64 `json:"last_seen"`
	AuthenticatedAt int64 `json:"authenticated_at"`
}

const (
	SessionLifetime = 12*time.Hour
	SessionIdle = 30*time.Minute
	ReauthLifetime = 5*time.Minute
)

type SessionActor struct {
	UserID string
	TokenHash []byte `json:"-"`
}

type queryer interface {
	QueryRowContext(context.Context,string,...any) *sql.Row
}
func credential(ctx context.Context, q queryer, statement, arg string) (Credential,error) {
	var c Credential
	err:=q.QueryRowContext(ctx,statement,arg).Scan(&c.UserID,&c.PasswordHash,&c.Enabled)
	if errors.Is(err,sql.ErrNoRows){err=ErrNotFound}
	return c,err
}
func(s *Store) CredentialByName(ctx context.Context,name string)(Credential,error){
	return credential(ctx,s.db,"SELECT id,password_hash,enabled FROM users WHERE username=?",name)
}
func(s *Store) CredentialByID(ctx context.Context,id string)(Credential,error){
	return credential(ctx,s.db,"SELECT id,password_hash,enabled FROM users WHERE id=?",id)
}

func(s *Store) RecordLoginFailure(ctx context.Context,userID string,now time.Time)error{
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	kind:="internal"
	if userID!=""{
		kind="human"
		if _,err=tx.ExecContext(ctx,"UPDATE users SET failed_logins=min(failed_logins+1,1000000) WHERE id=?",userID);err!=nil{return err}
	}
	if err=audit(ctx,tx,now,kind,userID,"login","","denied");err!=nil{return err}
	return tx.Commit()
}

func(s *Store) CompleteLogin(ctx context.Context,c Credential,sessionID string,hash []byte,now time.Time)(Session,error){
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return Session{},err};defer tx.Rollback()
	// Check the same hash and enabled state again after expensive verification
	// to prevent a concurrent reset or disable from issuing a session.
	current,err:=credential(ctx,tx,"SELECT id,password_hash,enabled FROM users WHERE id=?",c.UserID)
	if err!=nil||!current.Enabled||current.PasswordHash!=c.PasswordHash{return Session{},ErrDenied}
	n:=now.Unix()
	if _,err=tx.ExecContext(ctx,"DELETE FROM sessions WHERE expires_at<=? OR last_seen<=?",n,n-int64(SessionIdle/time.Second));err!=nil{return Session{},err}
	var count int
	if err=tx.QueryRowContext(ctx,"SELECT count(*) FROM sessions WHERE user_id=?",c.UserID).Scan(&count);err!=nil{return Session{},err}
	if count>=16{return Session{},ErrSessionLimit}
	session:=Session{ID:sessionID,UserID:c.UserID,CreatedAt:n,ExpiresAt:now.Add(SessionLifetime).Unix(),LastSeen:n,AuthenticatedAt:n}
	if _,err=tx.ExecContext(ctx,"INSERT INTO sessions(token_hash,user_id,expires_at,created_at,id,last_seen,authenticated_at) VALUES (?,?,?,?,?,?,?)",hash,c.UserID,session.ExpiresAt,n,sessionID,n,n);err!=nil{return Session{},err}
	if _,err=tx.ExecContext(ctx,"UPDATE users SET last_login=?,failed_logins=0 WHERE id=?",n,c.UserID);err!=nil{return Session{},err}
	if err=audit(ctx,tx,now,"human",c.UserID,"login",sessionID,"success");err!=nil{return Session{},err}
	if err=tx.Commit();err!=nil{return Session{},err};return session,nil
}

func validSession(ctx context.Context,q queryer,hash []byte,now time.Time)(Session,error){
	var v Session
	n:=now.Unix()
	err:=q.QueryRowContext(ctx,`SELECT s.id,s.user_id,s.created_at,s.expires_at,s.last_seen,s.authenticated_at
FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND u.enabled=1 AND s.expires_at>? AND s.last_seen>? AND s.created_at<=? AND s.last_seen<=? AND s.authenticated_at<=?`,hash,n,n-int64(SessionIdle/time.Second),n,n,n).Scan(&v.ID,&v.UserID,&v.CreatedAt,&v.ExpiresAt,&v.LastSeen,&v.AuthenticatedAt)
	if errors.Is(err,sql.ErrNoRows){err=ErrDenied}
	return v,err
}

func(s *Store) AuthenticateSession(ctx context.Context,hash []byte,now time.Time)(Session,error){
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return Session{},err};defer tx.Rollback()
	v,err:=validSession(ctx,tx,hash,now);if err!=nil{return v,err}
	if now.Unix()-v.LastSeen>=60{
		v.LastSeen=now.Unix()
		if _,err=tx.ExecContext(ctx,"UPDATE sessions SET last_seen=? WHERE token_hash=?",v.LastSeen,hash);err!=nil{return Session{},err}
	}
	return v,tx.Commit()
}

func hasPermission(ctx context.Context,q queryer,id string,p security.Permission)bool{
	var yes int
	err:=q.QueryRowContext(ctx,`SELECT EXISTS(SELECT 1 FROM users u JOIN user_roles r ON u.id=r.user_id JOIN permissions p ON p.role_id=r.role_id WHERE u.id=? AND u.enabled=1 AND p.permission=?)`,id,p).Scan(&yes)
	return err==nil&&yes==1
}
func(s *Store) Allow(ctx context.Context,p security.Principal,permission security.Permission)bool{
	return p.Kind==security.Human&&p.Valid()&&hasPermission(ctx,s.db,p.ID,permission)
}

func requireActor(ctx context.Context,tx *sql.Tx,a SessionActor,p security.Permission,recent bool,now time.Time)(Session,error){
	v,err:=validSession(ctx,tx,a.TokenHash,now)
	if err!=nil||v.UserID!=a.UserID{return Session{},ErrDenied}
	if p!=""&&!hasPermission(ctx,tx,a.UserID,p){return Session{},ErrDenied}
	if recent&&now.Unix()-v.AuthenticatedAt>=int64(ReauthLifetime/time.Second){return Session{},ErrReauthenticate}
	return v,nil
}

func(s *Store) Reauthenticate(ctx context.Context,a SessionActor,expectedHash string,now time.Time)error{
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	v,err:=requireActor(ctx,tx,a,"",false,now);if err!=nil{return err}
	c,err:=credential(ctx,tx,"SELECT id,password_hash,enabled FROM users WHERE id=?",a.UserID)
	if err!=nil||c.PasswordHash!=expectedHash||!c.Enabled{return ErrDenied}
	if _,err=tx.ExecContext(ctx,"UPDATE sessions SET authenticated_at=? WHERE token_hash=?",now.Unix(),a.TokenHash);err!=nil{return err}
	if err=audit(ctx,tx,now,"human",a.UserID,"session.reauthenticate",v.ID,"success");err!=nil{return err}
	return tx.Commit()
}

func(s *Store) Logout(ctx context.Context,a SessionActor,now time.Time)error{
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	v,err:=requireActor(ctx,tx,a,"",false,now);if err!=nil{return err}
	if _,err=tx.ExecContext(ctx,"DELETE FROM sessions WHERE token_hash=?",a.TokenHash);err!=nil{return err}
	if err=audit(ctx,tx,now,"human",a.UserID,"session.logout",v.ID,"success");err!=nil{return err}
	return tx.Commit()
}

const userColumns="u.id,u.username,u.enabled,r.role_id,u.created_at,u.last_login,u.failed_logins"
const userJoin=" FROM users u JOIN user_roles r ON u.id=r.user_id "
func scanUser(row interface{Scan(...any)error})(User,error){
	var u User
	err:=row.Scan(&u.ID,&u.Username,&u.Enabled,&u.Role,&u.CreatedAt,&u.LastLogin,&u.FailedLogins)
	if errors.Is(err,sql.ErrNoRows){err=ErrNotFound}
	return u,err
}
func userByID(ctx context.Context,q queryer,id string)(User,error){
	return scanUser(q.QueryRowContext(ctx,"SELECT "+userColumns+userJoin+"WHERE u.id=?",id))
}
func(s *Store) User(ctx context.Context,id string)(User,error){return userByID(ctx,s.db,id)}
func(s *Store) ListUsers(ctx context.Context,after string,limit int)([]User,error){
	rows,err:=s.db.QueryContext(ctx,"SELECT "+userColumns+userJoin+"WHERE u.id>? ORDER BY u.id LIMIT ?",after,boundedLimit(limit));if err!=nil{return nil,err};defer rows.Close()
	out:=[]User{}
	for rows.Next(){u,e:=scanUser(rows);if e!=nil{return nil,e};out=append(out,u)}
	return out,rows.Err()
}

// Security administrators may administer only lower-privilege users. Only a
// full administrator can change roles or manage privileged accounts.
func manageable(actor,target string)bool{
	return actor==security.Administrator || actor==security.SecurityAdministrator&&(target==security.Viewer||target==security.Operator)
}
func(s *Store) CreateUser(ctx context.Context,a SessionActor,id,name,role,passwordHash string,now time.Time)(User,error){
	if !security.ValidUsername(name)||!security.ValidRole(role)||id==""||passwordHash==""{return User{},ErrUserConflict}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return User{},err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.UserWrite,true,now);err!=nil{return User{},err}
	actor,err:=userByID(ctx,tx,a.UserID);if err!=nil||!manageable(actor.Role,role){return User{},ErrDenied}
	var exists int
	if err=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM users WHERE username=? OR id=?)",name,id).Scan(&exists);err!=nil{return User{},err}
	if exists==1{return User{},ErrUserConflict}
	if _,err=tx.ExecContext(ctx,"INSERT INTO users(id,username,password_hash,enabled,created_at) VALUES (?,?,?,1,?)",id,name,passwordHash,now.UTC().Format(time.RFC3339Nano));err!=nil{return User{},err}
	if _,err=tx.ExecContext(ctx,"INSERT INTO user_roles VALUES (?,?)",id,role);err!=nil{return User{},err}
	if err=audit(ctx,tx,now,"human",a.UserID,"user.create",id,"success");err!=nil{return User{},err}
	u,err:=userByID(ctx,tx,id);if err!=nil{return u,err}
	return u,tx.Commit()
}

type UserUpdate struct {
	Enabled *bool `json:"enabled,omitempty"`
	Role *string `json:"role,omitempty"`
	Username *string `json:"username,omitempty"`
}
func(s *Store) UpdateUser(ctx context.Context,a SessionActor,id string,update UserUpdate,now time.Time)(User,error){
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return User{},err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.UserWrite,true,now);err!=nil{return User{},err}
	u,err:=userByID(ctx,tx,id);if err!=nil{return u,err}
	actor,err:=userByID(ctx,tx,a.UserID);if err!=nil||!manageable(actor.Role,u.Role){return User{},ErrDenied}
	role,enabled,name:=u.Role,u.Enabled,u.Username
	if update.Role!=nil{
		if !hasPermission(ctx,tx,a.UserID,security.RoleWrite){return User{},ErrDenied}
		if !security.ValidRole(*update.Role){return User{},ErrUserConflict};role=*update.Role
	}
	if update.Enabled!=nil{enabled=*update.Enabled}
	if update.Username!=nil{
		if !security.ValidUsername(*update.Username){return User{},ErrUserConflict}
		var exists int
		if err=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM users WHERE username=? AND id<>?)",*update.Username,id).Scan(&exists);err!=nil{return User{},err}
		if exists==1{return User{},ErrUserConflict};name=*update.Username
	}
	if u.Role==security.Administrator&&u.Enabled&&(!enabled||role!=security.Administrator){
		var count int
		if err=tx.QueryRowContext(ctx,"SELECT count(*) FROM users u JOIN user_roles r ON u.id=r.user_id WHERE u.enabled=1 AND r.role_id=? AND u.id<>?",security.Administrator,id).Scan(&count);err!=nil{return User{},err}
		if count==0{return User{},ErrUserConflict}
	}
	if _,err=tx.ExecContext(ctx,"UPDATE users SET username=?,enabled=? WHERE id=?",name,enabled,id);err!=nil{return User{},err}
	if role!=u.Role{
		if _,err=tx.ExecContext(ctx,"DELETE FROM user_roles WHERE user_id=?",id);err!=nil{return User{},err}
		if _,err=tx.ExecContext(ctx,"INSERT INTO user_roles VALUES (?,?)",id,role);err!=nil{return User{},err}
	}
	if !enabled||role!=u.Role||name!=u.Username{
		if _,err=tx.ExecContext(ctx,"DELETE FROM sessions WHERE user_id=?",id);err!=nil{return User{},err}
	}
	if err=audit(ctx,tx,now,"human",a.UserID,"user.update",id,"success");err!=nil{return User{},err}
	u,err=userByID(ctx,tx,id);if err!=nil{return u,err}
	return u,tx.Commit()
}

func(s *Store) ChangePassword(ctx context.Context,a SessionActor,id,expectedHash,newHash string,self bool,now time.Time)error{
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	permission:=security.UserWrite
	if self{permission=""}
	if _,err=requireActor(ctx,tx,a,permission,!self,now);err!=nil{return err}
	if self{
		if id!=a.UserID{return ErrDenied}
		c,e:=credential(ctx,tx,"SELECT id,password_hash,enabled FROM users WHERE id=?",id)
		if e!=nil||!c.Enabled||c.PasswordHash!=expectedHash{return ErrDenied}
	}else{
		actor,e:=userByID(ctx,tx,a.UserID);if e!=nil{return e}
		target,e:=userByID(ctx,tx,id);if e!=nil{return e}
		if !manageable(actor.Role,target.Role)||id==a.UserID{return ErrDenied}
	}
	if _,err=tx.ExecContext(ctx,"UPDATE users SET password_hash=?,failed_logins=0 WHERE id=?",newHash,id);err!=nil{return err}
	if _,err=tx.ExecContext(ctx,"DELETE FROM sessions WHERE user_id=?",id);err!=nil{return err}
	action:="user.password.reset";if self{action="user.password.change"}
	if err=audit(ctx,tx,now,"human",a.UserID,action,id,"success");err!=nil{return err}
	return tx.Commit()
}

func boundedLimit(n int)int{if n<1||n>100{return 100};return n}
