package management

import (
	"errors"
 "context"
 "crypto/x509"
 "github.com/fredsm/conflux-service-hub/internal/storage"
 "github.com/fredsm/conflux-service-hub/internal/transfer"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/dataplane"
 "github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/store"
 "github.com/fredsm/conflux-service-hub/internal/observability"
 "github.com/fredsm/conflux-service-hub/internal/reliability"
)

const sessionCookie="__Host-conflux-session"

type HumanAuth struct {
 admission *reliability.Gate
 processSampler observability.Sampler
 processingReserved func()int
 processingLimit int
 remoteAgentTrust *x509.CertPool
 remoteAgentSince time.Time
 softwareAcquisition *store.AcquisitionManager
 softwareDeployment bool
	plane *dataplane.Manager
 storageCheck func(context.Context,string)(storage.Status,error)
 transfers *transfer.Manager
 orchestrator *orchestrator.Manager
 vault *store.Vault
	db *store.Store
	limiter *security.PasswordLimiter
	machineLimiter *security.MachineLimiter
	dummyHash string
	minPassword int
	now func()time.Time
}

func NewHumanAuth(db *store.Store, minimum ...int)(*HumanAuth,error){
	min:=12
	if len(minimum)>0{min=minimum[0]}
	if min<12||min>128{return nil,errors.New("password minimum must be between 12 and 128 bytes")}
	dummy,err:=security.HashPassword([]byte("internal dummy verifier for unknown accounts"))
	if err!=nil{return nil,err}
	return &HumanAuth{db:db,limiter:security.NewPasswordLimiter(),machineLimiter:security.NewMachineLimiter(),dummyHash:dummy,minPassword:min,now:time.Now},nil
}

func token(r *http.Request)(string,[]byte,bool){
	if !secureRequest(r){return "",nil,false}
	cookies:=r.CookiesNamed(sessionCookie)
 if len(cookies)!=1{return "",nil,false}
 c:=cookies[0]
 hash,ok:=security.TokenHash(c.Value)
 return c.Value,hash,ok
}
func(h *HumanAuth) Authenticate(r *http.Request)(security.Principal,bool){
	if len(r.Header.Values("Authorization"))!=0{return security.Principal{},false}
	_,hash,ok:=token(r);if !ok{return security.Principal{},false}
	v,err:=h.db.AuthenticateSession(r.Context(),hash,h.now())
	if err!=nil{return security.Principal{},false}
	return security.Principal{Kind:security.Human,ID:v.UserID},true
}
func actor(r *http.Request)store.SessionActor{
	p,_:=security.FromContext(r.Context())
	_,hash,_:=token(r)
	return store.SessionActor{UserID:p.ID,TokenHash:hash}
}

func sameOrigin(r *http.Request)bool{
	if !secureRequest(r){return false}
	sites:=r.Header.Values("Sec-Fetch-Site")
 if len(sites)>1||(len(sites)==1&&sites[0]!="same-origin"&&sites[0]!="none"){return false}
	origins:=r.Header.Values("Origin")
	return len(origins)==0||(len(origins)==1&&origins[0]=="https://"+r.Host)
}
func csrf(w http.ResponseWriter,r *http.Request)bool{
	raw,_,ok:=token(r)
	proof:=r.Header.Values("X-CSRF-Token")
 if !ok||!sameOrigin(r)||len(proof)!=1||!security.ValidCSRF(raw,proof[0]){
		writeError(w,r,403,"csrf_rejected")
		return false
	}
	return true
}
func setSessionCookie(w http.ResponseWriter,value string,expires time.Time){
	http.SetCookie(w,&http.Cookie{Name:sessionCookie,Value:value,Path:"/",Secure:true,HttpOnly:true,SameSite:http.SameSiteStrictMode,Expires:expires,MaxAge:int(store.SessionLifetime/time.Second)})
}
func clearSessionCookie(w http.ResponseWriter){
	http.SetCookie(w,&http.Cookie{Name:sessionCookie,Value:"",Path:"/",Secure:true,HttpOnly:true,SameSite:http.SameSiteStrictMode,Expires:time.Unix(1,0),MaxAge:-1})
}
func peer(r *http.Request)string{
	ip,_,err:=net.SplitHostPort(r.RemoteAddr)
	if err!=nil{return "unknown"}
	return ip
}
func(h *HumanAuth) acquire(w http.ResponseWriter,r *http.Request,name string)(func(),bool){
	release,ok:=h.limiter.Acquire(h.now(),peer(r),strings.ToLower(name))
	if !ok {
		w.Header().Set("Retry-After","60")
		writeError(w,r,429,"password_rate_limited")
	}
	return release,ok
}
func(h *HumanAuth) fail(w http.ResponseWriter,r *http.Request,id string){
	if err:=h.db.RecordLoginFailure(r.Context(),id,h.now());err!=nil{
		writeError(w,r,503,"security_store_unavailable");return
	}
	writeError(w,r,401,"invalid_credentials")
}
func(h *HumanAuth) login(w http.ResponseWriter,r *http.Request){
	if !secureRequest(r){writeError(w,r,426,"https_required");return}
 if len(r.Header.Values("Authorization"))!=0{writeError(w,r,401,"authentication_required");return}
 if !sameOrigin(r){writeError(w,r,403,"csrf_rejected");return}
	var body struct{Username string `json:"username"`;Password string `json:"password"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	if !security.ValidUsername(body.Username)||len(body.Password)>1024||len(body.Password)==0{writeError(w,r,401,"invalid_credentials");return}
	release,ok:=h.acquire(w,r,body.Username);if !ok{return};defer release()
	c,err:=h.db.CredentialByName(r.Context(),body.Username)
	if err!=nil&&!errors.Is(err,store.ErrNotFound){writeError(w,r,503,"security_store_unavailable");return}
	hash:=h.dummyHash;if err==nil{hash=c.PasswordHash}
	pw:=[]byte(body.Password);defer clear(pw)
	if !security.VerifyPassword(pw,hash)||err!=nil||!c.Enabled{h.fail(w,r,c.UserID);return}
	raw,err:=security.RandomToken();if err!=nil{writeError(w,r,503,"security_unavailable");return}
	id,err:=security.RandomToken();if err!=nil{writeError(w,r,503,"security_unavailable");return}
	digest,_:=security.TokenHash(raw)
	v,err:=h.db.CompleteLogin(r.Context(),c,id,digest,h.now())
	if errors.Is(err,store.ErrDenied){h.fail(w,r,c.UserID);return}
	if err!=nil{h.storeError(w,r,err,"login",c.UserID);return}
	setSessionCookie(w,raw,time.Unix(v.ExpiresAt,0))
	writeJSON(w,map[string]any{"session":v,"csrf_token":security.CSRFToken(raw)})
}

func(h *HumanAuth) storeError(w http.ResponseWriter,r *http.Request,err error,action,id string){
	switch {
	case errors.Is(err,store.ErrDenied):
		if id!=""&&h.db.AuditDenied(r.Context(),id,action,h.now())!=nil{writeError(w,r,503,"security_store_unavailable");return}
		writeError(w,r,403,"permission_denied")
	case errors.Is(err,store.ErrReauthenticate):
		writeError(w,r,403,"reauthentication_required")
	case errors.Is(err,store.ErrNotFound):
		writeError(w,r,404,"not_found")
	case errors.Is(err,store.ErrClientInvalid),errors.Is(err,store.ErrVaultInvalid):
		writeError(w,r,400,"invalid_configuration")
	case errors.Is(err,store.ErrUserConflict),errors.Is(err,store.ErrClientConflict),errors.Is(err,store.ErrVaultConflict):
		writeError(w,r,409,"conflict")
	case errors.Is(err,store.ErrSessionLimit):
		writeError(w,r,409,"session_limit")
	default:
		writeError(w,r,503,"security_store_unavailable")
	}
}
func(h *HumanAuth) me(w http.ResponseWriter,r *http.Request){
	a:=actor(r)
	u,err:=h.db.User(r.Context(),a.UserID)
	if err!=nil{h.storeError(w,r,err,"user.self",a.UserID);return}
	v,err:=h.db.AuthenticateSession(r.Context(),a.TokenHash,h.now())
	if err!=nil{writeError(w,r,401,"authentication_required");return}
	raw,_,_:=token(r)
	writeJSON(w,map[string]any{"user":u,"session":v,"csrf_token":security.CSRFToken(raw)})
}
func(h *HumanAuth) logout(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	if err:=h.db.Logout(r.Context(),a,h.now());err!=nil{h.storeError(w,r,err,"session.logout",a.UserID);return}
	clearSessionCookie(w);w.WriteHeader(204)
}
func(h *HumanAuth) verifyCurrent(w http.ResponseWriter,r *http.Request,a store.SessionActor,password string)(string,bool){
	c,err:=h.db.CredentialByID(r.Context(),a.UserID)
	if err!=nil{h.storeError(w,r,err,"password.verify",a.UserID);return "",false}
	pw:=[]byte(password);defer clear(pw)
	if !c.Enabled||!security.VerifyPassword(pw,c.PasswordHash){
		if err=h.db.AuditDenied(r.Context(),a.UserID,"password.verify",h.now());err!=nil{writeError(w,r,503,"security_store_unavailable");return "",false}
		writeError(w,r,401,"invalid_credentials");return "",false
	}
	return c.PasswordHash,true
}
func(h *HumanAuth) reauthenticate(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body struct{Password string `json:"password"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	release,ok:=h.acquire(w,r,a.UserID);if !ok{return};defer release()
	old,ok:=h.verifyCurrent(w,r,a,body.Password);if !ok{return}
	if err:=h.db.Reauthenticate(r.Context(),a,old,h.now());err!=nil{h.storeError(w,r,err,"session.reauthenticate",a.UserID);return}
	w.WriteHeader(204)
}

func(h *HumanAuth) validPassword(p string)bool{return len(p)>=h.minPassword&&len(p)<=1024}
func(h *HumanAuth) hashNew(w http.ResponseWriter,r *http.Request,p string)(string,bool){
	if !h.validPassword(p){writeError(w,r,400,"invalid_password");return "",false}
	b:=[]byte(p);defer clear(b)
	hash,err:=security.HashPassword(b)
	if err!=nil{writeError(w,r,503,"security_unavailable");return "",false};return hash,true
}
func(h *HumanAuth) changePassword(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body struct{Current string `json:"current_password"`;New string `json:"new_password"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	if !h.validPassword(body.New){writeError(w,r,400,"invalid_password");return}
	release,ok:=h.acquire(w,r,a.UserID);if !ok{return};defer release()
	old,ok:=h.verifyCurrent(w,r,a,body.Current);if !ok{return}
	hash,ok:=h.hashNew(w,r,body.New);if !ok{return}
	if err:=h.db.ChangePassword(r.Context(),a,a.UserID,old,hash,true,h.now());err!=nil{h.storeError(w,r,err,"user.password.change",a.UserID);return}
	clearSessionCookie(w);w.WriteHeader(204)
}

func page(w http.ResponseWriter,r *http.Request)(int,string,bool){
	limit:=50;after:=r.URL.Query().Get("after")
	if len(after)>128{writeError(w,r,400,"invalid_cursor");return 0,"",false}
	if v:=r.URL.Query().Get("limit");v!=""{
		n,e:=strconv.Atoi(v);if e!=nil||n<1||n>100{writeError(w,r,400,"invalid_limit");return 0,"",false};limit=n
	}
	return limit,after,true
}
func(h *HumanAuth) users(w http.ResponseWriter,r *http.Request){
	limit,after,ok:=page(w,r);if !ok{return}
	us,err:=h.db.ListUsers(r.Context(),after,limit)
	if err!=nil{h.storeError(w,r,err,"user.list",actor(r).UserID);return}
	next:="";if len(us)==limit{next=us[len(us)-1].ID}
	writeJSON(w,map[string]any{"items":us,"next_cursor":next})
}
func(h *HumanAuth) createUser(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body struct{Username string `json:"username"`;Role string `json:"role"`;Password string `json:"password"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	if !security.ValidUsername(body.Username)||!security.ValidRole(body.Role){writeError(w,r,400,"invalid_user");return}
	release,ok:=h.acquire(w,r,a.UserID);if !ok{return};defer release()
	hash,ok:=h.hashNew(w,r,body.Password);if !ok{return}
	id,err:=security.RandomToken();if err!=nil{writeError(w,r,503,"security_unavailable");return}
	u,err:=h.db.CreateUser(r.Context(),a,id,body.Username,body.Role,hash,h.now())
	if err!=nil{h.storeError(w,r,err,"user.create",a.UserID);return}
	w.Header().Set("Content-Type","application/json");w.WriteHeader(201);writeJSON(w,u)
}
func(h *HumanAuth) updateUser(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body store.UserUpdate
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	if body.Enabled==nil&&body.Role==nil&&body.Username==nil{writeError(w,r,400,"invalid_user");return}
	u,err:=h.db.UpdateUser(r.Context(),a,r.PathValue("id"),body,h.now())
	if err!=nil{h.storeError(w,r,err,"user.update",a.UserID);return}
	writeJSON(w,u)
}
func(h *HumanAuth) resetPassword(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body struct{Password string `json:"new_password"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	release,ok:=h.acquire(w,r,a.UserID);if !ok{return};defer release()
	hash,ok:=h.hashNew(w,r,body.Password);if !ok{return}
	if err:=h.db.ChangePassword(r.Context(),a,r.PathValue("id"),"",hash,false,h.now());err!=nil{h.storeError(w,r,err,"user.password.reset",a.UserID);return}
	w.WriteHeader(204)
}
func(h *HumanAuth) sessions(all bool)http.HandlerFunc{
	return func(w http.ResponseWriter,r *http.Request){
		limit,after,ok:=page(w,r);if !ok{return};a:=actor(r)
		rows,err:=h.db.ListSessions(r.Context(),a,all,after,limit,h.now())
		if err!=nil{h.storeError(w,r,err,"session.list",a.UserID);return}
		next:="";if len(rows)==limit{next=rows[len(rows)-1].ID}
		writeJSON(w,map[string]any{"items":rows,"next_cursor":next})
	}
}
func(h *HumanAuth) revoke(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	if err:=h.db.RevokeSession(r.Context(),a,r.PathValue("id"),h.now());err!=nil{h.storeError(w,r,err,"session.revoke",a.UserID);return}
	w.WriteHeader(204)
}
func(h *HumanAuth) revokeUserSessions(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	if err:=h.db.RevokeUserSessions(r.Context(),a,r.PathValue("id"),h.now());err!=nil{h.storeError(w,r,err,"session.revoke_all",a.UserID);return}
	if a.UserID==r.PathValue("id"){clearSessionCookie(w)}
	w.WriteHeader(204)
}
func(h *HumanAuth) audit(w http.ResponseWriter,r *http.Request){
	limit,after,ok:=page(w,r);if !ok{return}
	var before int64
	if after!=""{n,e:=strconv.ParseInt(after,10,64);if e!=nil||n<1{writeError(w,r,400,"invalid_cursor");return};before=n}
	rows,err:=h.db.ListAudit(r.Context(),before,limit)
	if err!=nil{h.storeError(w,r,err,"audit.list",actor(r).UserID);return}
	next:="";if len(rows)==limit{next=strconv.FormatInt(rows[len(rows)-1].ID,10)}
	writeJSON(w,map[string]any{"items":rows,"next_cursor":next})
}

type protectFunc func(security.Permission,http.HandlerFunc)http.HandlerFunc

func(h *HumanAuth) register(mux *http.ServeMux,protect protectFunc){
	const root="/management/v1"
	mux.HandleFunc("GET "+root+"/auth/setup",h.setupStatus)
	mux.HandleFunc("POST "+root+"/auth/setup",h.setupAdmin)
	mux.HandleFunc("POST "+root+"/auth/login",h.login)
	mux.HandleFunc("GET "+root+"/auth/me",protect("",h.me))
	mux.HandleFunc("POST "+root+"/auth/logout",protect("",h.logout))
	mux.HandleFunc("POST "+root+"/auth/reauthenticate",protect("",h.reauthenticate))
	mux.HandleFunc("POST "+root+"/auth/password",protect("",h.changePassword))
	mux.HandleFunc("GET "+root+"/auth/sessions",protect("",h.sessions(false)))
	mux.HandleFunc("GET "+root+"/users",protect(security.UserRead,h.users))
	mux.HandleFunc("POST "+root+"/users",protect(security.UserWrite,h.createUser))
	mux.HandleFunc("PATCH "+root+"/users/{id}",protect(security.UserWrite,h.updateUser))
	mux.HandleFunc("POST "+root+"/users/{id}/password",protect(security.UserWrite,h.resetPassword))
	mux.HandleFunc("GET "+root+"/users/{id}",protect(security.UserRead,func(w http.ResponseWriter,r *http.Request){
		u,err:=h.db.User(r.Context(),r.PathValue("id"));if err!=nil{h.storeError(w,r,err,"user.read",actor(r).UserID);return};writeJSON(w,u)
	}))
	mux.HandleFunc("DELETE "+root+"/users/{id}/sessions",protect(security.SessionRevoke,h.revokeUserSessions))
	mux.HandleFunc("GET "+root+"/roles",protect(security.UserRead,func(w http.ResponseWriter,r *http.Request){writeJSON(w,security.Roles())}))
	mux.HandleFunc("GET "+root+"/sessions",protect(security.SessionRead,h.sessions(true)))
	mux.HandleFunc("DELETE "+root+"/sessions/{id}",protect("",h.revoke))
	mux.HandleFunc("GET "+root+"/audit",protect(security.AuditRead,h.audit))
}
