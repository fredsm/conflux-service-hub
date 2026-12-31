package management

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

// Only explicitly listed read routes accept machine tokens. Human
// administration routes keep the cookie/CSRF/RBAC gate and never fall back.
func(h *HumanAuth) machineRead(resource string,human http.HandlerFunc,fn http.HandlerFunc)http.HandlerFunc{
	return func(w http.ResponseWriter,r *http.Request){
		if len(r.Header.Values("Authorization"))==0{human(w,r);return}
		if !secureRequest(r){writeError(w,r,401,"authentication_required");return}
		if !h.machineLimiter.Allow(h.now(),peer(r)){w.Header().Set("Retry-After","60");writeError(w,r,429,"client_rate_limited");return}
		// No ambiguous mixed cookie + bearer or duplicate Authorization headers.
		values:=r.Header.Values("Authorization")
		if len(r.CookiesNamed(sessionCookie))!=0||len(values)!=1{writeError(w,r,401,"authentication_required");return}
		scheme,raw,ok:=strings.Cut(values[0]," ")
		if !ok||!strings.EqualFold(scheme,"Bearer"){writeError(w,r,401,"authentication_required");return}
		hash,ok:=security.ClientTokenHash(raw)
		if !ok{writeError(w,r,401,"authentication_required");return}
		request:=security.AccessRequest{Scope:security.Scope{Resource:resource,Action:"read"},Method:r.Method}
		p,decision,err:=h.db.AuthorizeClientToken(r.Context(),hash,request,h.now())
		if err!=nil{writeError(w,r,503,"security_store_unavailable");return}
		if !p.Valid()||p.Kind!=security.Client{writeError(w,r,401,"authentication_required");return}
		if !decision.Allowed{writeError(w,r,403,"permission_denied");return}
		fn(w,r.WithContext(security.WithPrincipal(r.Context(),p)))
	}
}
func(h *HumanAuth) clientList(w http.ResponseWriter,r *http.Request){
	limit,after,ok:=page(w,r);if !ok{return}
	rows,err:=h.db.ListClients(r.Context(),after,limit);if err!=nil{h.storeError(w,r,err,"client.list",actor(r).UserID);return}
	next:="";if len(rows)==limit{next=rows[len(rows)-1].ID}
	writeJSON(w,map[string]any{"items":rows,"next_cursor":next})
}
func(h *HumanAuth) clientGet(w http.ResponseWriter,r *http.Request){
	c,err:=h.db.Client(r.Context(),r.PathValue("id"));if err!=nil{h.storeError(w,r,err,"client.read",actor(r).UserID);return};writeJSON(w,c)
}
func(h *HumanAuth) clientCreate(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body struct{ID string `json:"id"`;Name string `json:"name"`;Description string `json:"description"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	c,err:=h.db.CreateClient(r.Context(),a,body.ID,body.Name,body.Description,h.now());if err!=nil{h.storeError(w,r,err,"client.create",a.UserID);return}
	w.Header().Set("Content-Type","application/json");w.WriteHeader(201);writeJSON(w,c)
}
func(h *HumanAuth) clientUpdate(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body store.ClientUpdate
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	c,err:=h.db.UpdateClient(r.Context(),a,r.PathValue("id"),body,h.now());if err!=nil{h.storeError(w,r,err,"client.update",a.UserID);return};writeJSON(w,c)
}
func(h *HumanAuth) credentialList(w http.ResponseWriter,r *http.Request){
	limit,after,ok:=page(w,r);if !ok{return}
	rows,err:=h.db.ListClientCredentials(r.Context(),r.PathValue("id"),after,limit);if err!=nil{h.storeError(w,r,err,"client.credential.list",actor(r).UserID);return}
	next:="";if len(rows)==limit{next=rows[len(rows)-1].ID}
	writeJSON(w,map[string]any{"items":rows,"next_cursor":next})
}
func credentialTTL(seconds *int64)(time.Duration,bool){
	if seconds==nil{return 30*24*time.Hour,true}
	if *seconds<60||*seconds>365*24*60*60{return 0,false}
	return time.Duration(*seconds)*time.Second,true
}
func(h *HumanAuth) credentialIssue(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body struct{Label string `json:"label"`;ExpiresIn *int64 `json:"expires_in_seconds"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	ttl,ok:=credentialTTL(body.ExpiresIn);if !ok{writeError(w,r,400,"invalid_expiration");return}
	out,err:=h.db.IssueClientCredential(r.Context(),a,r.PathValue("id"),body.Label,ttl,h.now());if err!=nil{h.storeError(w,r,err,"client.credential.issue",a.UserID);return}
	w.Header().Set("Content-Type","application/json");w.WriteHeader(201);writeJSON(w,out)
}
func(h *HumanAuth) credentialRotate(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var body struct{ExpiresIn *int64 `json:"expires_in_seconds"`;RevokePrevious bool `json:"revoke_previous"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	ttl,ok:=credentialTTL(body.ExpiresIn);if !ok{writeError(w,r,400,"invalid_expiration");return}
	out,err:=h.db.RotateClientCredential(r.Context(),a,r.PathValue("id"),r.PathValue("credential"),ttl,body.RevokePrevious,h.now());if err!=nil{h.storeError(w,r,err,"client.credential.rotate",a.UserID);return}
	w.Header().Set("Content-Type","application/json");w.WriteHeader(201);writeJSON(w,out)
}
func(h *HumanAuth) credentialRevoke(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	if err:=h.db.RevokeClientCredential(r.Context(),a,r.PathValue("id"),r.PathValue("credential"),h.now());err!=nil{h.storeError(w,r,err,"client.credential.revoke",a.UserID);return};w.WriteHeader(204)
}
func(h *HumanAuth) policyList(w http.ResponseWriter,r *http.Request){
	limit,after,ok:=page(w,r);if !ok{return}
	rows,err:=h.db.ListPolicies(r.Context(),after,limit);if err!=nil{h.storeError(w,r,err,"policy.list",actor(r).UserID);return}
	next:="";if len(rows)==limit{next=rows[len(rows)-1].ID}
	writeJSON(w,map[string]any{"items":rows,"next_cursor":next})
}
func(h *HumanAuth) policyGet(w http.ResponseWriter,r *http.Request){
	p,err:=h.db.Policy(r.Context(),r.PathValue("id"));if err!=nil{h.storeError(w,r,err,"policy.read",actor(r).UserID);return};writeJSON(w,p)
}
func(h *HumanAuth) policyPut(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var change store.PolicyChange
	if status,code:=DecodeJSON(w,r,&change);status!=0{writeError(w,r,status,code);return}
	p,err:=h.db.PutPolicy(r.Context(),a,r.PathValue("id"),change,h.now());if err!=nil{h.storeError(w,r,err,"policy.put",a.UserID);return}
	if change.ExpectedRevision==0{w.Header().Set("Content-Type","application/json");w.WriteHeader(201)}
	writeJSON(w,p)
}
func(h *HumanAuth) policyDelete(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	revision,err:=strconv.ParseInt(r.URL.Query().Get("expected_revision"),10,64);if err!=nil||revision<1{writeError(w,r,400,"invalid_revision");return}
	if err=h.db.DeletePolicy(r.Context(),a,r.PathValue("id"),revision,h.now());err!=nil{h.storeError(w,r,err,"policy.delete",a.UserID);return};w.WriteHeader(204)
}
func(h *HumanAuth) policySimulate(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return};a:=actor(r)
	var input store.ClientSimulation
	if status,code:=DecodeJSON(w,r,&input);status!=0{writeError(w,r,status,code);return}
	out,err:=h.db.SimulateClientPolicy(r.Context(),a,input,h.now());if err!=nil{h.storeError(w,r,err,"policy.simulate",a.UserID);return};writeJSON(w,out)
}
func(h *HumanAuth) registerClients(mux *http.ServeMux,protect protectFunc){
	const root="/management/v1"
	mux.HandleFunc("GET "+root+"/clients",protect(security.ClientWrite,h.clientList))
	mux.HandleFunc("POST "+root+"/clients",protect(security.ClientWrite,h.clientCreate))
	mux.HandleFunc("GET "+root+"/clients/{id}",protect(security.ClientWrite,h.clientGet))
	mux.HandleFunc("PATCH "+root+"/clients/{id}",protect(security.ClientWrite,h.clientUpdate))
	mux.HandleFunc("PUT "+root+"/clients/{id}/policies/{policy}",protect(security.ClientWrite,h.clientPolicyAssign))
	mux.HandleFunc("DELETE "+root+"/clients/{id}/policies/{policy}",protect(security.ClientWrite,h.clientPolicyAssign))
	mux.HandleFunc("GET "+root+"/clients/{id}/credentials",protect(security.ClientWrite,h.credentialList))
	mux.HandleFunc("POST "+root+"/clients/{id}/credentials",protect(security.ClientWrite,h.credentialIssue))
	mux.HandleFunc("POST "+root+"/clients/{id}/credentials/{credential}/rotate",protect(security.ClientWrite,h.credentialRotate))
	mux.HandleFunc("DELETE "+root+"/clients/{id}/credentials/{credential}",protect(security.ClientWrite,h.credentialRevoke))
	mux.HandleFunc("GET "+root+"/clients/{id}/certificates",protect(security.ClientWrite,h.certificateList))
	mux.HandleFunc("POST "+root+"/clients/{id}/certificates",protect(security.ClientWrite,h.certificateEnroll))
	mux.HandleFunc("DELETE "+root+"/clients/{id}/certificates/{fingerprint}",protect(security.ClientWrite,h.certificateRevoke))
	mux.HandleFunc("GET "+root+"/clients/{id}/ssh-keys",protect(security.ClientWrite,h.sshKeyList))
	mux.HandleFunc("POST "+root+"/clients/{id}/ssh-keys",protect(security.ClientWrite,h.sshKeyEnroll))
	mux.HandleFunc("DELETE "+root+"/clients/{id}/ssh-keys/{fingerprint}",protect(security.ClientWrite,h.sshKeyRevoke))
	mux.HandleFunc("GET "+root+"/policies",protect(security.PolicyWrite,h.policyList))
	mux.HandleFunc("GET "+root+"/policies/{id}",protect(security.PolicyWrite,h.policyGet))
	mux.HandleFunc("PUT "+root+"/policies/{id}",protect(security.PolicyWrite,h.policyPut))
	mux.HandleFunc("DELETE "+root+"/policies/{id}",protect(security.PolicyWrite,h.policyDelete))
	mux.HandleFunc("POST "+root+"/policies/simulate",protect(security.PolicyWrite,h.policySimulate))
}

func(h *HumanAuth) clientPolicyAssign(w http.ResponseWriter,r *http.Request){
 if !csrf(w,r){return}
 a:=actor(r)
 if err:=h.db.SetClientPolicy(r.Context(),a,r.PathValue("id"),r.PathValue("policy"),r.Method==http.MethodPut,h.now());err!=nil{h.storeError(w,r,err,"client.policy.assign",a.UserID);return}
 w.WriteHeader(http.StatusNoContent)
}
