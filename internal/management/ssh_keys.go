package management

import (
	"net/http"
	"github.com/fredsm/conflux-service-hub/internal/store"
)
func(h *HumanAuth) sshKeyList(w http.ResponseWriter,r *http.Request){
	limit,after,ok:=page(w,r);if !ok{return}
	rows,e:=h.db.ListSSHKeys(r.Context(),r.PathValue("id"),after,limit);if e!=nil{h.storeError(w,r,e,"client.ssh-key.list",actor(r).UserID);return}
	next:="";if len(rows)==limit{next=rows[len(rows)-1].Fingerprint}
	writeJSON(w,map[string]any{"items":rows,"next_cursor":next})
}
func(h *HumanAuth) sshKeyEnroll(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return}
	var body struct{store.SSHKeyEnrollment;ExpiresIn *int64 `json:"expires_in_seconds"`}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	ttl,ok:=credentialTTL(body.ExpiresIn);if !ok{writeError(w,r,400,"invalid_expiration");return}
	out,e:=h.db.EnrollSSHKey(r.Context(),actor(r),r.PathValue("id"),body.SSHKeyEnrollment,ttl,h.now())
	if e!=nil{h.storeError(w,r,e,"client.ssh-key.enroll",actor(r).UserID);return}
	w.Header().Set("Content-Type","application/json");w.WriteHeader(201);writeJSON(w,out)
}
func(h *HumanAuth) sshKeyRevoke(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return}
	if e:=h.db.RevokeSSHKey(r.Context(),actor(r),r.PathValue("id"),r.PathValue("fingerprint"),h.now());e!=nil{h.storeError(w,r,e,"client.ssh-key.revoke",actor(r).UserID);return}
	w.WriteHeader(204)
}
