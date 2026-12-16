package management

import (
	"net/http"

	"github.com/fredsm/conflux-service-hub/internal/store"
)

func(h *HumanAuth) certificateList(w http.ResponseWriter,r *http.Request){
	limit,after,ok:=page(w,r);if !ok{return}
	rows,err:=h.db.ListClientCertificates(r.Context(),r.PathValue("id"),after,limit)
	if err!=nil{h.storeError(w,r,err,"client.certificate.list",actor(r).UserID);return}
	next:="";if len(rows)==limit{next=rows[len(rows)-1].Fingerprint}
	writeJSON(w,map[string]any{"items":rows,"next_cursor":next})
}

func(h *HumanAuth) certificateEnroll(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return}
	if h.vault==nil{writeError(w,r,503,"vault_unavailable");return}
	var body struct{
		store.ClientCertificateEnrollment
		ExpiresIn *int64 `json:"expires_in_seconds"`
	}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	ttl,ok:=credentialTTL(body.ExpiresIn);if !ok{writeError(w,r,400,"invalid_expiration");return}
	out,err:=h.vault.EnrollClientCertificate(r.Context(),actor(r),r.PathValue("id"),body.ClientCertificateEnrollment,ttl,h.now())
	if err!=nil{h.storeError(w,r,err,"client.certificate.enroll",actor(r).UserID);return}
	w.Header().Set("Content-Type","application/json");w.WriteHeader(201);writeJSON(w,out)
}

func(h *HumanAuth) certificateRevoke(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return}
	if err:=h.db.RevokeClientCertificate(r.Context(),actor(r),r.PathValue("id"),r.PathValue("fingerprint"),h.now());err!=nil{h.storeError(w,r,err,"client.certificate.revoke",actor(r).UserID);return}
	w.WriteHeader(http.StatusNoContent)
}
