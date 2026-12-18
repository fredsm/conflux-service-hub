package management

import (
 "encoding/json"
 "net/http"
 "strconv"

 "github.com/fredsm/conflux-service-hub/internal/security"
 "github.com/fredsm/conflux-service-hub/internal/store"
)

func(h *HumanAuth) AttachVault(v *store.Vault){h.vault=v}
func(h *HumanAuth) registerVault(m *http.ServeMux,protect func(security.Permission,http.HandlerFunc)http.HandlerFunc){
 if h.vault==nil{return}
 for pattern,fn:=range map[string]http.HandlerFunc{
 "GET /management/v1/vault/status":h.vaultStatus,
 "GET /management/v1/vault":h.vaultList,
 "POST /management/v1/vault":h.vaultCreate,
 "GET /management/v1/vault/{id}":h.vaultGet,
 "PATCH /management/v1/vault/{id}":h.vaultUpdate,
 "POST /management/v1/vault/{id}/rotate":h.vaultRotate,
 "GET /management/v1/vault/{id}/versions":h.vaultVersions,
 "GET /management/v1/vault/{id}/grants":h.vaultGrants,
 "PUT /management/v1/vault/{id}/grants/{flux}":h.vaultGrant,
 "DELETE /management/v1/vault/{id}/grants/{flux}":h.vaultGrant,
 "GET /management/v1/vault/{id}/crypto-grants":h.vaultCryptoGrants,
 "PUT /management/v1/vault/{id}/crypto-grants/{flux}/{operation}":h.vaultCryptoGrant,
 "DELETE /management/v1/vault/{id}/crypto-grants/{flux}/{operation}":h.vaultCryptoGrant,
 "DELETE /management/v1/vault/{id}":h.vaultDelete,
 }{m.HandleFunc(pattern,protect(security.VaultWrite,fn))}
}
func(h *HumanAuth) vaultCryptoGrants(w http.ResponseWriter,r *http.Request){
 limit,after,ok:=page(w,r);if !ok{return}
 out,e:=h.vault.CryptoGrants(r.Context(),r.PathValue("id"),after,limit);next:=""
 if len(out)==limit{g:=out[len(out)-1];next=g.FluxID+"/"+g.Operation}
 h.vaultResult(w,r,map[string]any{"items":out,"next_cursor":next},e,"vault.crypto-grants")
}
func(h *HumanAuth) vaultCryptoGrant(w http.ResponseWriter,r *http.Request){
 if !csrf(w,r){return}
 if e:=h.vault.SetCryptoGrant(r.Context(),actor(r),r.PathValue("id"),r.PathValue("flux"),r.PathValue("operation"),r.Method==http.MethodPut,h.now());e!=nil{h.storeError(w,r,e,"vault.crypto-grant",actor(r).UserID);return}
 w.WriteHeader(204)
}
func(h *HumanAuth) vaultResult(w http.ResponseWriter,r *http.Request,out any,e error,action string){
 if e!=nil{h.storeError(w,r,e,action,actor(r).UserID);return};writeJSON(w,out)
}
func(h *HumanAuth) vaultStatus(w http.ResponseWriter,r *http.Request){out,e:=h.vault.Status(r.Context());h.vaultResult(w,r,out,e,"vault.status")}
func(h *HumanAuth) vaultList(w http.ResponseWriter,r *http.Request){
 limit,after,ok:=page(w,r);if !ok{return}
 out,e:=h.vault.List(r.Context(),after,limit);next:="";if len(out)==limit{next=out[len(out)-1].ID}
 h.vaultResult(w,r,map[string]any{"items":out,"next_cursor":next},e,"vault.list")
}
func(h *HumanAuth) vaultGet(w http.ResponseWriter,r *http.Request){out,e:=h.vault.Get(r.Context(),r.PathValue("id"));h.vaultResult(w,r,out,e,"vault.read")}
func(h *HumanAuth) vaultCreate(w http.ResponseWriter,r *http.Request){
 if !csrf(w,r){return};var c store.VaultCreate;defer func(){clear(c.Value)}()
 if s,code:=DecodeJSON(w,r,&c);s!=0{writeError(w,r,s,code);return}
 out,e:=h.vault.Create(r.Context(),actor(r),c,h.now());if e==nil{w.Header().Set("Content-Type","application/json");w.WriteHeader(201)}
 h.vaultResult(w,r,out,e,"vault.create")
}
func(h *HumanAuth) vaultUpdate(w http.ResponseWriter,r *http.Request){
 if !csrf(w,r){return};var c store.VaultUpdate
 if s,code:=DecodeJSON(w,r,&c);s!=0{writeError(w,r,s,code);return}
 out,e:=h.vault.Update(r.Context(),actor(r),r.PathValue("id"),c,h.now());if e==nil&&h.plane!=nil{h.plane.Notify()};h.vaultResult(w,r,out,e,"vault.update")
}
func(h *HumanAuth) vaultRotate(w http.ResponseWriter,r *http.Request){
 if !csrf(w,r){return};var c struct{ExpectedRevision int64 `json:"expected_revision"`;Value json.RawMessage `json:"value"`};defer func(){clear(c.Value)}()
 if s,code:=DecodeJSON(w,r,&c);s!=0{writeError(w,r,s,code);return}
 out,e:=h.vault.Rotate(r.Context(),actor(r),r.PathValue("id"),c.ExpectedRevision,c.Value,h.now());if e==nil&&h.plane!=nil{h.plane.Notify()};h.vaultResult(w,r,out,e,"vault.rotate")
}
func(h *HumanAuth) vaultVersions(w http.ResponseWriter,r *http.Request){
 limit,after,ok:=page(w,r);if !ok{return};var cursor int64
 if after!=""{n,e:=strconv.ParseInt(after,10,64);if e!=nil||n<0{writeError(w,r,400,"invalid_cursor");return};cursor=n}
 out,e:=h.vault.Versions(r.Context(),r.PathValue("id"),cursor,limit);next:="";if len(out)==limit{next=strconv.FormatInt(out[len(out)-1].Version,10)}
 h.vaultResult(w,r,map[string]any{"items":out,"next_cursor":next},e,"vault.versions")
}
func(h *HumanAuth) vaultGrants(w http.ResponseWriter,r *http.Request){
 limit,after,ok:=page(w,r);if !ok{return}
 out,e:=h.vault.Grants(r.Context(),r.PathValue("id"),after,limit);next:="";if len(out)==limit{next=out[len(out)-1]}
 h.vaultResult(w,r,map[string]any{"items":out,"next_cursor":next},e,"vault.grants")
}
func(h *HumanAuth) vaultGrant(w http.ResponseWriter,r *http.Request){
 if !csrf(w,r){return};a:=actor(r)
 if e:=h.vault.SetGrant(r.Context(),a,r.PathValue("id"),r.PathValue("flux"),r.Method=="PUT",h.now());e!=nil{h.storeError(w,r,e,"vault.grant",a.UserID);return};w.WriteHeader(204)
}
func(h *HumanAuth) vaultDelete(w http.ResponseWriter,r *http.Request){
 if !csrf(w,r){return};a:=actor(r);rev,e:=strconv.ParseInt(r.URL.Query().Get("expected_revision"),10,64)
 if e!=nil||rev<1{writeError(w,r,400,"invalid_revision");return}
 if e=h.vault.Delete(r.Context(),a,r.PathValue("id"),rev,h.now());e!=nil{h.storeError(w,r,e,"vault.delete",a.UserID);return};w.WriteHeader(204)
}
