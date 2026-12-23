package management

import (
	"errors"
	"net/http"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) setupStatus(w http.ResponseWriter,r *http.Request){
	if !secureRequest(r){writeError(w,r,426,"https_required");return}
	active,err:=h.db.BootstrapTokenActive(r.Context(),h.now())
	if err!=nil{writeError(w,r,503,"security_store_unavailable");return}
	writeJSON(w,map[string]bool{"available":active})
}

func (h *HumanAuth) setupAdmin(w http.ResponseWriter,r *http.Request){
	if !secureRequest(r){writeError(w,r,426,"https_required");return}
	if len(r.Header.Values("Authorization"))!=0 || !sameOrigin(r){writeError(w,r,403,"csrf_rejected");return}
	release,ok:=h.acquire(w,r,"initial-administrator-setup")
	if !ok{return}
	defer release()
	var body struct{
		Token string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if status,code:=DecodeJSON(w,r,&body);status!=0{writeError(w,r,status,code);return}
	if _,ok:=security.TokenHash(body.Token);!ok || !security.ValidUsername(body.Username){writeError(w,r,403,"setup_denied");return}
	active,err:=h.db.BootstrapTokenActive(r.Context(),h.now())
	if err!=nil{writeError(w,r,503,"security_store_unavailable");return}
	if !active{writeError(w,r,403,"setup_denied");return}
	hash,ok:=h.hashNew(w,r,body.Password)
	if !ok{return}
	id,err:=security.RandomToken()
	if err!=nil{writeError(w,r,503,"security_unavailable");return}
	err=h.db.ConsumeBootstrapToken(r.Context(),body.Token,id,body.Username,hash,h.now())
	if errors.Is(err,store.ErrDenied){writeError(w,r,403,"setup_denied");return}
	if err!=nil{writeError(w,r,503,"security_store_unavailable");return}
	w.WriteHeader(204)
}
