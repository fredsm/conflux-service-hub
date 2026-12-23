package management

import (
	"errors"
	"net/http"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/updatecontrol"
)

func (h *HumanAuth) registerUpdates(mux *http.ServeMux, protect protectFunc) {
	const root="/management/v1/updates"
	mux.HandleFunc("GET "+root,protect(security.SystemWrite,func(w http.ResponseWriter,r *http.Request){
		h.updateCall(w,r,updatecontrol.Request{Action:"status"})
	}))
	mux.HandleFunc("POST "+root,protect(security.SystemWrite,func(w http.ResponseWriter,r *http.Request){
		if !csrf(w,r){return}
		var req updatecontrol.Request
		if status,code:=DecodeJSON(w,r,&req);status!=0{writeError(w,r,status,code);return}
		switch req.Action{case "check","stage","install","settings","check-updater","install-updater","check-plan","install-plan":default:writeError(w,r,400,"invalid_update_request");return}
		a:=actor(r)
		if err:=h.db.AuthorizeUpdateRequest(r.Context(),a,req.Action,h.now());err!=nil{h.storeError(w,r,err,"update.request",a.UserID);return}
		h.updateCall(w,r,req)
	}))
}
func(h *HumanAuth) updateCall(w http.ResponseWriter,r *http.Request,req updatecontrol.Request) {
	s,err:=(updatecontrol.Client{}).Call(r.Context(),req)
	if err!=nil {
		switch {
		case errors.Is(err,updatecontrol.ErrInvalid):writeError(w,r,400,"invalid_update_request")
		case errors.Is(err,updatecontrol.ErrConflict):writeError(w,r,409,"update_conflict")
		default:writeError(w,r,503,"update_control_unavailable")
		};return
	}
	writeJSON(w,s)
}
