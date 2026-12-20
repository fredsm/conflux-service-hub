package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

type RoutePreviewRequest struct{
	ListenerID string `json:"listener_id"`
	Host string `json:"host"`
	Path string `json:"path"`
	Method string `json:"method"`
}
type RoutePreview struct{
	Code string `json:"code"`
	Matched bool `json:"matched"`
	ListenerEnabled bool `json:"listener_enabled"`
	Authentication string `json:"authentication"`
	HostDeclared bool `json:"host_declared"`
	RouteID string `json:"route_id,omitempty"`
	RouteRevision int64 `json:"route_revision,omitempty"`
	Route *connectivity.Route `json:"route,omitempty"`
	MethodAllowed bool `json:"method_allowed"`
	RequiredScope *security.Scope `json:"required_scope,omitempty"`
	TargetDesired string `json:"target_desired,omitempty"`
	TargetRevision uint64 `json:"target_revision,omitempty"`
}

// PreviewRoute is a read-only desired-state simulation. It performs no
// authentication, TLS handshake, network call, or actual Flux dispatch.
func(s *Store) PreviewRoute(ctx context.Context,in RoutePreviewRequest)(RoutePreview,error){
	out:=RoutePreview{Code:"route_not_found"}
	if !connectivity.ValidID(in.ListenerID)||!connectivity.ValidHost(in.Host)||(!connectivity.ValidRequestPath(in.Path)&&!connectivity.ValidDAVPath(in.Path))||!security.ValidMethod(in.Method){return out,connectivity.ErrInvalid}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return out,err};defer tx.Rollback()
	recs,err:=listConnectivity(ctx,tx,"",connectivity.MaxDefinitions+1);if err!=nil{return out,err}
	defs:=make([]connectivity.Definition,0,len(recs))
	byID:=map[string]connectivity.Definition{}
	for _,rec:=range recs{d:=rec.Definition;defs=append(defs,d);byID[d.ID]=d}
	router,err:=connectivity.CompileRouter(defs);if err!=nil{return out,err}
	l:=byID[in.ListenerID].Listener
	if l==nil{return out,ErrNotFound}
	out.ListenerEnabled=l.Enabled
 if !connectivity.IsHTTPListener(l.Protocol){out.Code="not_http_listener";return out,tx.Commit()}
	out.Authentication="https_required"
	if l.Protocol=="https"{
		out.Authentication="bearer";if l.ClientTrustProfileID!=""{out.Authentication="mtls"}
		if p:=byID[l.CertificateProfileID].Certificate;p!=nil{for _,name:=range p.Names{if name==in.Host{out.HostDeclared=true;break}}}
	}
	if connectivity.ReservedServicePath(in.Path){out.Code="reserved_path";return out,tx.Commit()}
	match,ok:=router.Match(in.ListenerID,in.Host,in.Path);if !ok{return out,tx.Commit()}
	out.Matched=true;out.Code="matched";out.Route=&match;out.MethodAllowed=match.MethodAllowed(in.Method)
	for _,r:=range recs{if r.Definition.Route!=nil&&*r.Definition.Route==match{out.RouteID=r.Definition.ID;out.RouteRevision=r.Revision;break}}
	action:=match.Action
	if action=="webdav"{action=connectivity.DAVAction(in.Method)}
	if action!=""{scope:=security.Scope{Resource:"flux:"+match.FluxID,Action:action};out.RequiredScope=&scope}
	var raw []byte
	err=tx.QueryRowContext(ctx,"SELECT revision,definition FROM fluxes WHERE id=?",match.FluxID).Scan(&out.TargetRevision,&raw)
	if errors.Is(err,sql.ErrNoRows){out.TargetDesired="missing"}else if err!=nil{return out,err}else{
		var d flux.Definition
		if json.Unmarshal(raw,&d)!=nil||d.Validate()!=nil||d.ID!=match.FluxID||out.TargetRevision==0{return out,connectivity.ErrInvalid}
		out.TargetDesired="disabled";if d.Enabled{out.TargetDesired="enabled"}
		if (match.Action=="webdav")!=(d.Type==flux.WebDAVType){out.MethodAllowed=false;out.RequiredScope=nil}
	}
	return out,tx.Commit()
}
