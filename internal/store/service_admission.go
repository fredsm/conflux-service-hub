package store

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

// ListenerPlan is private process state; TLS material must never be serialized.
type ListenerPlan struct {
	ID string
	Revision int64
	Listener connectivity.Listener
	Generation string `json:"-"`
	TLS *tls.Config `json:"-"`
 TCP *TCPPlan `json:"-"`
 UDP *UDPPlan `json:"-"`
 Forward *ForwardPlan `json:"-"`
	Code string
}

// generation binds a live listener to the exact desired listener/profile
// revisions and the current Vault metadata of every pinned dependency.
// It deliberately excludes unrelated routes/resources and private material.
func(t *tlsValidator) generation(ctx context.Context,id string)(string,error){
	h:=sha256.New()
	seen:=map[string]bool{}
	var visit func(string)error
	visit=func(id string)error{
		if seen[id]{return nil};seen[id]=true
		d,ok:=t.defs[id];if !ok||t.revisions[id]<1{return connectivity.ErrReference}
		fmt.Fprintf(h,"definition:%s:%d\n",id,t.revisions[id])
		for _,ref:=range d.VaultReferences(){
			vid,ok:=ref.ID();if !ok{return connectivity.ErrTLSMaterial}
			r,err:=getVault(ctx,t.tx,vid);if errors.Is(err,ErrNotFound){return connectivity.ErrTLSMaterial};if err!=nil{return err}
			if restrictedVaultKind(r.Type)||!r.Enabled||r.Version<ref.Version||r.ExpiresAt!=nil&&*r.ExpiresAt<=t.now.Unix(){return connectivity.ErrTLSMaterial}
			fmt.Fprintf(h,"vault:%s:%d:%d\n",vid,ref.Version,r.Revision)
		}
		for _,ref:=range d.ProfileReferences(){if err:=visit(ref.ID);err!=nil{return err}}
		return nil
	}
	if err:=visit(id);err!=nil{return "",err}
	return hex.EncodeToString(h.Sum(nil)),nil
}

func(t *tlsValidator) definitions()[]connectivity.Definition{
	defs:=make([]connectivity.Definition,0,len(t.defs))
	for _,d:=range t.defs{defs=append(defs,d)}
	return defs
}

// ActiveListenerPlans loads a consistent registry snapshot. Individual
// unavailable TLS identities do not suppress other valid listeners.
func(v *Vault) ActiveListenerPlans(ctx context.Context,now time.Time)([]ListenerPlan,error){
	tx,err:=v.s.db.BeginTx(ctx,nil);if err!=nil{return nil,err};defer tx.Rollback()
	t,err:=newTLSValidator(ctx,v,tx,nil,now);if err!=nil{return nil,err}
	if err=connectivity.ValidateGraph(t.definitions());err!=nil{return nil,err}
	out:=[]ListenerPlan{}
	for id,d:=range t.defs{
		if d.Listener==nil{continue}
		p:=ListenerPlan{ID:id,Revision:t.revisions[id],Listener:*d.Listener,Code:"disabled"}
  if connectivity.IsNetworkProtocol(d.Listener.Protocol){
   p.Code="capability_unavailable"
   if d.Listener.Protocol==connectivity.TCPProtocol&&v.s.TCPListenerApproved(*d.Listener){
    p.Code="disabled"
    if d.Listener.Enabled{
     p.Code="network_unavailable"
     s,e:=t.tcpSnapshot(ctx,id)
     if e==nil{
      p.Generation=s.generation;p.TCP=&s.plan
      gate:=v.s.tcpDeployment.Load()
      _,e=t.tcpDialer(ctx,s,gate.protected)
      if e==nil&&d.Listener.CertificateProfileID!=""{p.TLS,e=t.inboundTLS(ctx,id)}
      if e==nil{p.Code="ready"}else{p.TLS=nil;p.TCP=nil}
     }
    }
   }
   if d.Listener.Protocol==connectivity.UDPProtocol&&v.s.UDPListenerApproved(*d.Listener){
    p.Code="disabled"
    if d.Listener.Enabled{
     p.Code="network_unavailable"
     s,e:=t.udpSnapshot(ctx,id)
     if e==nil{
      _,e=t.udpDialer(s,v.s.udpDeployment.Load().protected)
      if e==nil{p.Generation=s.generation;p.UDP=&s.plan;p.Code="ready"}
     }
    }
   }
   if d.Listener.Protocol==connectivity.ForwardProxyProtocol&&v.s.ForwardListenerApproved(*d.Listener){
    p.Code="disabled"
    if d.Listener.Enabled{
     p.Code="network_unavailable"
     s,e:=t.forwardSnapshot(ctx,id)
     if e==nil{p.TLS,e=t.forwardMaterial(ctx,s);if e==nil{p.Generation=s.generation;p.Forward=&s.plan;p.Code="ready"}}
    }
   }
   out=append(out,p);continue
  }
		if d.Listener.Enabled{
			p.Code="ready"
			p.Generation,err=t.generation(ctx,id)
			if err==nil&&d.Listener.Protocol=="https"{p.TLS,err=t.inboundTLS(ctx,id)}
			if err!=nil{
				if !errors.Is(err,connectivity.ErrTLSMaterial)&&!errors.Is(err,connectivity.ErrReference){return nil,err}
				p.Code="tls_material_invalid";p.TLS=nil
			}
		}
		out=append(out,p)
	}
	sort.Slice(out,func(i,j int)bool{return out[i].ID<out[j].ID})
	if err=tx.Commit();err!=nil{return nil,err}
	return out,nil
}

// checkActiveListener denies new admissions on stale sockets immediately,
// not just on the next periodic reconciliation. Time and Vault availability
// are validated again. Plain HTTP is never a source of authenticated requests.
func(t *tlsValidator) checkActiveListener(ctx context.Context,id,generation string)(connectivity.Listener,error){
	d,ok:=t.defs[id]
	if !ok||d.Listener==nil||!d.Listener.Enabled||!connectivity.IsHTTPListener(d.Listener.Protocol){return connectivity.Listener{},connectivity.ErrConflict}
	g,err:=t.generation(ctx,id);if err!=nil{return connectivity.Listener{},err}
	if g!=generation{return connectivity.Listener{},connectivity.ErrConflict}
	l:=*d.Listener
	if l.Protocol=="https"{
		if _,err=t.certificate(ctx,l.CertificateProfileID);err!=nil{return l,err}
		if l.ClientTrustProfileID!=""{if _,err=t.clientTrust(ctx,l.ClientTrustProfileID);err!=nil{return l,err}}
	}
	return l,nil
}

// CheckServiceListener is the pre-handshake guard for a bound TLS generation.
func(v *Vault) CheckServiceListener(ctx context.Context,id,generation string,now time.Time)error{
	tx,err:=v.s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	t,err:=newTLSValidator(ctx,v,tx,nil,now);if err!=nil{return err}
	if _,err=t.checkActiveListener(ctx,id,generation);err!=nil{return err}
	return tx.Commit()
}

type ServiceAdmission struct {
	Route connectivity.Route
	Principal security.Principal
	FluxRevision uint64
	Code string
	CredentialKind string `json:"-"`
	CredentialID string `json:"-"`
	FileService bool `json:"-"`
 WorkerService bool `json:"-"`
}

// AdmitService binds routing, live listener/TLS state, client authorization,
// and desired Flux revision in one SQLite transaction. All inputs (including
// the actual connection state) come from the trusted service listener.
func(v *Vault) AdmitService(ctx context.Context,id,generation,host,path,method string,state *tls.ConnectionState,hash []byte,now time.Time)(ServiceAdmission,error){
	return v.admitService(ctx,id,generation,host,path,method,state,hash,"",now)
}

// AdmitServiceBasic allows the existing opaque client token in Basic framing
// only on a WebDAV route and only with its exact client ID as username.
func(v *Vault) AdmitServiceBasic(ctx context.Context,id,generation,host,path,method string,state *tls.ConnectionState,hash []byte,user string,now time.Time)(ServiceAdmission,error){
 if !security.ValidPolicyID(user){return ServiceAdmission{Code:"authentication_required"},nil}
 return v.admitService(ctx,id,generation,host,path,method,state,hash,user,now)
}
func(v *Vault) admitService(ctx context.Context,id,generation,host,path,method string,state *tls.ConnectionState,hash []byte,basicUser string,now time.Time)(ServiceAdmission,error){
 out:=ServiceAdmission{Code:"unavailable"}
	tx,err:=v.s.db.BeginTx(ctx,nil);if err!=nil{return out,err};defer tx.Rollback()
	t,err:=newTLSValidator(ctx,v,tx,nil,now);if err!=nil{return out,err}
	l,err:=t.checkActiveListener(ctx,id,generation)
	if errors.Is(err,connectivity.ErrConflict)||errors.Is(err,connectivity.ErrTLSMaterial)||errors.Is(err,connectivity.ErrReference){return out,nil};if err!=nil{return out,err}
	if l.Protocol!="https"||state==nil||!state.HandshakeComplete||state.Version<tls.VersionTLS12||state.DidResume{out.Code="https_required";return out,nil}
	// Host must match the negotiated SNI and a declared server identity.
	// IP clients omit SNI; only declared IP names are accepted in that case.
	if state.ServerName!=""&&strings.ToLower(state.ServerName)!=host{out.Code="invalid_host";return out,nil}
	if state.ServerName==""{if _,err:=netip.ParseAddr(host);err!=nil{out.Code="invalid_host";return out,nil}}
	profile:=t.defs[l.CertificateProfileID].Certificate
	declared:=false
	for _,name:=range profile.Names{if name==host{declared=true;break}}
	if !declared{out.Code="invalid_host";return out,nil}
	router,err:=connectivity.CompileRouter(t.definitions());if err!=nil{return out,err}
	if connectivity.ReservedServicePath(path){out.Code="route_not_found";return out,nil}
	route,ok:=router.Match(id,host,path);if !ok{out.Code="route_not_found";return out,nil}
	if route.Action=="webdav"{out.Route=route}
 if !route.MethodAllowed(method){out.Code="method_not_allowed";return out,nil}
	action:=route.Action
 if route.Action=="webdav"{
  out.Route=route
  action=connectivity.DAVAction(method)
 }else if basicUser!=""{out.Code="authentication_required";return out,nil}
 req:=security.AccessRequest{Scope:security.Scope{Resource:"flux:"+route.FluxID,Action:action},Method:method}
	var p security.Principal;var decision security.Decision
	if l.ClientTrustProfileID!=""{
		if len(hash)!=0{out.Code="authentication_required";return out,nil}
		p,decision,err=t.authorizeMTLS(ctx,id,*state,req)
	}else{
		if len(hash)!=32||len(state.PeerCertificates)!=0{out.Code="authentication_required";return out,nil}
		p,decision,err=authorizeClientTokenTx(ctx,tx,hash,req,now)
	}
	if err!=nil{return out,err}
	if !p.Valid()||p.Kind!=security.Client||basicUser!=""&&p.ID!=basicUser{out.Code="authentication_required"}else if !decision.Allowed{out.Code="permission_denied"}else{
		var revision uint64;var raw []byte
		err=tx.QueryRowContext(ctx,"SELECT revision,definition FROM fluxes WHERE id=?",route.FluxID).Scan(&revision,&raw)
		if err!=nil&&!errors.Is(err,ErrNotFound)&&!errors.Is(err,sql.ErrNoRows){return out,err}
		if err==nil{
			var d flux.Definition
			if json.Unmarshal(raw,&d)!=nil||d.Validate()!=nil||d.ID!=route.FluxID||revision==0{return out,connectivity.ErrInvalid}
			workerAllowed:=!flux.IsWorkerRuntime(d.Runtime)||v.s.workerExecution.Load()&&validateWorkerExecutionTx(ctx,tx,d,false)==nil
 if d.Enabled && workerAllowed && !flux.IsNetworkType(d.Type) && (d.Type==flux.WebDAVType)==(route.Action=="webdav"){
				out=ServiceAdmission{Route:route,Principal:p,FluxRevision:revision,Code:"allowed",WorkerService:flux.IsWorkerRuntime(d.Runtime)}
				if d.Type==flux.FileServiceType||d.Type==flux.WebDAVType{
					// Credential identity is resolved in the same admission transaction.
					out.FileService=true
					if l.ClientTrustProfileID!=""{
						fp:=sha256.Sum256(state.PeerCertificates[0].Raw)
						out.CredentialKind="mtls";out.CredentialID=hex.EncodeToString(fp[:])
					}else{
						out.CredentialKind="bearer"
						if err=tx.QueryRowContext(ctx,"SELECT id FROM client_credentials WHERE token_hash=? AND client_id=?",hash,p.ID).Scan(&out.CredentialID);err!=nil{return ServiceAdmission{Code:"unavailable"},err}
					}
				}
			}
		}
	}
	if err=tx.Commit();err!=nil{return ServiceAdmission{Code:"unavailable"},err}
	return out,nil
}
