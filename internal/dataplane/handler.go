package dataplane

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func serviceError(w http.ResponseWriter,status int,code string){
	w.Header().Set("Content-Type","application/json")
	w.Header().Set("Cache-Control","no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error":map[string]string{"code":code}})
}

func requestHost(authority string)(string,bool){
	if authority==""||len(authority)>260||strings.ContainsAny(authority," /\\%@?#\t\r\n"){return "",false}
	host:=authority
	if h,p,err:=net.SplitHostPort(authority);err==nil{
		n,e:=strconv.ParseUint(p,10,16);if e!=nil||n==0||strconv.FormatUint(n,10)!=p{return "",false};host=h
	}else if strings.HasPrefix(authority,"[")&&strings.HasSuffix(authority,"]"){host=strings.TrimSuffix(strings.TrimPrefix(authority,"["),"]");if ip,e:=netip.ParseAddr(host);e!=nil||!ip.Is6(){return "",false}
	}else if strings.Contains(authority,":"){return "",false}
	if ip,e:=netip.ParseAddr(host);e==nil{
		if ip.Zone()!=""||ip.Is4In6()||ip.IsUnspecified()||ip.IsMulticast(){return "",false};return ip.String(),true
	}
	host=strings.ToLower(host)
	return host,connectivity.ValidHost(host)
}

func canonicalPath(r *http.Request)bool{
	if r.URL==nil||r.URL.IsAbs()||r.URL.Host!=""||r.URL.User!=nil||r.URL.Opaque!=""||r.URL.Fragment!=""||
		!strings.HasPrefix(r.RequestURI,"/")||r.URL.RawPath!=""||r.URL.EscapedPath()!=r.URL.Path||!connectivity.ValidPath(r.URL.Path){return false}
	return true
}

func reservedPath(p string)bool{
	for _,prefix:=range []string{"/management","/internal","/healthz","/ui","/auth.js"}{
		if p==prefix||strings.HasPrefix(p,prefix+"/"){return true}
	}
	return false
}

func(m *Manager) handler(p store.ListenerPlan)http.Handler{
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		w.Header().Set("X-Content-Type-Options","nosniff")
		if !canonicalPath(r){serviceError(w,400,"invalid_path");return}
		if reservedPath(r.URL.Path){serviceError(w,404,"route_not_found");return}
		host,valid:=requestHost(r.Host);if !valid{serviceError(w,400,"invalid_host");return}
		if !security.ValidMethod(r.Method)||len(r.Header.Values("Upgrade"))!=0||len(r.Header.Values("Proxy-Authorization"))!=0{serviceError(w,405,"method_not_allowed");return}
		// No cookie authentication and no credentials on plaintext transport.
		if r.TLS==nil{serviceError(w,426,"https_required");return}
		values:=r.Header.Values("Authorization")
		if _,err:=r.Cookie("__Host-conflux-session");err==nil{serviceError(w,401,"authentication_required");return}
		var hash []byte
		if len(values)>0{
			if len(values)!=1||p.Listener.ClientTrustProfileID!=""{serviceError(w,401,"authentication_required");return}
			scheme,raw,ok:=strings.Cut(values[0]," ")
			if !ok||!strings.EqualFold(scheme,"Bearer"){serviceError(w,401,"authentication_required");return}
			hash,ok=security.ClientTokenHash(raw);if !ok{serviceError(w,401,"authentication_required");return}
		}
		ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second)
		admission,err:=m.vault.AdmitService(ctx,p.ID,p.Generation,host,r.URL.Path,r.Method,r.TLS,hash,time.Now())
		cancel();clear(hash)
		if err!=nil{serviceError(w,503,"unavailable");return}
		switch admission.Code{
		case "allowed":
		case "route_not_found":serviceError(w,404,admission.Code);return
		case "invalid_host":serviceError(w,421,admission.Code);return
		case "method_not_allowed":serviceError(w,405,admission.Code);return
		case "authentication_required":serviceError(w,401,admission.Code);return
		case "permission_denied":serviceError(w,403,admission.Code);return
		case "https_required":serviceError(w,426,admission.Code);return
		default:serviceError(w,503,"unavailable");return
		}
		// Give the handler only server-established identity, not the gateway
		// credential or attacker-controlled forwarded identity headers.
		r=r.Clone(security.WithPrincipal(r.Context(),admission.Principal))
		for name:=range r.Header{
			n:=strings.ToLower(name)
			if n=="authorization"||n=="cookie"||n=="forwarded"||n=="x-real-ip"||n=="x-client-cert"||n=="proxy-authorization"||strings.HasPrefix(n,"x-forwarded-")||strings.HasPrefix(n,"x-conflux-"){r.Header.Del(name)}
		}
		r.Body=http.MaxBytesReader(w,r.Body,1<<20)
		if !m.dispatch.DispatchHTTP(admission.Route.FluxID,admission.FluxRevision,w,r){serviceError(w,503,"flux_unavailable")}
	})
}
