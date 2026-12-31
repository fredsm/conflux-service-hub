package dataplane

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
 "github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func serviceError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code}})
}

func requestHost(authority string) (string, bool) {
	if authority == "" || len(authority) > 260 || strings.ContainsAny(authority, " /\\%@?#\t\r\n") {
		return "", false
	}
	host := authority
	if h, p, err := net.SplitHostPort(authority); err == nil {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 || strconv.FormatUint(n, 10) != p {
			return "", false
		}
		host = h
	} else if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(authority, "["), "]")
		if ip, e := netip.ParseAddr(host); e != nil || !ip.Is6() {
			return "", false
		}
	} else if strings.Contains(authority, ":") {
		return "", false
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() {
			return "", false
		}
		return ip.String(), true
	}
	host = strings.ToLower(host)
	return host, connectivity.ValidHost(host)
}

func canonicalPath(r *http.Request) bool {
	if r.URL == nil || r.URL.IsAbs() || r.URL.Host != "" || r.URL.User != nil || r.URL.Opaque != "" || r.URL.Fragment != "" ||
		!strings.HasPrefix(r.RequestURI, "/") || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path || !connectivity.ValidRequestPath(r.URL.Path) {
		return false
	}
	return true
}

func (m *Manager) handler(p store.ListenerPlan, counter *listenerCounters) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counter.beginRequest()
 defer dec(&counter.activeRequests)
 traceCtx, traceID := m.events.StartTrace(r.Context())
 outcome, traceStatus := "aborted", 0
 if traceID!="" {
  started:=time.Now()
  w.Header().Set("X-Conflux-Request-ID",traceID)
  defer func(){diagnostics.Trace(traceCtx,"listener",outcome,time.Since(started),traceStatus,0)}()
 }
 fail := func(status int, code string) {
  outcome,traceStatus="rejected",status
  counter.rejected(code);serviceError(w,status,code)
 }
		w.Header().Set("X-Content-Type-Options", "nosniff")
 if m.requests!=nil{
  if !m.requests.Enter(){w.Header().Set("Retry-After","1");fail(503,"overloaded");return}
  defer m.requests.Leave()
 }
 strictPath:=canonicalPath(r)
 if !strictPath && !canonicalWebDAVPath(r) {
			fail(400, "invalid_path")
			return
		}
		if connectivity.ReservedServicePath(r.URL.Path) {
			fail(404, "route_not_found")
			return
		}
		host, valid := requestHost(r.Host)
		if !valid {
			fail(400, "invalid_host")
			return
		}
		if !security.ValidMethod(r.Method) || len(r.Header.Values("Upgrade")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 {
			fail(405, "method_not_allowed")
			return
		}
		for _, v := range r.Header.Values("Connection") {
			for _, part := range strings.Split(v, ",") {
				if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
					fail(405, "method_not_allowed")
					return
				}
			}
		}
		// No cookie authentication and no credentials on plaintext transport.
		if r.TLS == nil {
			fail(426, "https_required")
			return
		}
		values := r.Header.Values("Authorization")
		if _, err := r.Cookie("__Host-conflux-session"); err == nil {
			fail(401, "authentication_required")
			return
		}
		var hash []byte
 basicUser:=""
		if len(values) > 0 {
			if len(values) != 1 || p.Listener.ClientTrustProfileID != "" {
				fail(401, "authentication_required")
				return
			}
			scheme, raw, ok := strings.Cut(values[0], " ")
			if !ok {fail(401,"authentication_required");return}
 if strings.EqualFold(scheme,"Basic") {
  var valid bool;basicUser,raw,valid=r.BasicAuth();if !valid||!security.ValidPolicyID(basicUser){fail(401,"authentication_required");return}
 }else if !strings.EqualFold(scheme,"Bearer"){fail(401,"authentication_required");return}
			hash, ok = security.ClientTokenHash(raw)
			if !ok {
				fail(401, "authentication_required")
				return
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		admit:=func(call context.Context,path string)(store.ServiceAdmission,error){
 if basicUser!=""{return m.vault.AdmitServiceBasic(call,p.ID,p.Generation,host,path,r.Method,r.TLS,hash,basicUser,time.Now())}
 return m.vault.AdmitService(call,p.ID,p.Generation,host,path,r.Method,r.TLS,hash,time.Now())
 }
 admission, err := admit(ctx,r.URL.Path)
		cancel()
		defer clear(hash)
		if err != nil {
			fail(503, "unavailable")
			return
		}
		if !strictPath&&admission.Route.Action!="webdav"{fail(400,"invalid_path");return}
 switch admission.Code {
		case "allowed":
			counter.admitted.Add(1)
		case "route_not_found":
			fail(404, admission.Code)
			return
		case "invalid_host":
			fail(421, admission.Code)
			return
		case "method_not_allowed":
			fail(405, admission.Code)
			return
		case "authentication_required":
 if admission.Route.Action=="webdav"&&p.Listener.ClientTrustProfileID==""{w.Header().Set("WWW-Authenticate",`Basic realm="CONFLUX WebDAV", charset="UTF-8"`)}
			fail(401, admission.Code)
			return
		case "permission_denied":
			fail(403, admission.Code)
			return
		case "https_required":
			fail(426, admission.Code)
			return
		default:
			fail(503, "unavailable")
			return
		}
		// Give the handler only server-established identity, not the gateway
		// credential or attacker-controlled forwarded identity headers.
		original := r
		traceCtx=diagnostics.BindFlux(traceCtx,admission.Route.FluxID,admission.FluxRevision)
 admittedCtx:=runtime.WithAdmittedRoute(security.WithPrincipal(traceCtx,admission.Principal),admission.Route)
		if admission.FileService {
			// The hash never enters the context as data and is cleared when
			// dispatch returns. Rechecks are synchronous and request-bound.
			admittedCtx=runtime.WithFileHTTPAdmission(admittedCtx,runtime.FileHTTPAdmission{
				CredentialKind:admission.CredentialKind,CredentialID:admission.CredentialID,Method:original.Method,
				Recheck:func(call context.Context)error{
					check,cancel:=context.WithTimeout(call,5*time.Second);defer cancel()
					current,e:=admit(check,original.URL.Path)
					if e!=nil{return storage.ErrUnavailable}
					if current!=admission{return storage.ErrDenied}
					return nil
				},
 RecheckPath:func(call context.Context,path string)error{
  check,cancel:=context.WithTimeout(call,5*time.Second);defer cancel()
  current,e:=admit(check,path);if e!=nil{return storage.ErrUnavailable};if current!=admission{return storage.ErrDenied};return nil
 },
			})
		} else if admission.WorkerService {
            // Keep the credential hash only in the Core request closure until
            // synchronous worker exchange completes; never serialize it.
            admittedCtx = runtime.WithWorkerHTTPAdmission(admittedCtx, runtime.WorkerHTTPAdmission{
                Lease: runtime.HTTPLease{FluxID: admission.Route.FluxID, Revision: admission.FluxRevision},
                Route: admission.Route, Method: original.Method, Path: original.URL.Path,
                Recheck: func(call context.Context) error {
                    check, cancel := context.WithTimeout(call, 5*time.Second); defer cancel()
                    current, err := admit(check, original.URL.Path)
                    if err != nil { return storage.ErrUnavailable }
                    if current != admission { return storage.ErrDenied }
                    return nil
                },
            })
        }else{clear(hash)}
		r = r.Clone(admittedCtx)
		for name := range r.Header {
			n := strings.ToLower(name)
			if n == "authorization" || n == "cookie" || n == "forwarded" || n == "x-real-ip" || n == "x-client-cert" || n == "proxy-authorization" || strings.HasPrefix(n, "x-forwarded-") || strings.HasPrefix(n, "x-conflux-") {
				r.Header.Del(name)
			}
		}
		// The admitted HTTP adapter owns the byte and idle limits. No
		// blanket listener-level buffer cap applies to streaming Fluxes.
		// Watch the original request for late (undeclared) chunked trailers:
		// cloning the request would otherwise hide a newly allocated Trailer map.
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &trailerCheckedBody{ReadCloser: r.Body, request: original}
		}
		var dispatchStart time.Time
 if traceID!=""{dispatchStart=time.Now()}
 dispatched:=m.dispatch.DispatchHTTP(admission.Route.FluxID, admission.FluxRevision,w,r)
 if traceID!=""{
  dispatchOutcome:="unavailable"
  if dispatched{dispatchOutcome="dispatched"}
  diagnostics.Trace(traceCtx,"dispatch",dispatchOutcome,time.Since(dispatchStart),0,0)
 }
 if !dispatched {
			fail(503, "flux_unavailable")
			return
		}
		counter.dispatched.Add(1)
 outcome="dispatched"
	})
}

type trailerCheckedBody struct {
	io.ReadCloser
	request *http.Request
}

func (b *trailerCheckedBody) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	if e == io.EOF && len(b.request.Trailer) != 0 {
		return n, errors.New("request trailers are not supported")
	}
	return n, e
}

func canonicalWebDAVPath(r *http.Request)bool{
 if r.URL==nil||r.URL.IsAbs()||r.URL.Host!=""||!strings.HasPrefix(r.RequestURI,"/")||!connectivity.CanonicalDAVURL(r.URL){return false}
 raw,_,_:=strings.Cut(r.RequestURI,"?")
 return raw==r.URL.EscapedPath()
}
