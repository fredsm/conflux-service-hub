package management

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// Ingress is immutable after startup. Proxy mode authenticates the immediate
// TCP peer, never a client-controlled forwarding chain. A proxy must overwrite
// X-Forwarded-Proto and preserve the configured public Host.
type Ingress struct {
	proxies map[netip.Addr]struct{}
	host    string
	mode    string
}

type verifiedProxyKey struct{}
type managementModeKey struct{}

func connectionStatus(r *http.Request) string {
	mode, _ := r.Context().Value(managementModeKey{}).(string)
	if mode == "trusted-proxy" && secureRequest(r) {
		return "HTTPS \u00b7 Trusted reverse proxy"
	}
	if mode == "direct-https" && r.TLS != nil {
		return "HTTPS \u00b7 Direct management"
	}
	if r.TLS != nil {
		return "HTTPS \u00b7 Local management"
	}
	return "HTTP \u00b7 Local management"
}

func secureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	verified, _ := r.Context().Value(verifiedProxyKey{}).(bool)
	return verified
}

func NewIngress(mode, listen, cert, key, trusted, publicHost string) (*Ingress, error) {
	if mode == "" {
		mode = "local"
	}
	if (cert == "") != (key == "") {
		return nil, errors.New("TLS certificate and key must be supplied together")
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, errors.New("management listen must be an IP and port")
	}
	ip, err := netip.ParseAddr(host)
	n, portErr := strconv.Atoi(port)
	if err == nil {
		ip = ip.Unmap()
	}
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || portErr != nil || n < 0 || n > 65535 {
		return nil, errors.New("management listen must be a concrete IP and numeric port")
	}
	switch mode {
	case "local":
		if !ip.IsLoopback() {
			return nil, errors.New("local management must bind to loopback")
		}
	case "direct-https":
		if cert == "" {
			return nil, errors.New("direct-https management requires TLS")
		}
	case "trusted-proxy":
		if !ip.IsPrivate() && !ip.IsLoopback() {
			return nil, errors.New("trusted-proxy management must bind to a private or loopback IP")
		}
		p := &Ingress{proxies: make(map[netip.Addr]struct{}), host: strings.ToLower(publicHost), mode: mode}
		if !validProxyHost(p.host) {
			return nil, errors.New("trusted-proxy requires a public DNS hostname without scheme or port")
		}
		for _, entry := range strings.Split(trusted, ",") {
			entry = strings.TrimSpace(entry)
			a, e := netip.ParseAddr(entry)
			if e != nil {
				prefix, pe := netip.ParsePrefix(entry)
				if pe != nil || prefix.Bits() != prefix.Addr().BitLen() {
					return nil, errors.New("trusted proxies must be individual IP addresses or host CIDRs")
				}
				a = prefix.Addr()
			}
			a = a.Unmap()
			if a.Zone() != "" || (!a.IsPrivate() && !a.IsLoopback()) {
				return nil, errors.New("trusted proxies must be private or loopback IP addresses")
			}
			p.proxies[a] = struct{}{}
		}
		return p, nil
	default:
		return nil, errors.New("unknown management mode")
	}
	if trusted != "" || publicHost != "" {
		return nil, errors.New("proxy settings require trusted-proxy mode")
	}
	return &Ingress{mode: mode}, nil
}

func validProxyHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (p *Ingress) Wrap(next http.Handler) http.Handler {
	if p == nil {
		return next
	}
	if len(p.proxies) == 0 {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p.mode == "direct-https" && r.TLS == nil {
				writeError(w, r, http.StatusUpgradeRequired, "https_required")
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), managementModeKey{}, p.mode)))
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip, parseErr := netip.ParseAddr(host)
		_, trusted := p.proxies[ip.Unmap()]
		if err != nil || parseErr != nil || !trusted {
			writeError(w, r, http.StatusForbidden, "untrusted_proxy")
			return
		}
		proto := r.Header.Values("X-Forwarded-Proto")
		if len(proto) != 1 || proto[0] != "https" {
			writeError(w, r, http.StatusUpgradeRequired, "https_required")
			return
		}
		// NPM forwards the public Host. Do not derive the origin from XFH.
		forwardedHost := r.Header.Values("X-Forwarded-Host")
		if !strings.EqualFold(r.Host, p.host) || len(forwardedHost) > 1 ||
			(len(forwardedHost) == 1 && !strings.EqualFold(forwardedHost[0], p.host)) {
			writeError(w, r, http.StatusForbidden, "invalid_proxy_host")
			return
		}
		r = r.Clone(context.WithValue(context.WithValue(r.Context(), verifiedProxyKey{}, true), managementModeKey{}, p.mode))
		r.Host = p.host
		// Do not forward client-supplied chain, peer, or identity assertions.
		for name := range r.Header {
			lower := strings.ToLower(name)
			if lower == "forwarded" || lower == "x-real-ip" || strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-original-") {
				delete(r.Header, name)
			}
		}
		next.ServeHTTP(w, r)
	})
}
