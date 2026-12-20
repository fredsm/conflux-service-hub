package forwardflux

import (
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

var errRequest = errors.New("invalid proxy request")

func authority(raw string, defaultPort uint16) (runtime.ForwardTarget, error) {
	var t runtime.ForwardTarget
	host, port, e := net.SplitHostPort(raw)
	if e != nil {
		if defaultPort == 0 {
			return t, errRequest
		}
		host = raw
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
			ip, e := netip.ParseAddr(host)
			if e != nil || !ip.Is6() {
				return t, errRequest
			}
		} else if strings.ContainsAny(host, ":[]") {
			return t, errRequest
		}
		port = strconv.Itoa(int(defaultPort))
	} else if raw != net.JoinHostPort(host, port) {
		return t, errRequest
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil || n == 0 || strconv.FormatUint(n, 10) != port || !connectivity.ValidHost(host) {
		return t, errRequest
	}
	if ip, e := netip.ParseAddr(host); e == nil && ip.String() != host {
		return t, errRequest
	}
	return runtime.ForwardTarget{Host: host, Port: uint16(n)}, nil
}
func requestTarget(r *http.Request) (runtime.ForwardTarget, error) {
	var t runtime.ForwardTarget
	if r == nil || r.URL == nil || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.URL.User != nil || r.URL.Opaque != "" || r.URL.Fragment != "" || r.Header.Get("Upgrade") != "" || r.Header.Get("Expect") != "" || len(r.Trailer) != 0 {
		return t, errRequest
	}
	for _, v := range r.Header.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return t, errRequest
			}
		}
	}
	if r.Method == "CONNECT" {
		if r.URL.Scheme != "" || r.URL.Host != r.RequestURI || r.URL.Path != "" || r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return t, errRequest
		}
		return authority(r.RequestURI, 0)
	}
	switch r.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return t, errRequest
	}
	if r.URL.Scheme != "http" || !r.URL.IsAbs() || r.URL.Host == "" || !strings.HasPrefix(r.RequestURI, "http://") {
		return t, errRequest
	}
	return authority(r.URL.Host, 80)
}
func stripHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade", "Forwarded", "Via"} {
		h.Del(name)
	}
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
			h.Del(name)
		}
	}
}
