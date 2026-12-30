package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

var ErrEgress = errors.New("upstream destination not permitted")

// Resolver is injectable for DNS rebinding and mixed-answer tests.
type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type Egress struct {
	prefixes  []netip.Prefix
	loopback  bool
	protected []netip.AddrPort
}

var compatibleIPv4 = netip.MustParsePrefix("::/96")

var neverEgress = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	// IPv6 transition routes can reach IPv4 destinations outside numeric-IP fences.
	netip.MustParsePrefix("2001::/32"),       // Teredo
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated, not IPv4-mapped
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local

	netip.MustParsePrefix("ff00::/8"),
}

func CompileEgress(cidrs []string, loopback bool, protected []netip.AddrPort) (*Egress, error) {
	if len(cidrs) == 0 || !connectivity.ValidEgressDefinition(cidrs, loopback) || len(protected) > 64 {
		return nil, ErrEgress
	}
	e := &Egress{loopback: loopback}
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, ErrEgress
		}
		e.prefixes = append(e.prefixes, p)
	}
	for _, p := range protected {
		if !p.IsValid() || p.Port() == 0 || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return nil, ErrEgress
		}
		e.protected = append(e.protected, p)
	}
	return e, nil
}

func (e *Egress) Allows(ip netip.Addr, port uint16) bool {
	if e == nil || !ip.IsValid() || ip.Zone() != "" || port == 0 {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		// Default management/readiness listeners are never upstreams.
		if !e.loopback || port == 8443 || port == 8444 {
			return false
		}
	} else if !ip.IsGlobalUnicast() || compatibleIPv4.Contains(ip) {
		return false
	}
	for _, p := range neverEgress {
		if p.Contains(ip) {
			return false
		}
	}
	for _, p := range e.protected {
		if p.Port() == port && (p.Addr().IsUnspecified() || p.Addr() == ip) {
			return false
		}
	}
	for _, p := range e.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Resolve checks every DNS answer before allowing any connection. The
// transport dials only the approved numeric addresses, never the hostname,
// so a second DNS lookup cannot change the destination.
func (e *Egress) Resolve(ctx context.Context, resolver Resolver, host string, port uint16) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !e.Allows(ip, port) {
			return nil, ErrEgress
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 || len(ips) > 16 {
		return nil, ErrEgress
	}
	seen := make(map[netip.Addr]bool)
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if !e.Allows(ip, port) {
			return nil, ErrEgress
		}
		ip = ip.Unmap()
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out, nil
}

type originTransport struct {
	origin   *url.URL
	inner    *http.Transport
	egress   *Egress
	resolver Resolver
	port     uint16
	h3       *http3Outbound
}

// Only the registered origin may be used. Caller-provided Host overrides,
// userinfo, CONNECT, proxy authorization and protocol upgrades are rejected.
func (t *originTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.URL.Scheme != t.origin.Scheme || req.URL.Host != t.origin.Host ||
		req.URL.User != nil || req.URL.Opaque != "" || req.URL.Fragment != "" ||
		(req.Host != "" && req.Host != t.origin.Host) || !security.ValidMethod(req.Method) ||
		len(req.Header.Values("Proxy-Authorization")) != 0 || len(req.Header.Values("Upgrade")) != 0 {
		if req != nil && req.Body != nil {
			req.Body.Close()
		}
		return nil, ErrEgress
	}
	if t.h3 != nil {
		return t.h3.roundTrip(t, req)
	}
	return t.inner.RoundTrip(req)
}
func (t *originTransport) CloseIdleConnections() { t.inner.CloseIdleConnections() }

// UpstreamClient constructs a bounded, origin-scoped HTTP transport snapshot.
// protected must include any non-default management/readiness addresses
// supplied by the future listener manager. No environment proxy is used.
// No automatic redirects or body buffering/compression are introduced.
func UpstreamClient(u connectivity.Upstream, tlsConfig *tls.Config, protected []netip.AddrPort, resolver Resolver) (*http.Client, error) {
	def := connectivity.Definition{ID: "upstream", Name: "Upstream", Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &u}}
	if def.Validate() != nil {
		return nil, ErrEgress
	}
	origin, err := url.Parse(u.Origin)
	if err != nil {
		return nil, ErrEgress
	}
	e, err := CompileEgress(u.AllowedCIDRs, u.AllowLoopback, protected)
	if err != nil {
		return nil, err
	}
	host := origin.Hostname()
	port := origin.Port()
	if port == "" {
		if origin.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return nil, ErrEgress
	}
	if origin.Scheme == "https" {
		if tlsConfig == nil || tlsConfig.ServerName != host || tlsConfig.InsecureSkipVerify || tlsConfig.RootCAs == nil || tlsConfig.MinVersion < tls.VersionTLS12 {
			return nil, ErrTLS
		}
		tlsConfig = tlsConfig.Clone()
	} else if tlsConfig != nil {
		return nil, ErrTLS
	}
	dialer := &net.Dialer{KeepAlive: 30 * time.Second}
	var inner *http.Transport
	inner = &http.Transport{
		Proxy: nil, TLSClientConfig: tlsConfig,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: time.Second, IdleConnTimeout: 30 * time.Second,
		MaxIdleConns: 8, MaxIdleConnsPerHost: 8, MaxConnsPerHost: 16,
		MaxResponseHeaderBytes: 64 << 10, DisableCompression: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			h, q, err := net.SplitHostPort(address)
			if err != nil || h != host || q != port || network != "tcp" {
				return nil, ErrEgress
			}
			ctx, cancel := context.WithTimeout(ctx, inner.TLSHandshakeTimeout)
			defer cancel()
			ips, err := e.Resolve(ctx, resolver, host, uint16(p))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
			}
			return nil, ErrEgress
		},
	}
	return &http.Client{Transport: &originTransport{origin: origin, inner: inner, egress: e, resolver: resolver, port: uint16(p)}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// ConfigureUpstreamTimeouts may only be called on a newly constructed,
// unused origin client, before any credential wrapper is installed.
// The dial budget covers DNS and all permitted numeric connection attempts;
// the TLS handshake receives the same independent budget.
func ConfigureUpstreamTimeouts(client *http.Client, connect, headers time.Duration) error {
	if client == nil || connect < time.Second || connect > 60*time.Second || headers < time.Second || headers > 300*time.Second {
		return ErrEgress
	}
	t, ok := client.Transport.(*originTransport)
	if !ok {
		return ErrEgress
	}
	t.inner.TLSHandshakeTimeout = connect
	t.inner.ResponseHeaderTimeout = headers
	return nil
}
