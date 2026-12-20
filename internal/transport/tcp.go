package transport

import (
	"context"
	"crypto/tls"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// TCPDialer is single-destination transport material. It cannot accept a
// caller-supplied destination. It never resolves DNS until Dial is called.
type TCPDialer struct {
	endpoint connectivity.NetworkEndpoint
	egress   *Egress
 fence *connectivity.DestinationFence
	tls      *tls.Config
	resolver Resolver
	timeout  time.Duration
}

func NewTCPDialer(endpoint connectivity.NetworkEndpoint, policy connectivity.DestinationPolicy, protected []netip.AddrPort, cfg *tls.Config, resolver Resolver, timeout time.Duration) (*TCPDialer, error) {
	if endpoint.Protocol != connectivity.TCPProtocol || !endpoint.Valid() || timeout < time.Second || timeout > 60*time.Second {
		return nil, ErrEgress
	}
	fence,err:=policy.Fence(endpoint);if err!=nil{return nil,ErrEgress}
 e, err := CompileEgress(policy.AllowedCIDRs, policy.AllowLoopback, protected)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(endpoint.Host); err == nil && !e.Allows(ip, endpoint.Port) {
		return nil, ErrEgress
	}
	if endpoint.TLS {
		if cfg == nil || cfg.InsecureSkipVerify || cfg.ServerName != endpoint.Host || cfg.RootCAs == nil || cfg.MinVersion < tls.VersionTLS12 {
			return nil, ErrTLS
		}
		cfg = cfg.Clone()
		cfg.NextProtos = nil
		cfg.ClientSessionCache = nil
		cfg.SessionTicketsDisabled = true
	} else if cfg != nil {
		return nil, ErrTLS
	}
	return &TCPDialer{endpoint: endpoint, egress: e, fence:fence, tls: cfg, resolver: resolver, timeout: timeout}, nil
}
func (d *TCPDialer) Dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	ips, err := d.egress.Resolve(ctx, d.resolver, d.endpoint.Host, d.endpoint.Port)
	if err != nil {
		return nil, err
	}
	for _,ip:=range ips{if !d.fence.Allows(ip){return nil,ErrEgress}}
 dial := net.Dialer{KeepAlive: 30 * time.Second}
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(d.endpoint.Port))))
		if err != nil {
			continue
		}
		if d.tls == nil {
			return c, nil
		}
		t := tls.Client(c, d.tls.Clone())
		if err = t.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, ErrTLS
		}
		return t, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, ErrEgress
}
