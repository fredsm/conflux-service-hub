package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	http3PoolEntries = 16
	http3PoolStreams = 8
	http3PoolIdle    = 10 * time.Second
	http3PoolAge     = time.Minute
)

// HTTP3Pool is created only for the opt-in service plane. Each entry is
// scoped to a trusted adapter and fresh upstream/TLS/egress snapshot.
// Connections in retirement continue only already admitted streams.
type HTTP3Pool struct {
	mu       sync.Mutex
	entries  map[string]*pooledHTTP3Conn
	draining bool
	active   int
	done     chan struct{}
}

func NewHTTP3Pool() *HTTP3Pool {
	return &HTTP3Pool{entries: make(map[string]*pooledHTTP3Conn), done: make(chan struct{})}
}
func (p *HTTP3Pool) begin() (func(), bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.draining || p.active >= http3PoolEntries*http3PoolStreams {
		return nil, false
	}
	p.active++
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.active--
			if p.draining && p.active == 0 {
				close(p.done)
			}
		})
	}, true
}
func (p *HTTP3Pool) Drain() {
	p.mu.Lock()
	if p.draining {
		p.mu.Unlock()
		return
	}
	p.draining = true
	var idle []*pooledHTTP3Conn
	for key, c := range p.entries {
		delete(p.entries, key)
		c.retired = true
		c.stopIdle()
		if c.users == 0 {
			idle = append(idle, c)
		}
	}
	if p.active == 0 {
		close(p.done)
	}
	p.mu.Unlock()
	for _, c := range idle {
		c.close()
	}
}
func (p *HTTP3Pool) Wait(ctx context.Context) error {
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type http3PoolKey struct {
	scope, generation, origin string
	peer                      netip.AddrPort
	roots                     *x509.CertPool
	client                    [32]byte
	egress                    *Egress
}

func makeHTTP3PoolKey(h *http3Outbound, t *originTransport, peer netip.AddrPort) http3PoolKey {
	hash := sha256.New()
	for _, cert := range h.tls.Certificates {
		for _, der := range cert.Certificate {
			v := sha256.Sum256(der)
			hash.Write(v[:])
		}
	}
	var client [32]byte
	copy(client[:], hash.Sum(nil))
	return http3PoolKey{scope: h.selection.ID + "/" + h.selection.Scope, generation: h.generation,
		origin: t.origin.String(), peer: peer, roots: h.tls.RootCAs, client: client, egress: t.egress}
}
func (k http3PoolKey) matches(other http3PoolKey) bool {
	return k.scope == other.scope && k.generation == other.generation && k.origin == other.origin && k.peer == other.peer &&
		k.client == other.client && k.roots.Equal(other.roots) && k.egress.loopback == other.egress.loopback &&
		slices.Equal(k.egress.prefixes, other.egress.prefixes) && slices.Equal(k.egress.protected, other.egress.protected)
}

type pooledHTTP3Conn struct {
	conn    *quic.Conn
	client  *http3.ClientConn
	packet  *fixedHTTP3Packet
	tr      *quic.Transport
	release func()
	pool    *HTTP3Pool
	key     http3PoolKey
	created time.Time
	once    sync.Once
	// guarded by pool.mu (except when never pooled).
	users     int
	retired   bool
	idle      *time.Timer
	idleEpoch uint64
}

func (c *pooledHTTP3Conn) stopIdle() {
	c.idleEpoch++
	if c.idle != nil {
		c.idle.Stop()
		c.idle = nil
	}
}
func (c *pooledHTTP3Conn) close() {
	c.once.Do(func() {
		if c.pool != nil {
			p := c.pool
			p.mu.Lock()
			if p.entries[c.key.scope] == c {
				delete(p.entries, c.key.scope)
			}
			c.retired = true
			c.stopIdle()
			p.mu.Unlock()
		}
		_ = c.conn.CloseWithError(0x100, "")
		_ = c.packet.Close()
		_ = c.tr.Close()
		c.release()
	})
}
func (c *pooledHTTP3Conn) valid(k http3PoolKey, cfg *tls.Config) bool {
	if c.conn.Context().Err() != nil || time.Since(c.created) >= http3PoolAge || !c.key.matches(k) {
		return false
	}
	actual, ok := c.conn.RemoteAddr().(*net.UDPAddr)
	if !ok || actual.AddrPort() != k.peer {
		return false
	}
	state := c.conn.ConnectionState().TLS
	if len(state.PeerCertificates) == 0 {
		return false
	}
	// Recheck certificate validity against the freshly loaded trust roots
	// on reuse (including time validity, name and EKU).
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: cfg.ServerName, Roots: cfg.RootCAs, Intermediates: intermediates, CurrentTime: time.Now()})
	return err == nil
}

// take returns busy separately so saturation cannot silently downgrade or
// create a connection fan-out for an already authorized scope.
func (p *HTTP3Pool) take(k http3PoolKey, cfg *tls.Config) (*pooledHTTP3Conn, bool) {
	p.mu.Lock()
	if p.draining {
		p.mu.Unlock()
		return nil, true
	}
	c := p.entries[k.scope]
	if c == nil {
		p.mu.Unlock()
		return nil, false
	}
	if !c.valid(k, cfg) {
		delete(p.entries, k.scope)
		c.retired = true
		c.stopIdle()
		idle := c.users == 0
		p.mu.Unlock()
		if idle {
			c.close()
		}
		return nil, false
	}
	if c.users >= http3PoolStreams {
		p.mu.Unlock()
		return nil, true
	}
	c.stopIdle()
	c.users++
	p.mu.Unlock()
	return c, false
}
func (p *HTTP3Pool) publish(c *pooledHTTP3Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.users = 1
	if p.draining || len(p.entries) >= http3PoolEntries || p.entries[c.key.scope] != nil {
		c.retired = true // concurrent dial winner owns the cache slot
		return
	}
	p.entries[c.key.scope] = c
}
func (p *HTTP3Pool) put(c *pooledHTTP3Conn, retire bool) {
	p.mu.Lock()
	c.users--
	if retire {
		if p.entries[c.key.scope] == c {
			delete(p.entries, c.key.scope)
		}
		c.retired = true
	}
	if c.users != 0 {
		p.mu.Unlock()
		return
	}
	if c.retired || p.draining || c.conn.Context().Err() != nil || time.Since(c.created) >= http3PoolAge {
		p.mu.Unlock()
		c.close()
		return
	}
	c.stopIdle()
	epoch := c.idleEpoch
	wait := min(http3PoolIdle, http3PoolAge-time.Since(c.created))
	c.idle = time.AfterFunc(wait, func() {
		p.mu.Lock()
		if c.users != 0 || c.idleEpoch != epoch || c.retired {
			p.mu.Unlock()
			return
		}
		c.retired = true
		if p.entries[c.key.scope] == c {
			delete(p.entries, c.key.scope)
		}
		p.mu.Unlock()
		c.close()
	})
	p.mu.Unlock()
}
