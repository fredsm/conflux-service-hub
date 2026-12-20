package store

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/transport"
)

type TCPPlan struct {
	FluxID   string
	Revision uint64
	Settings flux.NetworkSettings
}
type tcpSnapshot struct {
	listener   connectivity.Listener
	endpoint   connectivity.NetworkEndpoint
	policy     connectivity.DestinationPolicy
	plan       TCPPlan
	generation string
}

func (t *tlsValidator) tcpSnapshot(ctx context.Context, id string) (tcpSnapshot, error) {
	var out tcpSnapshot
	d, ok := t.defs[id]
	if !ok || d.Listener == nil || d.Listener.Network == nil || !d.Listener.Enabled || !t.vault.s.TCPListenerApproved(*d.Listener) {
		return out, ErrDenied
	}
	out.listener = *d.Listener
	fluxID := d.Listener.Network.FluxID
	var raw []byte
	var rev uint64
	if err := t.tx.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", fluxID).Scan(&rev, &raw); err != nil {
		return out, err
	}
	var f flux.Definition
	if rev == 0 || json.Unmarshal(raw, &f) != nil || f.ID != fluxID || f.Type != flux.TCPProxyType || !f.Enabled {
		return out, ErrDenied
	}
	cfg, err := flux.NetworkSettingsFor(f)
	if err != nil || cfg.ListenerID != id {
		return out, ErrDenied
	}
	if _, err = validateNetworkDraft(ctx, t.tx, f); err != nil {
		return out, err
	}
	out.endpoint = *t.defs[cfg.EndpointID].NetworkEndpoint
	out.policy = *t.defs[cfg.DestinationPolicyID].DestinationPolicy
	h := sha256.New()
	fmt.Fprintf(h, "flux:%s:%d\n", f.ID, rev)
	for _, ref := range []string{id, cfg.EndpointID, cfg.DestinationPolicyID} {
		g, e := t.generation(ctx, ref)
		if e != nil {
			return out, e
		}
		fmt.Fprintln(h, g)
	}
	out.generation = hex.EncodeToString(h.Sum(nil))
	out.plan = TCPPlan{FluxID: f.ID, Revision: rev, Settings: cfg}
	return out, nil
}
func (t *tlsValidator) tcpDialer(ctx context.Context, s tcpSnapshot, protected []netip.AddrPort) (*transport.TCPDialer, error) {
	var cfg *tls.Config
	e := s.endpoint
	if e.TLS {
		var roots *x509.CertPool
		if e.TrustProfileID != "" {
			r, err := t.trust(ctx, e.TrustProfileID)
			if err != nil {
				return nil, err
			}
			roots = r.pool
		} else {
			var err error
			roots, _, err = tlsmaterial.BuildTrust("system", nil, t.now)
			if err != nil {
				return nil, err
			}
		}
		var pair *tls.Certificate
		if e.ClientCertificateProfileID != "" {
			p, err := t.keypair(ctx, e.ClientCertificateProfileID, "client")
			if err != nil {
				return nil, err
			}
			pair = &p
		}
		var err error
		cfg, err = transport.OutboundTLS(e.Host, roots, pair)
		if err != nil {
			return nil, err
		}
	}
	binds := append([]netip.AddrPort(nil), protected...)
	for _, d := range t.defs {
		if d.Listener != nil && d.Listener.Enabled {
			a, err := netip.ParseAddrPort(d.Listener.Address)
			if err != nil {
				return nil, err
			}
			binds = append(binds, a)
		}
	}
	return transport.NewTCPDialer(e, s.policy, binds, cfg, nil, time.Duration(s.plan.Settings.ConnectTimeoutSeconds)*time.Second)
}
func TCPSourceAllowed(l connectivity.Listener, source netip.Addr) bool {
	if l.Network == nil || !source.IsValid() || source.Zone() != "" {
		return false
	}
	source = source.Unmap()
	for _, raw := range l.Network.SourceCIDRs {
		p, e := netip.ParsePrefix(raw)
		if e == nil && p.Contains(source) {
			return true
		}
	}
	return false
}

// TCPAccess rechecks the exact desired revision, listener generation, source
// network and (when configured) enrolled mTLS client policy in one transaction.
// Only the initial admitted connection requests a scoped dialer.
func (v *Vault) TCPAccess(ctx context.Context, id, generation, fluxID string, revision uint64, source netip.Addr, state *tls.ConnectionState, build bool, now time.Time) (*transport.TCPDialer, error) {
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t, err := newTLSValidator(ctx, v, tx, nil, now)
	if err != nil {
		return nil, err
	}
	s, err := t.tcpSnapshot(ctx, id)
	if err != nil {
		return nil, err
	}
	if s.generation != generation || s.plan.FluxID != fluxID || s.plan.Revision != revision || !TCPSourceAllowed(s.listener, source) {
		return nil, ErrDenied
	}
	if s.listener.CertificateProfileID != "" {
		if state == nil || !state.HandshakeComplete || state.DidResume || state.Version < tls.VersionTLS12 {
			return nil, ErrDenied
		}
		if _, err = t.certificate(ctx, s.listener.CertificateProfileID); err != nil {
			return nil, err
		}
		if s.listener.ClientTrustProfileID != "" {
			req := security.AccessRequest{Scope: security.Scope{Resource: "flux:" + fluxID, Action: "connect"}, Method: security.TCPConnectMethod}
			principal, decision, e := t.authorizeMTLS(ctx, id, *state, req)
			if e != nil {
				return nil, e
			}
			if !principal.Valid() || !decision.Allowed {
				return nil, ErrDenied
			}
		}
	} else if state != nil {
		return nil, ErrDenied
	}
	var dialer *transport.TCPDialer
	if build {
		dialer, err = t.tcpDialer(ctx, s, v.s.tcpDeployment.Load().protected)
		if err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return dialer, nil
}
func (v *Vault) PrepareTCPConfiguration(ctx context.Context, d flux.Definition) error {
	if d.Type != flux.TCPProxyType {
		return flux.ErrNetworkSettings
	}
	cfg, err := flux.NetworkSettingsFor(d)
	if err != nil {
		return err
	}
	if !d.Enabled {
		return nil
	}
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = validateNetworkDraft(ctx, tx, d); err != nil {
		return err
	}
	r, err := getConnectivity(ctx, tx, cfg.ListenerID)
	if err != nil {
		return err
	}
	if r.Definition.Listener == nil || !v.s.TCPListenerApproved(*r.Definition.Listener) {
		return flux.ErrNetworkUnavailable
	}
	t, err := newTLSValidator(ctx, v, tx, nil, time.Now())
	if err != nil {
		return err
	}
	e, p := t.defs[cfg.EndpointID].NetworkEndpoint, t.defs[cfg.DestinationPolicyID].DestinationPolicy
	if e == nil || p == nil {
		return connectivity.ErrReference
	}
	s := tcpSnapshot{listener: *r.Definition.Listener, endpoint: *e, policy: *p, plan: TCPPlan{FluxID: d.ID, Settings: cfg}}
	gate := v.s.tcpDeployment.Load()
	protected := append([]netip.AddrPort(nil), gate.protected...)
	addr, err := netip.ParseAddrPort(r.Definition.Listener.Address)
	if err != nil {
		return err
	}
	if !r.Definition.Listener.Enabled {
		protected = append(protected, addr)
	}
	if _, err = t.tcpDialer(ctx, s, protected); err != nil {
		return err
	}
	if r.Definition.Listener.CertificateProfileID != "" {
		if _, err = t.inboundTLS(ctx, cfg.ListenerID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
