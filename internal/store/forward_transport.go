package store

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/transport"
	"net/netip"
	"time"
)

type ForwardPlan struct {
	FluxID   string
	Revision uint64
	Settings flux.NetworkSettings
}
type forwardSnapshot struct {
	listener   connectivity.Listener
	policy     connectivity.DestinationPolicy
	plan       ForwardPlan
	generation string
}

func (t *tlsValidator) forwardSnapshot(ctx context.Context, id string) (forwardSnapshot, error) {
	var out forwardSnapshot
	d, ok := t.defs[id]
	if !ok || d.Listener == nil || d.Listener.Network == nil || !d.Listener.Enabled || d.Listener.ClientTrustProfileID == "" || !t.vault.s.ForwardListenerApproved(*d.Listener) {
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
	if rev == 0 || json.Unmarshal(raw, &f) != nil || f.ID != fluxID || f.Type != flux.HTTPForwardProxyType || !f.Enabled {
		return out, ErrDenied
	}
	cfg, err := flux.NetworkSettingsFor(f)
	if err != nil || cfg.ListenerID != id {
		return out, ErrDenied
	}
	if _, err = validateNetworkDraft(ctx, t.tx, f); err != nil {
		return out, err
	}
	out.policy = *t.defs[cfg.DestinationPolicyID].DestinationPolicy
	h := sha256.New()
	fmt.Fprintf(h, "flux:%s:%d\n", f.ID, rev)
	for _, ref := range []string{id, cfg.DestinationPolicyID} {
		g, e := t.generation(ctx, ref)
		if e != nil {
			return out, e
		}
		fmt.Fprintln(h, g)
	}
	out.generation = hex.EncodeToString(h.Sum(nil))
	out.plan = ForwardPlan{FluxID: f.ID, Revision: rev, Settings: cfg}
	return out, nil
}

// The current registry and startup reservations are checked together. Avoid
// loops through any enabled service or reserved TCP-family listener.
func (t *tlsValidator) forwardProtected() ([]netip.AddrPort, error) {
	gate := t.vault.s.forwardDeployment.Load()
	if gate == nil {
		return nil, ErrDenied
	}
	seen := map[netip.AddrPort]bool{}
	var out []netip.AddrPort
	add := func(a netip.AddrPort) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, a := range gate.protected {
		add(a)
	}
	for _, b := range gate.approved {
		a, e := netip.ParseAddrPort(b.Address)
		if e != nil {
			return nil, e
		}
		add(a)
	}
	if tcp := t.vault.s.tcpDeployment.Load(); tcp != nil {
		for _, b := range tcp.approved {
			a, e := netip.ParseAddrPort(b.Address)
			if e != nil {
				return nil, e
			}
			add(a)
		}
	}
	for _, d := range t.defs {
		if d.Listener != nil && d.Listener.Enabled && d.Listener.Protocol != connectivity.UDPProtocol {
			a, e := netip.ParseAddrPort(d.Listener.Address)
			if e != nil {
				return nil, e
			}
			add(a)
		}
	}
	return out, nil
}
func (t *tlsValidator) forwardMaterial(ctx context.Context, s forwardSnapshot) (*tls.Config, error) {
	protected, e := t.forwardProtected()
	if e != nil {
		return nil, e
	}
	if _, e = transport.CompileEgress(s.policy.AllowedCIDRs, s.policy.AllowLoopback, protected); e != nil {
		return nil, e
	}
	cfg, e := t.inboundTLS(ctx, s.plan.Settings.ListenerID)
	if e != nil {
		return nil, e
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		return nil, ErrDenied
	}
	cfg.NextProtos = []string{"http/1.1"}
 if s.plan.Settings.AllowSOCKS5 {cfg.NextProtos=append(cfg.NextProtos,"socks5")}
	cfg.SessionTicketsDisabled = true
	return cfg, nil
}

// ForwardAccess revalidates the exact running lease, the enrolled client and
// its per-method policy, the request authority and (on recheck) actual peer.
func (v *Vault) ForwardAccess(ctx context.Context, id, generation, fluxID string, rev uint64, source netip.Addr, state tls.ConnectionState, host string, port uint16, method string, peer netip.AddrPort, now time.Time) (*transport.TCPDialer, error) {
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	t, e := newTLSValidator(ctx, v, tx, nil, now)
	if e != nil {
		return nil, e
	}
	s, e := t.forwardSnapshot(ctx, id)
	if e != nil {
		return nil, e
	}
	if s.generation != generation || s.plan.FluxID != fluxID || s.plan.Revision != rev || !TCPSourceAllowed(s.listener, source) {
		return nil, ErrDenied
	}
	scope := security.Scope{Resource: "flux:" + fluxID, Action: "invoke"}
 if method==security.SOCKS5ConnectMethod{
  if !s.plan.Settings.AllowSOCKS5||state.NegotiatedProtocol!="socks5"{return nil,ErrDenied}
  scope.Action="connect"
 }else if state.NegotiatedProtocol=="socks5"{return nil,ErrDenied}
	if method == "CONNECT" {
		if !s.plan.Settings.AllowCONNECT {
			return nil, ErrDenied
		}
		scope.Action = "connect"
		method = security.ProxyConnectMethod
	}
	req := security.AccessRequest{Scope: scope, Method: method}
	if !req.Valid() {
		return nil, ErrDenied
	}
	principal, decision, e := t.authorizeMTLS(ctx, id, state, req)
	if e != nil {
		return nil, e
	}
	if !principal.Valid() || !decision.Allowed {
		return nil, ErrDenied
	}
	protected, e := t.forwardProtected()
	if e != nil {
		return nil, e
	}
	dialer, e := transport.NewForwardDialer(host, port, s.policy, protected, nil, time.Duration(s.plan.Settings.ConnectTimeoutSeconds)*time.Second)
	if e != nil {
		return nil, e
	}
	if peer.IsValid() && !dialer.AllowsPeer(peer) {
		return nil, ErrDenied
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return dialer, nil
}
func (v *Vault) PrepareForwardConfiguration(ctx context.Context, d flux.Definition) error {
	if d.Type != flux.HTTPForwardProxyType {
		return flux.ErrNetworkSettings
	}
	cfg, e := flux.NetworkSettingsFor(d)
	if e != nil {
		return e
	}
	if !d.Enabled {
		return nil
	}
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = validateNetworkDraft(ctx, tx, d); e != nil {
		return e
	}
	t, e := newTLSValidator(ctx, v, tx, nil, time.Now())
	if e != nil {
		return e
	}
	l, p := t.defs[cfg.ListenerID].Listener, t.defs[cfg.DestinationPolicyID].DestinationPolicy
	if l == nil || p == nil || l.ClientTrustProfileID == "" || !v.s.ForwardListenerApproved(*l) {
		return flux.ErrNetworkUnavailable
	}
	if _, e = t.forwardMaterial(ctx, forwardSnapshot{listener: *l, policy: *p, plan: ForwardPlan{FluxID: d.ID, Settings: cfg}}); e != nil {
		return e
	}
	return tx.Commit()
}
