package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/transport"
	"net/netip"
	"time"
)

type UDPPlan struct {
	FluxID   string
	Revision uint64
	Settings flux.NetworkSettings
}
type udpSnapshot struct {
	listener   connectivity.Listener
	endpoint   connectivity.NetworkEndpoint
	policy     connectivity.DestinationPolicy
	plan       UDPPlan
	generation string
}

func (t *tlsValidator) udpSnapshot(ctx context.Context, id string) (udpSnapshot, error) {
	var out udpSnapshot
	d, ok := t.defs[id]
	if !ok || d.Listener == nil || d.Listener.Network == nil || !d.Listener.Enabled || !t.vault.s.UDPListenerApproved(*d.Listener) {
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
	if rev == 0 || json.Unmarshal(raw, &f) != nil || f.ID != fluxID || f.Type != flux.UDPProxyType || !f.Enabled {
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
	out.plan = UDPPlan{FluxID: f.ID, Revision: rev, Settings: cfg}
	return out, nil
}

func (t *tlsValidator) udpDialer(s udpSnapshot, protected []netip.AddrPort) (*transport.UDPDialer, error) {
	binds := append([]netip.AddrPort(nil), protected...)
	for _, b := range t.vault.s.udpDeployment.Load().approved {
		a, e := netip.ParseAddrPort(b.Address)
		if e != nil {
			return nil, e
		}
		binds = append(binds, a)
	}
	for _, d := range t.defs {
		if d.Listener != nil && d.Listener.Enabled {
			a, e := netip.ParseAddrPort(d.Listener.Address)
			if e != nil {
				return nil, e
			}
			binds = append(binds, a)
		}
	}
	return transport.NewUDPDialer(s.endpoint, s.policy, binds, nil)
}
func (v *Vault) UDPAccess(ctx context.Context, id, generation, fluxID string, revision uint64, source netip.Addr, build bool, now time.Time) (*transport.UDPDialer, error) {
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t, err := newTLSValidator(ctx, v, tx, nil, now)
	if err != nil {
		return nil, err
	}
	s, err := t.udpSnapshot(ctx, id)
	if err != nil {
		return nil, err
	}
	if s.generation != generation || s.plan.FluxID != fluxID || s.plan.Revision != revision || !TCPSourceAllowed(s.listener, source) {
		return nil, ErrDenied
	}
	var dialer *transport.UDPDialer
	if build {
		dialer, err = t.udpDialer(s, v.s.udpDeployment.Load().protected)
		if err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return dialer, nil
}
func (v *Vault) PrepareUDPConfiguration(ctx context.Context, d flux.Definition) error {
	if d.Type != flux.UDPProxyType {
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
	t, err := newTLSValidator(ctx, v, tx, nil, time.Now())
	if err != nil {
		return err
	}
	l, e, p := t.defs[cfg.ListenerID].Listener, t.defs[cfg.EndpointID].NetworkEndpoint, t.defs[cfg.DestinationPolicyID].DestinationPolicy
	if l == nil || e == nil || p == nil || !v.s.UDPListenerApproved(*l) {
		return flux.ErrNetworkUnavailable
	}
	protected := append([]netip.AddrPort(nil), v.s.udpDeployment.Load().protected...)
	if !l.Enabled {
		a, err := netip.ParseAddrPort(l.Address)
		if err != nil {
			return err
		}
		protected = append(protected, a)
	}
	if _, err = t.udpDialer(udpSnapshot{listener: *l, endpoint: *e, policy: *p}, protected); err != nil {
		return err
	}
	return tx.Commit()
}
