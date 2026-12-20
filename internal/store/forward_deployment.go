package store

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"net/netip"
)

type forwardDeployment struct {
	approved  []connectivity.NetworkBind
	protected []netip.AddrPort
}

// EnableForwardProxy is a trusted startup-only opt-in, before restoration.
func (s *Store) EnableForwardProxy(ctx context.Context, addresses, protected []netip.AddrPort) error {
	if len(addresses) < 1 || len(addresses) > 16 || len(protected) < 2 || len(protected) > 64 {
		return connectivity.ErrInvalid
	}
	d := &forwardDeployment{protected: append([]netip.AddrPort(nil), protected...)}
	for _, a := range addresses {
		l := connectivity.Listener{Protocol: connectivity.ForwardProxyProtocol, Address: a.String(), CertificateProfileID: "probe-cert", ClientTrustProfileID: "probe-trust", Network: &connectivity.NetworkListener{FluxID: "probe", SourceCIDRs: []string{"127.0.0.1/32"}}}
		b := connectivity.NetworkBind{Protocol: l.Protocol, Address: l.Address}
		if s.TCPBindReserved(l) || !connectivity.NetworkBindApproved(l, []connectivity.NetworkBind{b}, protected) {
			return connectivity.ErrInvalid
		}
		for _, other := range d.approved {
			if connectivity.BindConflict(l, connectivity.Listener{Address: other.Address, Protocol: other.Protocol}) {
				return connectivity.ErrConflict
			}
		}
		d.approved = append(d.approved, b)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := listConnectivity(ctx, tx, "", connectivity.MaxDefinitions+1)
	if err != nil {
		return err
	}
	for _, r := range rows {
		l := r.Definition.Listener
		if l == nil || l.Protocol == connectivity.ForwardProxyProtocol {
			continue
		}
		if forwardReserved(d, *l) {
			return connectivity.ErrConflict
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if !s.forwardDeployment.CompareAndSwap(nil, d) {
		return connectivity.ErrConflict
	}
	return nil
}
func (s *Store) ForwardListenerApproved(l connectivity.Listener) bool {
	d := s.forwardDeployment.Load()
	return d != nil && l.Protocol == connectivity.ForwardProxyProtocol && connectivity.NetworkBindApproved(l, d.approved, d.protected)
}
func forwardReserved(d *forwardDeployment, l connectivity.Listener) bool {
	if d == nil || l.Protocol == connectivity.ForwardProxyProtocol {
		return false
	}
	for _, a := range d.approved {
		if connectivity.BindConflict(l, connectivity.Listener{Address: a.Address, Protocol: a.Protocol}) {
			return true
		}
	}
	return false
}
func (s *Store) ForwardBindReserved(l connectivity.Listener) bool {
	return forwardReserved(s.forwardDeployment.Load(), l)
}
func (v *Vault) ForwardBindReserved(l connectivity.Listener) bool { return v.s.ForwardBindReserved(l) }
func (v *Vault) ForwardExecutionAvailable() bool                  { return v.s.forwardDeployment.Load() != nil }
