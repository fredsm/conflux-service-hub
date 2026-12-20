package store

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"net/netip"
)

type udpDeployment struct {
	approved  []connectivity.NetworkBind
	protected []netip.AddrPort
}

// EnableUDPProxy is a trusted startup-only opt-in, before restoration.
func (s *Store) EnableUDPProxy(ctx context.Context, addresses, protected []netip.AddrPort) error {
	if len(addresses) < 1 || len(addresses) > 16 || len(protected) < 2 || len(protected) > 64 {
		return connectivity.ErrInvalid
	}
	d := &udpDeployment{protected: append([]netip.AddrPort(nil), protected...)}
	for _, a := range addresses {
		l := connectivity.Listener{Protocol: connectivity.UDPProtocol, Address: a.String(), Network: &connectivity.NetworkListener{FluxID: "probe", SourceCIDRs: []string{"127.0.0.1/32"}}}
		b := connectivity.NetworkBind{Protocol: l.Protocol, Address: l.Address}
		if !connectivity.NetworkBindApproved(l, []connectivity.NetworkBind{b}, protected) {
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
		if l == nil || l.Protocol == connectivity.UDPProtocol {
			continue
		}
		if udpReserved(d, *l) {
			return connectivity.ErrConflict
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if !s.udpDeployment.CompareAndSwap(nil, d) {
		return connectivity.ErrConflict
	}
	return nil
}
func (s *Store) UDPListenerApproved(l connectivity.Listener) bool {
	d := s.udpDeployment.Load()
	return d != nil && l.Protocol == connectivity.UDPProtocol && connectivity.NetworkBindApproved(l, d.approved, d.protected)
}
func udpReserved(d *udpDeployment, l connectivity.Listener) bool {
	if d == nil || l.Protocol == connectivity.UDPProtocol {
		return false
	}
	for _, a := range d.approved {
		if connectivity.BindConflict(l, connectivity.Listener{Address: a.Address, Protocol: a.Protocol}) {
			return true
		}
	}
	return false
}
func (s *Store) UDPBindReserved(l connectivity.Listener) bool {
	return udpReserved(s.udpDeployment.Load(), l)
}
func (v *Vault) UDPBindReserved(l connectivity.Listener) bool { return v.s.UDPBindReserved(l) }
func (v *Vault) UDPExecutionAvailable() bool                  { return v.s.udpDeployment.Load() != nil }
