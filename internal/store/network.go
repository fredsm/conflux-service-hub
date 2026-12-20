package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// NetworkPins identify revisions inspected during configuration validation.
// They are not dial grants or running leases.
type NetworkPins struct {
	ListenerRevision          int64 `json:"listener_revision"`
	DestinationPolicyRevision int64 `json:"destination_policy_revision"`
	EndpointRevision          int64 `json:"endpoint_revision,omitempty"`
}

func validateNetworkDraft(ctx context.Context, tx *sql.Tx, d flux.Definition) (NetworkPins, error) {
	var out NetworkPins
	if !flux.IsNetworkType(d.Type) {
		return out, nil
	}
	cfg, err := flux.NetworkSettingsFor(d)
	if err != nil {
		return out, err
	}
	get := func(id string) (ConnectivityRecord, error) {
		r, e := getConnectivity(ctx, tx, id)
		if errors.Is(e, ErrNotFound) {
			return r, connectivity.ErrReference
		}
		return r, e
	}
	l, err := get(cfg.ListenerID)
	if err != nil {
		return out, err
	}
	p, err := get(cfg.DestinationPolicyID)
	if err != nil {
		return out, err
	}
	listener, policy := l.Definition.Listener, p.Definition.DestinationPolicy
	if listener == nil || listener.Network == nil || listener.Network.FluxID != d.ID || (listener.Enabled && d.Type == flux.HTTPForwardProxyType) || policy == nil {
		return out, connectivity.ErrReference
	}
	out.ListenerRevision, out.DestinationPolicyRevision = l.Revision, p.Revision
	switch d.Type {
	case flux.HTTPForwardProxyType:
		if listener.Protocol != connectivity.ForwardProxyProtocol {
			return out, connectivity.ErrReference
		}
		return out, nil
	case flux.TCPProxyType:
		if listener.Protocol != connectivity.TCPProtocol {
			return out, connectivity.ErrReference
		}
	case flux.UDPProxyType:
		if listener.Protocol != connectivity.UDPProtocol {
			return out, connectivity.ErrReference
		}
	}
	endpoint, err := get(cfg.EndpointID)
	if err != nil {
		return out, err
	}
	e := endpoint.Definition.NetworkEndpoint
	if e == nil || e.Protocol != listener.Protocol || !policy.AllowsEndpoint(*e) {
		return out, connectivity.ErrReference
	}
	if d.Type == flux.TCPProxyType {
		inboundTLS := cfg.TLSMode == "terminate" || cfg.TLSMode == "bridge"
		outboundTLS := cfg.TLSMode == "originate" || cfg.TLSMode == "bridge"
		if inboundTLS != (listener.CertificateProfileID != "") || outboundTLS != e.TLS {
			return out, connectivity.ErrReference
		}
	}
	out.EndpointRevision = endpoint.Revision
	return out, nil
}

func (s *Store) ValidateNetworkConfiguration(ctx context.Context, d flux.Definition) (NetworkPins, error) {
	if !flux.IsNetworkType(d.Type) {
		return NetworkPins{}, flux.ErrNetworkSettings
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NetworkPins{}, err
	}
	defer tx.Rollback()
	pins, err := validateNetworkDraft(ctx, tx, d)
	if err != nil {
		return pins, err
	}
	return pins, tx.Commit()
}
