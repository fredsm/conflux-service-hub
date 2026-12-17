package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/transport"
)

// validateHTTPDependencies checks only the exact typed resource and optional
// granted credential metadata. It must never decrypt a credential or dial.
func validateHTTPDependencies(ctx context.Context, tx *sql.Tx, d flux.Definition, now time.Time) (ConnectivityRecord, error) {
	s, err := flux.HTTPSettingsFor(d)
	if err != nil {
		return ConnectivityRecord{}, err
	}
	rec, err := getConnectivity(ctx, tx, s.UpstreamID)
	if err == ErrNotFound {
		return rec, connectivity.ErrReference
	}
	if err != nil {
		return rec, err
	}
	if rec.Definition.Upstream == nil {
		return rec, connectivity.ErrReference
	}
	if s.AuthRef != "" {
		if !strings.HasPrefix(rec.Definition.Upstream.Origin, "https://") {
			return rec, ErrVaultInvalid
		}
		r, err := validateVaultReference(ctx, tx, d.ID, s.AuthRef, now)
		if err != nil {
			return rec, err
		}
		switch s.AuthMode {
		case "basic":
			if r.Type != "username-password" {
				return rec, ErrVaultInvalid
			}
		case "bearer":
			if r.Type != "api-token" && r.Type != "api-key" {
				return rec, ErrVaultInvalid
			}
		case "api-key":
			if r.Type != "api-key" && r.Type != "api-token" {
				return rec, ErrVaultInvalid
			}
		default:
			return rec, ErrVaultInvalid
		}
	}
	return rec, nil
}

// PrepareHTTPDependencies is deliberately a configuration-only proof, not
// a traffic authorization decision. No DNS or upstream IO occurs.
func (v *Vault) PrepareHTTPDependencies(ctx context.Context, d flux.Definition, protected []netip.AddrPort, now time.Time) (int64, error) {
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rec, err := validateHTTPDependencies(ctx, tx, d, now)
	if err != nil {
		return 0, err
	}
	defs, err := listConnectivity(ctx, tx, "", connectivity.MaxDefinitions+1)
	if err != nil {
		return 0, err
	}
	binds := append([]netip.AddrPort(nil), protected...)
	for _, r := range defs {
		if r.Definition.Listener != nil && r.Definition.Listener.Enabled {
			a, err := netip.ParseAddrPort(r.Definition.Listener.Address)
			if err != nil {
				return 0, err
			}
			binds = append(binds, a)
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	status, err := v.UpstreamTransportStatus(ctx, rec.Definition.ID, binds, now)
	if err != nil {
		return 0, err
	}
	if !status.Valid || status.Revision != rec.Revision {
		return 0, connectivity.ErrConflict
	}
	return rec.Revision, nil
}

// BuildFluxUpstreamClient is the future HTTP engine's scoped outbound entry.
// Resolve the exact enabled desired Flux revision and upstream binding in
// the same transaction as TLS/egress preparation. The caller must already
// hold a valid request lease from the embedded executor. Credentials stay
// within a single-use origin-scoped transport.
func (v *Vault) BuildFluxUpstreamClient(ctx context.Context, fluxID string, revision uint64, upstreamID, method string, protected []netip.AddrPort, now time.Time) (*http.Client, error) {
	client, _, err := v.BuildFluxUpstreamSnapshot(ctx, fluxID, revision, upstreamID, method, protected, now)
	return client, err
}

// BuildFluxUpstreamSnapshot returns the origin from the same transaction as
// its scoped transport. A resource edit cannot mix an old origin with a new
// TLS/egress policy. All enabled service binds are protected against loops.
func (v *Vault) BuildFluxUpstreamSnapshot(ctx context.Context, fluxID string, revision uint64, upstreamID, method string, protected []netip.AddrPort, now time.Time) (*http.Client, *url.URL, error) {
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	var actual uint64
	var raw []byte
	if err = tx.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", fluxID).Scan(&actual, &raw); err != nil {
		return nil, nil, err
	}
	var d flux.Definition
	if actual != revision || revision == 0 || json.Unmarshal(raw, &d) != nil || d.ID != fluxID || !d.Enabled {
		return nil, nil, ErrDenied
	}
	settings, err := flux.HTTPSettingsFor(d)
	if err != nil || settings.UpstreamID != upstreamID || !slices.Contains(settings.Methods, method) {
		return nil, nil, ErrDenied
	}
	rec, err := validateHTTPDependencies(ctx, tx, d, now)
	if err != nil {
		return nil, nil, err
	}
	t, err := newTLSValidator(ctx, v, tx, nil, now)
	if err != nil {
		return nil, nil, err
	}
	origin, err := url.Parse(rec.Definition.Upstream.Origin)
	if err != nil {
		return nil, nil, err
	}
	binds := append([]netip.AddrPort(nil), protected...)
	for _, def := range t.defs {
		if def.Listener != nil && def.Listener.Enabled {
			a, err := netip.ParseAddrPort(def.Listener.Address)
			if err != nil {
				return nil, nil, err
			}
			binds = append(binds, a)
		}
	}
	client, err := t.upstreamClient(ctx, upstreamID, binds)
	if err != nil {
		return nil, nil, err
	}
	if err = transport.ConfigureUpstreamTimeouts(client, time.Duration(settings.ConnectTimeoutSeconds)*time.Second, time.Duration(settings.ResponseHeaderTimeoutSeconds)*time.Second); err != nil {
		client.CloseIdleConnections()
		return nil, nil, err
	}
	if settings.AuthRef != "" {
		if err = v.attachUpstreamCredential(ctx, tx, client, origin, d.ID, method, settings, now); err != nil {
			client.CloseIdleConnections()
			return nil, nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		client.CloseIdleConnections()
		return nil, nil, err
	}
	return client, origin, nil
}
