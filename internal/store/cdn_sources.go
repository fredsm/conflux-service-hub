package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/transport"
)

// CDNSourceSnapshot contains metadata only, never a credential or client.
type CDNSourceSnapshot struct {
	ID, Kind, Prefix string
	Revision         int64
	Storage          connectivity.Storage
	CachePolicy      connectivity.CachePolicy
	Cacheable        bool
}

func cdnSnapshots(ctx context.Context, tx *sql.Tx, d flux.Definition, now time.Time) (flux.CDNSettings, []CDNSourceSnapshot, error) {
	settings, err := flux.CDNSettingsFor(d)
	if err != nil {
		return settings, nil, err
	}
	if !settings.DeliveryEnabled() {
		return settings, nil, flux.ErrCDNSettings
	}
	if err = validateCDNDraft(ctx, tx, d, now); err != nil {
		return settings, nil, err
	}
	out := make([]CDNSourceSnapshot, 0, len(settings.Sources))
	for _, src := range settings.Sources {
		rec, e := getConnectivity(ctx, tx, src.ResourceID)
		if e != nil {
			return settings, nil, e
		}
		pin := CDNSourceSnapshot{ID: src.ResourceID, Kind: src.Kind, Prefix: src.Prefix, Revision: rec.Revision}
		if rec.Definition.Storage != nil {
			pin.Storage = *rec.Definition.Storage
			pin.Cacheable = true
		} else if u := rec.Definition.Upstream; u != nil {
			// Authenticated origins or custom credential/trust profiles always use
			// live transport. Cached bytes must not bypass their security lifecycle.
			pin.Cacheable = src.AuthRef == "" && u.ClientCertificateProfileID == "" && u.TrustProfileID == ""
		}
		out = append(out, pin)
	}
	if settings.CachePolicyID != "" {
		rec, e := getConnectivity(ctx, tx, settings.CachePolicyID)
		if e != nil {
			return settings, nil, e
		}
		p := rec.Definition.CachePolicy
		if p == nil || !p.Valid() {
			return settings, nil, flux.ErrCDNSettings
		}
		out = append(out, CDNSourceSnapshot{ID: settings.CachePolicyID, Kind: connectivity.CachePolicyKind, Revision: rec.Revision, CachePolicy: *p})
	}
	return settings, out, nil
}
func cdnBinds(defs map[string]connectivity.Definition, protected []netip.AddrPort) ([]netip.AddrPort, error) {
	binds := append([]netip.AddrPort(nil), protected...)
	for _, def := range defs {
		if def.Listener != nil && def.Listener.Enabled {
			a, err := netip.ParseAddrPort(def.Listener.Address)
			if err != nil {
				return nil, err
			}
			binds = append(binds, a)
		}
	}
	return binds, nil
}

// PrepareCDNSources checks configuration without network or storage IO.
func (v *Vault) PrepareCDNSources(ctx context.Context, d flux.Definition, protected []netip.AddrPort, now time.Time) ([]CDNSourceSnapshot, error) {
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	_, out, err := cdnSnapshots(ctx, tx, d, now)
	if err != nil {
		return nil, err
	}
	defs, err := listConnectivity(ctx, tx, "", connectivity.MaxDefinitions+1)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]connectivity.Definition, len(defs))
	for _, r := range defs {
		byID[r.Definition.ID] = r.Definition
	}
	binds, err := cdnBinds(byID, protected)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	for _, src := range out {
		if src.Kind == flux.CDNRemote {
			status, e := v.UpstreamTransportStatus(ctx, src.ID, binds, now)
			if e != nil {
				return nil, e
			}
			if !status.Valid || status.Revision != src.Revision {
				return nil, connectivity.ErrConflict
			}
		}
	}
	return out, nil
}
func currentCDNSources(ctx context.Context, tx *sql.Tx, id string, revision uint64, want []CDNSourceSnapshot, now time.Time) (flux.CDNSettings, error) {
	var actual uint64
	var raw []byte
	if err := tx.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", id).Scan(&actual, &raw); err != nil {
		return flux.CDNSettings{}, err
	}
	var d flux.Definition
	if actual != revision || revision == 0 || json.Unmarshal(raw, &d) != nil || d.ID != id || !d.Enabled {
		return flux.CDNSettings{}, ErrDenied
	}
	settings, got, err := cdnSnapshots(ctx, tx, d, now)
	if err != nil {
		return settings, err
	}
	if !slices.Equal(got, want) {
		return settings, ErrDenied
	}
	return settings, nil
}
func (s *Store) CheckCDNSources(ctx context.Context, id string, revision uint64, want []CDNSourceSnapshot, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = currentCDNSources(ctx, tx, id, revision, want, now); err != nil {
		return err
	}
	return tx.Commit()
}

// BuildCDNUpstreamSnapshot binds origin, egress, TLS and live credential
// grants to the exact selected remote source of an enabled Flux revision.
func (v *Vault) BuildCDNUpstreamSnapshot(ctx context.Context, id string, revision uint64, want []CDNSourceSnapshot, index int, method string, protected []netip.AddrPort, now time.Time) (*http.Client, *url.URL, error) {
	if method != "GET" && method != "HEAD" {
		return nil, nil, ErrDenied
	}
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	settings, err := currentCDNSources(ctx, tx, id, revision, want, now)
	if err != nil {
		return nil, nil, err
	}
	if index < 0 || index >= len(settings.Sources) || settings.Sources[index].Kind != flux.CDNRemote {
		return nil, nil, ErrDenied
	}
	src := settings.Sources[index]
	t, err := newTLSValidator(ctx, v, tx, nil, now)
	if err != nil {
		return nil, nil, err
	}
	def := t.defs[src.ResourceID]
	if def.Upstream == nil {
		return nil, nil, ErrDenied
	}
	origin, err := url.Parse(def.Upstream.Origin)
	if err != nil {
		return nil, nil, err
	}
	binds, err := cdnBinds(t.defs, protected)
	if err != nil {
		return nil, nil, err
	}
	client, err := t.upstreamClient(ctx, src.ResourceID, binds)
	if err != nil {
		return nil, nil, err
	}
	if err = transport.ConfigureUpstreamTimeouts(client, time.Duration(settings.ConnectTimeoutSeconds)*time.Second, time.Duration(settings.ResponseHeaderTimeoutSeconds)*time.Second); err != nil {
		client.CloseIdleConnections()
		return nil, nil, err
	}
	if src.AuthRef != "" {
		auth := flux.HTTPSettings{AuthMode: src.AuthMode, AuthRef: src.AuthRef, AuthHeader: src.AuthHeader}
		if err = v.attachUpstreamCredential(ctx, tx, client, origin, id, method, auth, now); err != nil {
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
