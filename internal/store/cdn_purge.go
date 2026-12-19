package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

// AuthorizeCDNPurge records the authorized request before the disposable
// runtime mutation. The orchestrator separately records its actual outcome.
func (s *Store) AuthorizeCDNPurge(ctx context.Context, a SessionActor, id string, expected uint64, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = requireActor(ctx, tx, a, security.FluxWrite, true, now); err != nil {
		return err
	}
	var revision uint64
	var raw []byte
	err = tx.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", id).Scan(&revision, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if revision != expected || expected == 0 {
		return ErrConflict
	}
	var d flux.Definition
	if json.Unmarshal(raw, &d) != nil || d.ID != id || !d.Enabled || d.Runtime != flux.Embedded {
		return flux.ErrCDNSettings
	}
	settings, err := flux.CDNSettingsFor(d)
	if err != nil || settings.CachePolicyID == "" {
		return flux.ErrCDNSettings
	}
	if err = audit(ctx, tx, now, "human", a.UserID, "flux.cache.purge", id, "requested"); err != nil {
		return err
	}
	return tx.Commit()
}
