package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// LocalCDNStorage is a configuration-only snapshot, not a file capability.
type LocalCDNStorage struct {
	ResourceID string
	Revision   int64
	Storage    connectivity.Storage
}

func localCDNStorage(ctx context.Context, tx *sql.Tx, d flux.Definition) (LocalCDNStorage, error) {
	settings, err := flux.CDNSettingsFor(d)
	if err != nil {
		return LocalCDNStorage{}, err
	}
	if !settings.LocalDelivery() {
		return LocalCDNStorage{}, flux.ErrCDNSettings
	}
	src := settings.Sources[0]
	rec, err := getConnectivity(ctx, tx, src.ResourceID)
	if err != nil {
		return LocalCDNStorage{}, err
	}
	if rec.Definition.Storage == nil || rec.Definition.Storage.Mode() != src.Kind {
		return LocalCDNStorage{}, connectivity.ErrReference
	}
	return LocalCDNStorage{ResourceID: src.ResourceID, Revision: rec.Revision, Storage: *rec.Definition.Storage}, nil
}
func (s *Store) PrepareLocalCDN(ctx context.Context, d flux.Definition) (LocalCDNStorage, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LocalCDNStorage{}, err
	}
	defer tx.Rollback()
	p, err := localCDNStorage(ctx, tx, d)
	if err != nil {
		return p, err
	}
	return p, tx.Commit()
}

// CheckLocalCDN rechecks desired state and the storage revision immediately
// before a new descriptor is opened. Edits never silently retarget a running
// Flux. The caller already holds an admitted HTTP runtime lease.
func (s *Store) CheckLocalCDN(ctx context.Context, id string, revision uint64, want LocalCDNStorage) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current uint64
	var raw []byte
	if err = tx.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", id).Scan(&current, &raw); err != nil {
		return err
	}
	var d flux.Definition
	if current != revision || revision == 0 || json.Unmarshal(raw, &d) != nil || d.ID != id || !d.Enabled {
		return ErrDenied
	}
	got, err := localCDNStorage(ctx, tx, d)
	if err != nil {
		return err
	}
	if got != want {
		return ErrDenied
	}
	return tx.Commit()
}
