package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// validateCDNDraft is metadata-only. Preserve empty legacy catalog drafts,
// which remain unavailable for activation. Typed drafts must use exactly
// the registered managed dependency kinds and current credential grants.
func validateCDNDraft(ctx context.Context, tx *sql.Tx, d flux.Definition, now time.Time) error {
	if d.Type != flux.CDNType {
		return nil
	}
	var fields map[string]json.RawMessage
	if len(d.Settings) == 0 || (json.Unmarshal(d.Settings, &fields) == nil && fields != nil && len(fields) == 0) {
		return nil
	}
	settings, err := flux.CDNSettingsFor(d)
	if err != nil {
		return err
	}
	for _, src := range settings.Sources {
		r, err := getConnectivity(ctx, tx, src.ResourceID)
		if err == ErrNotFound {
			return connectivity.ErrReference
		}
		if err != nil {
			return err
		}
		if src.Kind == flux.CDNRemote {
			u := r.Definition.Upstream
			if u == nil {
				return connectivity.ErrReference
			}
			if src.AuthRef != "" {
				if !strings.HasPrefix(u.Origin, "https://") {
					return ErrVaultInvalid
				}
				v, err := validateVaultReference(ctx, tx, d.ID, src.AuthRef, now)
				if err != nil {
					return err
				}
				if src.AuthMode == "basic" && v.Type != "username-password" || src.AuthMode != "basic" && v.Type != "api-key" && v.Type != "api-token" {
					return ErrVaultInvalid
				}
			}
		} else if r.Definition.Storage == nil || r.Definition.Storage.Mode() != src.Kind {
			return connectivity.ErrReference
		}
	}
	if settings.CachePolicyID != "" {
		r, err := getConnectivity(ctx, tx, settings.CachePolicyID)
		if err == ErrNotFound {
			return connectivity.ErrReference
		}
		if err != nil {
			return err
		}
		if r.Definition.CachePolicy == nil {
			return connectivity.ErrReference
		}
	}
	return nil
}

// ValidateCDNConfiguration verifies typed metadata without acquiring a file
// descriptor or making a network connection. It is not runtime admission.
func (s *Store) ValidateCDNConfiguration(ctx context.Context, d flux.Definition, now time.Time) error {
	if _, err := flux.CDNSettingsFor(d); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = validateCDNDraft(ctx, tx, d, now); err != nil {
		return err
	}
	return tx.Commit()
}
