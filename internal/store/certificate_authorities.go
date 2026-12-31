package store

import (
	"context"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
)

type AuthorityCreate struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	tlsmaterial.AuthorityRequest
}

func (v *Vault) ListAuthorities(ctx context.Context, a SessionActor, after string, limit int, now time.Time) ([]VaultRecord, error) {
	return v.listCertificateMaterials(ctx, a, after, limit, now, true)
}

func (v *Vault) InspectAuthority(ctx context.Context, a SessionActor, id string, now time.Time) (CertificateMaterial, error) {
	return v.inspectCertificateMaterial(ctx, a, id, now, true)
}

func (v *Vault) CreateAuthority(ctx context.Context, a SessionActor, in AuthorityCreate, now time.Time) (VaultRecord, error) {
	if e := v.certificateCreatePreflight(ctx, a, in.ID, in.Name, security.CAWrite, now); e != nil {
		return VaultRecord{}, e
	}
	raw, e := tlsmaterial.GenerateAuthority(in.AuthorityRequest, now)
	if errors.Is(e, tlsmaterial.ErrInvalid) {
		return VaultRecord{}, ErrVaultInvalid
	}
	if e != nil {
		return VaultRecord{}, e
	}
	defer clear(raw)
	return v.createVaultRecord(ctx, a, VaultCreate{ID: in.ID, Name: in.Name, Type: "ca-keypair", Value: raw}, "certificate.authority.create", now)
}

// Retiring is one-way. The immutable key version remains encrypted; it can
// never be re-enabled, rotated or deleted through the generic Vault API.
// Retirement is not external certificate revocation.
func (v *Vault) RetireAuthority(ctx context.Context, a SessionActor, id string, expected int64, now time.Time) (VaultRecord, error) {
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return VaultRecord{}, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.CAWrite, true, now); e != nil {
		return VaultRecord{}, e
	}
	r, e := getVault(ctx, tx, id)
	if e != nil {
		return VaultRecord{}, e
	}
	if r.Type != "ca-keypair" {
		return VaultRecord{}, ErrNotFound
	}
	if !r.Enabled || r.Revision != expected {
		return VaultRecord{}, ErrVaultConflict
	}
	r.Enabled = false
	r.Revision++
	r.UpdatedAt = now.Unix()
	if _, e = tx.ExecContext(ctx, "UPDATE vault_entries SET enabled=0,revision=?,updated_at=? WHERE id=?", r.Revision, r.UpdatedAt, id); e != nil {
		return VaultRecord{}, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "certificate.authority.retire", id, "success"); e != nil {
		return VaultRecord{}, e
	}
	return r, tx.Commit()
}
