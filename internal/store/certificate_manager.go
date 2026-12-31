package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

// The certificate library is a typed view of Vault entries, not a second
// source of key material. Private CAs use their own protected key type.
type CertificateMaterial struct {
	VaultRecord
	Status       string                               `json:"status"`
	Certificates []tlsmaterial.ManagedCertificateInfo `json:"certificates"`
	Issuance     *Issuance                            `json:"issuance,omitempty"`
}

type CertificateImport struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM  string `json:"private_key_pem,omitempty"`
}

type CertificateGenerate struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	tlsmaterial.SelfSignedRequest
}

func certificateKind(kind string) bool {
	return kind == "certificate" || kind == "tls-keypair" || kind == "issued-public"
}

func (v *Vault) ListCertificateMaterials(ctx context.Context, a SessionActor, after string, limit int, now time.Time) ([]VaultRecord, error) {
	return v.listCertificateMaterials(ctx, a, after, limit, now, false)
}

func (v *Vault) listCertificateMaterials(ctx context.Context, a SessionActor, after string, limit int, now time.Time, authority bool) ([]VaultRecord, error) {
	permission := security.VaultWrite
	kinds := "('certificate','tls-keypair','issued-public')"
	if authority {
		permission = security.CAWrite
		kinds = "('ca-keypair')"
	}
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, permission, false, now); e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, vaultSelect+" WHERE kind IN "+kinds+" AND id>? ORDER BY id LIMIT ?", after, boundedLimit(limit))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []VaultRecord{}
	for rows.Next() {
		r, e := scanVault(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	if e = rows.Close(); e != nil {
		return nil, e
	}
	return out, tx.Commit()
}

func (v *Vault) InspectCertificateMaterial(ctx context.Context, a SessionActor, id string, now time.Time) (CertificateMaterial, error) {
	return v.inspectCertificateMaterial(ctx, a, id, now, false)
}

func (v *Vault) inspectCertificateMaterial(ctx context.Context, a SessionActor, id string, now time.Time, authority bool) (CertificateMaterial, error) {
	permission := security.VaultWrite
	if authority {
		permission = security.CAWrite
	}
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return CertificateMaterial{}, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, permission, false, now); e != nil {
		return CertificateMaterial{}, e
	}
	r, e := getVault(ctx, tx, id)
	if e != nil {
		return CertificateMaterial{}, e
	}
	if (authority && r.Type != "ca-keypair") || (!authority && !certificateKind(r.Type)) {
		return CertificateMaterial{}, ErrNotFound
	}
	out := CertificateMaterial{VaultRecord: r, Status: "unavailable", Certificates: []tlsmaterial.ManagedCertificateInfo{}}
	if !authority {
		out.Issuance, e = getIssuance(ctx, tx, r.ID, r.Version)
		if e != nil {
			return CertificateMaterial{}, e
		}
	}
	if !r.Enabled {
		out.Status = "disabled"
		return out, nil
	}
	if r.ExpiresAt != nil && *r.ExpiresAt <= now.Unix() {
		out.Status = "vault_expired"
		return out, nil
	}
	raw, e := v.loadPinnedTLS(ctx, tx, connectivity.VaultVersionRef{Ref: "vault://" + id, Version: r.Version}, r.Type, now)
	if errors.Is(e, connectivity.ErrTLSMaterial) {
		return out, nil
	}
	if e != nil {
		return CertificateMaterial{}, e
	}
	defer clear(raw)
	info, status, e := tlsmaterial.InspectManaged(r.Type, raw, now)
	if e != nil {
		out.Status = "invalid_material"
		return out, nil
	}
	if (r.Type == "issued-public" && out.Issuance == nil) || (out.Issuance != nil && (!out.Issuance.matches(info) || !out.Issuance.matchesCustody(r.Type))) {
		out.Status = "invalid_material"
		return out, nil
	}
	out.Certificates, out.Status = info, status
	return out, tx.Commit()
}

// Check permission and freshness before cryptographic work, and again at the
// atomic Vault creation boundary. No API receives the generated private key.
func (v *Vault) certificateCreatePreflight(ctx context.Context, a SessionActor, id, name string, permission security.Permission, now time.Time) error {
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, permission, true, now); e != nil {
		return e
	}
	if !vault.ValidID(id) || len(name) == 0 || len(name) > 128 {
		return ErrVaultInvalid
	}
	if _, e = getVault(ctx, tx, id); e == nil {
		return ErrVaultConflict
	} else if !errors.Is(e, ErrNotFound) {
		return e
	}
	return tx.Commit()
}

func (v *Vault) ImportCertificateMaterial(ctx context.Context, a SessionActor, in CertificateImport, now time.Time) (VaultRecord, error) {
	if e := v.certificateCreatePreflight(ctx, a, in.ID, in.Name, security.VaultWrite, now); e != nil {
		return VaultRecord{}, e
	}
	if len(in.CertificatePEM) == 0 || len(in.CertificatePEM)+len(in.PrivateKeyPEM) > tlsmaterial.MaxMaterial {
		return VaultRecord{}, ErrVaultInvalid
	}
	var raw []byte
	var e error
	switch in.Kind {
	case "certificate":
		if in.PrivateKeyPEM != "" {
			return VaultRecord{}, ErrVaultInvalid
		}
		raw, e = json.Marshal(in.CertificatePEM)
	case "tls-keypair":
		raw, e = json.Marshal(tlsmaterial.KeypairValue{CertificatePEM: in.CertificatePEM, PrivateKeyPEM: in.PrivateKeyPEM})
	default:
		return VaultRecord{}, ErrVaultInvalid
	}
	if e != nil {
		return VaultRecord{}, e
	}
	defer clear(raw)
	if _, status, e := tlsmaterial.InspectManaged(in.Kind, raw, now); e != nil || status != "current" {
		return VaultRecord{}, ErrVaultInvalid
	}
	return v.createVaultRecord(ctx, a, VaultCreate{ID: in.ID, Name: in.Name, Type: in.Kind, Value: raw}, "certificate.import", now)
}

func (v *Vault) GenerateCertificateMaterial(ctx context.Context, a SessionActor, in CertificateGenerate, now time.Time) (VaultRecord, error) {
	if e := v.certificateCreatePreflight(ctx, a, in.ID, in.Name, security.VaultWrite, now); e != nil {
		return VaultRecord{}, e
	}
	raw, e := tlsmaterial.GenerateSelfSigned(in.SelfSignedRequest, now)
	if errors.Is(e, tlsmaterial.ErrInvalid) {
		return VaultRecord{}, ErrVaultInvalid
	}
	if e != nil {
		return VaultRecord{}, e
	}
	defer clear(raw)
	return v.createVaultRecord(ctx, a, VaultCreate{ID: in.ID, Name: in.Name, Type: "tls-keypair", Value: raw}, "certificate.generate", now)
}
