package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

type CSRCreate struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Usage      string   `json:"usage"`
	CommonName string   `json:"common_name"`
	Names      []string `json:"names"`
}
type CSRImport struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Usage  string `json:"usage"`
	CSRPEM string `json:"csr_pem"`
}
type CSRDetail struct {
	VaultRecord
	tlsmaterial.CSRInfo
	CSRPEM string `json:"csr_pem"`
}
type CSRRevision struct {
	ExpectedRevision int64  `json:"expected_revision"`
	CSRSHA256        string `json:"csr_sha256"`
}
type CSRSign struct {
	CSRRevision
	IssuerID       string `json:"issuer_id"`
	IssuerRevision int64  `json:"issuer_revision"`
	Days           int    `json:"days"`
}
type CSRResult struct {
	CertificateMaterial
	CertificatePEM string `json:"certificate_pem"`
}

func (v *Vault) ListRequests(ctx context.Context, a SessionActor, after string, limit int, now time.Time) ([]VaultRecord, error) {
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.CertificateIssue, false, now); e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, vaultSelect+" WHERE kind='csr-request' AND id>? ORDER BY id LIMIT ?", after, boundedLimit(limit))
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
func (v *Vault) CreateRequest(ctx context.Context, a SessionActor, in CSRCreate, now time.Time) (CSRDetail, error) {
	if e := v.certificateCreatePreflight(ctx, a, in.ID, in.Name, security.CertificateIssue, now); e != nil {
		return CSRDetail{}, e
	}
	raw, _, e := tlsmaterial.GenerateCSR(in.Usage, in.CommonName, in.Names)
	if errors.Is(e, tlsmaterial.ErrInvalid) {
		return CSRDetail{}, ErrVaultInvalid
	}
	if e != nil {
		return CSRDetail{}, e
	}
	defer clear(raw)
	return v.storeRequest(ctx, a, in.ID, in.Name, raw, "certificate.csr.generate", now)
}
func (v *Vault) ImportRequest(ctx context.Context, a SessionActor, in CSRImport, now time.Time) (CSRDetail, error) {
	if e := v.certificateCreatePreflight(ctx, a, in.ID, in.Name, security.CertificateIssue, now); e != nil {
		return CSRDetail{}, e
	}
	raw, _, e := tlsmaterial.ImportCSR(in.CSRPEM, in.Usage)
	if errors.Is(e, tlsmaterial.ErrInvalid) {
		return CSRDetail{}, ErrVaultInvalid
	}
	if e != nil {
		return CSRDetail{}, e
	}
	defer clear(raw)
	return v.storeRequest(ctx, a, in.ID, in.Name, raw, "certificate.csr.import", now)
}
func (v *Vault) storeRequest(ctx context.Context, a SessionActor, id, name string, raw []byte, action string, now time.Time) (CSRDetail, error) {
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return CSRDetail{}, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.CertificateIssue, true, now); e != nil {
		return CSRDetail{}, e
	}
	r, e := v.insertVaultRecord(ctx, tx, a, VaultCreate{ID: id, Name: name, Type: "csr-request", Value: raw}, action, now)
	if e != nil {
		return CSRDetail{}, e
	}
	value, info, e := tlsmaterial.ParseCSRValue(raw)
	if e != nil {
		return CSRDetail{}, ErrVaultInvalid
	}
	out := CSRDetail{VaultRecord: r, CSRInfo: info, CSRPEM: value.CSRPEM}
	return out, tx.Commit()
}
func (v *Vault) loadRequest(ctx context.Context, tx *sql.Tx, id string, now time.Time) (CSRDetail, []byte, error) {
	r, e := getVault(ctx, tx, id)
	if e != nil {
		return CSRDetail{}, nil, e
	}
	if r.Type != "csr-request" {
		return CSRDetail{}, nil, ErrNotFound
	}
	if !r.Enabled || r.Version != 1 || r.Revision != 1 {
		return CSRDetail{}, nil, ErrVaultConflict
	}
	raw, e := v.loadPinnedTLS(ctx, tx, connectivity.VaultVersionRef{Ref: "vault://" + id, Version: r.Version}, r.Type, now)
	if errors.Is(e, connectivity.ErrTLSMaterial) {
		return CSRDetail{}, nil, ErrVaultInvalid
	}
	if e != nil {
		return CSRDetail{}, nil, e
	}
	value, info, e := tlsmaterial.ParseCSRValue(raw)
	if e != nil {
		clear(raw)
		return CSRDetail{}, nil, ErrVaultInvalid
	}
	return CSRDetail{VaultRecord: r, CSRInfo: info, CSRPEM: value.CSRPEM}, raw, nil
}
func (v *Vault) InspectRequest(ctx context.Context, a SessionActor, id string, now time.Time) (CSRDetail, error) {
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return CSRDetail{}, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.CertificateIssue, false, now); e != nil {
		return CSRDetail{}, e
	}
	out, raw, e := v.loadRequest(ctx, tx, id, now)
	defer clear(raw)
	if e != nil {
		return CSRDetail{}, e
	}
	return out, tx.Commit()
}
func (v *Vault) CancelRequest(ctx context.Context, a SessionActor, id string, in CSRRevision, now time.Time) error {
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.CertificateIssue, true, now); e != nil {
		return e
	}
	pending, raw, e := v.loadRequest(ctx, tx, id, now)
	defer clear(raw)
	if e != nil {
		return e
	}
	if pending.Revision != in.ExpectedRevision || pending.SHA256 != in.CSRSHA256 {
		return ErrVaultConflict
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM vault_records WHERE id=?", id); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM vault_entries WHERE id=?", id); e != nil {
		return e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "certificate.csr.cancel", id, "success"); e != nil {
		return e
	}
	return tx.Commit()
}

// SignRequest consumes exactly the reviewed CSR, rewraps a locally generated
// key only when present, and commits the new kind/version, ledger and audit
// together. No pending ciphertext is kept after successful completion.
func (v *Vault) SignRequest(ctx context.Context, a SessionActor, id string, in CSRSign, now time.Time) (CSRResult, error) {
	var out CSRResult
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.CertificateIssue, true, now); e != nil {
		return out, e
	}
	if !vault.ValidID(id) || !vault.ValidID(in.IssuerID) || in.IssuerRevision < 1 {
		return out, ErrVaultInvalid
	}
	pending, secret, e := v.loadRequest(ctx, tx, id, now)
	defer clear(secret)
	if e != nil {
		return out, e
	}
	if pending.Revision != in.ExpectedRevision || pending.SHA256 != in.CSRSHA256 {
		return out, ErrVaultConflict
	}
	issuer, authority, e := v.loadIssuingAuthority(ctx, tx, in.IssuerID, in.IssuerRevision, now)
	if e != nil {
		return out, e
	}
	defer clear(authority)
	raw, kind, info, e := tlsmaterial.SignCSR(authority, secret, in.Days, now)
	if errors.Is(e, tlsmaterial.ErrInvalid) {
		return out, ErrVaultInvalid
	}
	if e != nil {
		return out, e
	}
	defer clear(raw)
	// Remove the pending version before changing type-bound AAD. The atomic
	// transaction prevents exposing an unmatched kind or losing the old key
	// if any subsequent write (including the issuance ledger) fails.
	r := pending.VaultRecord
	if _, e = tx.ExecContext(ctx, "DELETE FROM vault_records WHERE id=? AND version=?", id, r.Version); e != nil {
		return out, e
	}
	r.Type = kind
	r.Version++
	r.Revision++
	r.UpdatedAt = now.Unix()
	if _, e = tx.ExecContext(ctx, "UPDATE vault_entries SET kind=?,version=?,revision=?,updated_at=? WHERE id=?", r.Type, r.Version, r.Revision, r.UpdatedAt, id); e != nil {
		return out, e
	}
	if e = v.writeVersion(ctx, tx, r, raw, now); e != nil {
		return out, e
	}
	material, e := v.recordIssuance(ctx, tx, r, issuer, raw, info.Usage, &info, now)
	if e != nil {
		return out, e
	}
	public, e := csrPublicChain(kind, raw)
	if e != nil {
		return out, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "certificate.csr.sign", id, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return CSRResult{CertificateMaterial: material, CertificatePEM: public}, nil
}
func csrPublicChain(kind string, raw []byte) (string, error) {
	switch kind {
	case "issued-public":
		var chain string
		if _, e := tlsmaterial.ParsePublicIdentity(raw); e != nil || json.Unmarshal(raw, &chain) != nil {
			return "", ErrVaultInvalid
		}
		return chain, nil
	case "tls-keypair":
		var pair tlsmaterial.KeypairValue
		if _, _, e := tlsmaterial.ParseKeypair(raw); e != nil || json.Unmarshal(raw, &pair) != nil {
			return "", ErrVaultInvalid
		}
		return pair.CertificatePEM, nil
	default:
		return "", ErrVaultInvalid
	}
}

// PublicCSRChain permits retrieving the signed public chain after losing the
// initial response. Only CSR issuance records qualify; no general key export.
func (v *Vault) PublicCSRChain(ctx context.Context, a SessionActor, id string, now time.Time) (string, error) {
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.CertificateIssue, false, now); e != nil {
		return "", e
	}
	r, e := getVault(ctx, tx, id)
	if e != nil {
		return "", e
	}
	if r.Type != "tls-keypair" && r.Type != "issued-public" {
		return "", ErrNotFound
	}
	issued, e := getIssuance(ctx, tx, id, r.Version)
	if e != nil {
		return "", e
	}
	if issued == nil || issued.CSRSHA256 == "" {
		return "", ErrNotFound
	}
	raw, e := v.loadPinnedTLS(ctx, tx, connectivity.VaultVersionRef{Ref: "vault://" + id, Version: r.Version}, r.Type, now)
	if errors.Is(e, connectivity.ErrTLSMaterial) {
		return "", ErrVaultInvalid
	}
	if e != nil {
		return "", e
	}
	defer clear(raw)
	info, _, e := tlsmaterial.InspectManaged(r.Type, raw, now)
	if e != nil || !issued.matches(info) || !issued.matchesCustody(r.Type) {
		return "", ErrVaultInvalid
	}
	chain, e := csrPublicChain(r.Type, raw)
	if e != nil {
		return "", e
	}
	return chain, tx.Commit()
}
