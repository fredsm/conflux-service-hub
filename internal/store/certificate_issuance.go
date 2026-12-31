package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

type CertificateIssue struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	IssuerRevision int64  `json:"issuer_revision"`
	tlsmaterial.SelfSignedRequest
}

// Issuance is an immutable record of the exact issued material; retirement of
// its CA does not revoke the leaf or alter the issuance history.
type Issuance struct {
	CertificateID      string `json:"certificate_id"`
	CertificateVersion int64  `json:"certificate_version"`
	IssuerID           string `json:"issuer_id"`
	IssuerVersion      int64  `json:"issuer_version"`
	IssuerFingerprint  string `json:"issuer_fingerprint"`
	Serial             string `json:"serial"`
	Fingerprint        string `json:"fingerprint"`
	Purpose            string `json:"purpose"`
	IssuedAt           int64  `json:"issued_at"`
	NotBefore          int64  `json:"not_before"`
	NotAfter           int64  `json:"not_after"`
}

// matches checks the public chain against the immutable ledger, without
// reopening the CA key (including after retirement).
func (i *Issuance) matches(info []tlsmaterial.ManagedCertificateInfo) bool {
	if len(info) != 2 {
		return false
	}
	leaf, root := info[0], info[1]
	return !leaf.CA && !leaf.SelfSigned && root.CA && root.SelfSigned &&
		leaf.Serial == i.Serial && leaf.SHA256 == i.Fingerprint && root.SHA256 == i.IssuerFingerprint &&
		leaf.NotBefore == i.NotBefore && leaf.NotAfter == i.NotAfter &&
		len(leaf.Usages) == 1 && leaf.Usages[0] == i.Purpose
}

func hasIssuance(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var found bool
	e := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM certificate_issuances WHERE certificate_id=?)", id).Scan(&found)
	return found, e
}
func getIssuance(ctx context.Context, tx *sql.Tx, id string, version int64) (*Issuance, error) {
	var out Issuance
	e := tx.QueryRowContext(ctx, `SELECT certificate_id,certificate_version,issuer_id,issuer_version,issuer_fingerprint,serial,fingerprint,purpose,issued_at,not_before,not_after FROM certificate_issuances WHERE certificate_id=? AND certificate_version=?`, id, version).
		Scan(&out.CertificateID, &out.CertificateVersion, &out.IssuerID, &out.IssuerVersion, &out.IssuerFingerprint, &out.Serial, &out.Fingerprint, &out.Purpose, &out.IssuedAt, &out.NotBefore, &out.NotAfter)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return &out, nil
}

// IssueCertificate serializes authority selection, signing, Vault encryption,
// immutable serial reservation and audit. Retirement cannot interleave with a
// signing transaction. Only public metadata leaves this method.
func (v *Vault) IssueCertificate(ctx context.Context, a SessionActor, issuerID string, in CertificateIssue, now time.Time) (CertificateMaterial, error) {
	var out CertificateMaterial
	tx, e := v.s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.CertificateIssue, true, now); e != nil {
		return out, e
	}
	if !vault.ValidID(in.ID) || !vault.ValidID(issuerID) || len(in.Name) == 0 || len(in.Name) > 128 || in.IssuerRevision < 1 {
		return out, ErrVaultInvalid
	}
	if _, e = getVault(ctx, tx, in.ID); e == nil {
		return out, ErrVaultConflict
	} else if !errors.Is(e, ErrNotFound) {
		return out, e
	}
	issuer, e := getVault(ctx, tx, issuerID)
	if e != nil {
		return out, e
	}
	if issuer.Type != "ca-keypair" {
		return out, ErrNotFound
	}
	if !issuer.Enabled || issuer.Revision != in.IssuerRevision {
		return out, ErrVaultConflict
	}
	authority, e := v.loadPinnedTLS(ctx, tx, connectivity.VaultVersionRef{Ref: "vault://" + issuer.ID, Version: issuer.Version}, "ca-keypair", now)
	if errors.Is(e, connectivity.ErrTLSMaterial) {
		return out, ErrVaultInvalid
	}
	if e != nil {
		return out, e
	}
	defer clear(authority)
	raw, leaf, root, e := tlsmaterial.IssueLeaf(authority, in.SelfSignedRequest, now)
	if errors.Is(e, tlsmaterial.ErrInvalid) {
		return out, ErrVaultInvalid
	}
	if e != nil {
		return out, e
	}
	defer clear(raw)
	var collision bool
	if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM certificate_issuances WHERE (issuer_fingerprint=? AND serial=?) OR fingerprint=?)", root.SHA256, leaf.Serial, leaf.SHA256).Scan(&collision); e != nil {
		return out, e
	}
	if collision {
		return out, ErrVaultConflict
	}
	r, e := v.insertVaultRecord(ctx, tx, a, VaultCreate{ID: in.ID, Name: in.Name, Type: "tls-keypair", Value: raw}, "certificate.issue", now)
	if e != nil {
		return out, e
	}
	issued := &Issuance{CertificateID: r.ID, CertificateVersion: r.Version, IssuerID: issuer.ID, IssuerVersion: issuer.Version, IssuerFingerprint: root.SHA256, Serial: leaf.Serial, Fingerprint: leaf.SHA256, Purpose: in.Usage, IssuedAt: now.Unix(), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	if _, e = tx.ExecContext(ctx, "INSERT INTO certificate_issuances VALUES(?,?,?,?,?,?,?,?,?,?,?)", issued.CertificateID, issued.CertificateVersion, issued.IssuerID, issued.IssuerVersion, issued.IssuerFingerprint, issued.Serial, issued.Fingerprint, issued.Purpose, issued.IssuedAt, issued.NotBefore, issued.NotAfter); e != nil {
		return out, e
	}
	info, status, e := tlsmaterial.InspectManaged("tls-keypair", raw, now)
	if e != nil || status != "current" || !issued.matches(info) {
		return out, ErrVaultInvalid
	}
	out = CertificateMaterial{VaultRecord: r, Status: status, Certificates: info, Issuance: issued}
	if e = tx.Commit(); e != nil {
		return CertificateMaterial{}, e
	}
	return out, nil
}
