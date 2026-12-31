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
	CSRSHA256          string `json:"csr_sha256,omitempty"`
	KeyCustody         string `json:"key_custody,omitempty"`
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

func (i *Issuance) matchesCustody(kind string) bool {
	if kind == "issued-public" {
		return i.CSRSHA256 != "" && i.KeyCustody == "external"
	}
	return kind == "tls-keypair" && ((i.CSRSHA256 == "" && i.KeyCustody == "") || (i.CSRSHA256 != "" && i.KeyCustody == "managed"))
}
func hasIssuance(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var found bool
	e := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM certificate_issuances WHERE certificate_id=?)", id).Scan(&found)
	return found, e
}
func getIssuance(ctx context.Context, tx *sql.Tx, id string, version int64) (*Issuance, error) {
	var out Issuance
	e := tx.QueryRowContext(ctx, `SELECT i.certificate_id,i.certificate_version,i.issuer_id,i.issuer_version,i.issuer_fingerprint,i.serial,i.fingerprint,i.purpose,i.issued_at,i.not_before,i.not_after,COALESCE(c.csr_sha256,''),COALESCE(c.key_custody,'') FROM certificate_issuances i LEFT JOIN certificate_csr_issuances c ON c.certificate_id=i.certificate_id AND c.certificate_version=i.certificate_version WHERE i.certificate_id=? AND i.certificate_version=?`, id, version).
		Scan(&out.CertificateID, &out.CertificateVersion, &out.IssuerID, &out.IssuerVersion, &out.IssuerFingerprint, &out.Serial, &out.Fingerprint, &out.Purpose, &out.IssuedAt, &out.NotBefore, &out.NotAfter, &out.CSRSHA256, &out.KeyCustody)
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
	issuer, authority, e := v.loadIssuingAuthority(ctx, tx, issuerID, in.IssuerRevision, now)
	if e != nil {
		return out, e
	}
	defer clear(authority)
	raw, _, _, e := tlsmaterial.IssueLeaf(authority, in.SelfSignedRequest, now)
	if errors.Is(e, tlsmaterial.ErrInvalid) {
		return out, ErrVaultInvalid
	}
	if e != nil {
		return out, e
	}
	defer clear(raw)
	r, e := v.insertVaultRecord(ctx, tx, a, VaultCreate{ID: in.ID, Name: in.Name, Type: "tls-keypair", Value: raw}, "certificate.issue", now)
	if e != nil {
		return out, e
	}
	out, e = v.recordIssuance(ctx, tx, r, issuer, raw, in.Usage, nil, now)
	if e != nil {
		return CertificateMaterial{}, e
	}
	if e = tx.Commit(); e != nil {
		return CertificateMaterial{}, e
	}
	return out, nil
}

func (v *Vault) loadIssuingAuthority(ctx context.Context, tx *sql.Tx, issuerID string, revision int64, now time.Time) (VaultRecord, []byte, error) {
	issuer, e := getVault(ctx, tx, issuerID)
	if e != nil {
		return VaultRecord{}, nil, e
	}
	if issuer.Type != "ca-keypair" {
		return VaultRecord{}, nil, ErrNotFound
	}
	if !issuer.Enabled || issuer.Revision != revision {
		return VaultRecord{}, nil, ErrVaultConflict
	}
	authority, e := v.loadPinnedTLS(ctx, tx, connectivity.VaultVersionRef{Ref: "vault://" + issuer.ID, Version: issuer.Version}, "ca-keypair", now)
	if errors.Is(e, connectivity.ErrTLSMaterial) {
		return VaultRecord{}, nil, ErrVaultInvalid
	}
	if e != nil {
		return VaultRecord{}, nil, e
	}
	return issuer, authority, nil
}

// recordIssuance is shared by direct and CSR issuance. The caller owns the
// transaction, has authorized signing and has already committed no material.
func (v *Vault) recordIssuance(ctx context.Context, tx *sql.Tx, r, issuer VaultRecord, raw []byte, purpose string, csr *tlsmaterial.CSRInfo, now time.Time) (CertificateMaterial, error) {
	var out CertificateMaterial
	info, status, e := tlsmaterial.InspectManaged(r.Type, raw, now)
	if e != nil || status != "current" || len(info) != 2 {
		return out, ErrVaultInvalid
	}
	leaf, root := info[0], info[1]
	var collision bool
	if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM certificate_issuances WHERE (issuer_fingerprint=? AND serial=?) OR fingerprint=?)", root.SHA256, leaf.Serial, leaf.SHA256).Scan(&collision); e != nil {
		return out, e
	}
	if collision {
		return out, ErrVaultConflict
	}
	issued := &Issuance{CertificateID: r.ID, CertificateVersion: r.Version, IssuerID: issuer.ID, IssuerVersion: issuer.Version, IssuerFingerprint: root.SHA256, Serial: leaf.Serial, Fingerprint: leaf.SHA256, Purpose: purpose, IssuedAt: now.Unix(), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	if !issued.matches(info) {
		return out, ErrVaultInvalid
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO certificate_issuances VALUES(?,?,?,?,?,?,?,?,?,?,?)", issued.CertificateID, issued.CertificateVersion, issued.IssuerID, issued.IssuerVersion, issued.IssuerFingerprint, issued.Serial, issued.Fingerprint, issued.Purpose, issued.IssuedAt, issued.NotBefore, issued.NotAfter); e != nil {
		return out, e
	}
	if csr != nil {
		issued.CSRSHA256 = csr.SHA256
		issued.KeyCustody = csr.KeyCustody
		if _, e = tx.ExecContext(ctx, "INSERT INTO certificate_csr_issuances VALUES(?,?,?,?)", r.ID, r.Version, csr.SHA256, csr.KeyCustody); e != nil {
			return out, e
		}
	}
	if !issued.matchesCustody(r.Type) {
		return out, ErrVaultInvalid
	}
	return CertificateMaterial{VaultRecord: r, Status: status, Certificates: info, Issuance: issued}, nil
}
