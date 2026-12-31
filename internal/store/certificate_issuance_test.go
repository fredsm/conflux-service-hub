package store

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestCertificateIssuanceTransaction(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	now := time.Unix(1800000000, 0)
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.Close() }()
	keys := vault.NewKeyring(vault.DefaultKeyDir(path))
	v, e := OpenVault(ctx, s, keys, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	c, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: c.UserID, TokenHash: []byte("session")}
	if _, e = s.CompleteLogin(ctx, c, "session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	root, e := v.CreateAuthority(ctx, a, AuthorityCreate{ID: "root", Name: "Root", AuthorityRequest: tlsmaterial.AuthorityRequest{CommonName: "Home Root", Days: 30}}, now)
	if e != nil {
		t.Fatal(e)
	}
	in := CertificateIssue{ID: "server", Name: "Server", IssuerRevision: 1, SelfSignedRequest: tlsmaterial.SelfSignedRequest{Usage: "server", CommonName: "edge.home", Names: []string{"edge.home"}, Days: 21}}
	// CA management permission alone must not authorize issuance.
	if _, e = s.db.Exec("DELETE FROM permissions WHERE permission=?", security.CertificateIssue); e != nil {
		t.Fatal(e)
	}
	if _, e = v.IssueCertificate(ctx, a, root.ID, in, now); !errors.Is(e, ErrDenied) {
		t.Fatal("CA permission alone can issue", e)
	}
	if _, e = s.db.Exec("INSERT INTO permissions VALUES('administrator',?)", security.CertificateIssue); e != nil {
		t.Fatal(e)
	}
	bad := in
	bad.IssuerRevision = 2
	if _, e = v.IssueCertificate(ctx, a, root.ID, bad, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("stale issuer accepted", e)
	}
	bad = in
	bad.Days = 31
	if _, e = v.IssueCertificate(ctx, a, root.ID, bad, now); !errors.Is(e, ErrVaultInvalid) {
		t.Fatal("issuer lifetime exceeded", e)
	}
	// Inject a write failure after encryption/audit. Every write must roll back.
	if _, e = s.db.Exec("CREATE TRIGGER fail_issue BEFORE INSERT ON certificate_issuances BEGIN SELECT RAISE(ABORT,'test failure'); END"); e != nil {
		t.Fatal(e)
	}
	if _, e = v.IssueCertificate(ctx, a, root.ID, in, now); e == nil {
		t.Fatal("ledger failure not returned")
	}
	for _, q := range []string{
		"SELECT count(*) FROM vault_entries WHERE id='server'",
		"SELECT count(*) FROM vault_records WHERE id='server'",
		"SELECT count(*) FROM certificate_issuances",
		"SELECT count(*) FROM audit_events WHERE action='certificate.issue'",
	} {
		var n int
		if e = s.db.QueryRow(q).Scan(&n); e != nil || n != 0 {
			t.Fatal("partial issuance", q, n, e)
		}
	}
	if _, e = s.db.Exec("DROP TRIGGER fail_issue"); e != nil {
		t.Fatal(e)
	}
	issued, e := v.IssueCertificate(ctx, a, root.ID, in, now)
	if e != nil {
		t.Fatal(e)
	}
	first := issued.Issuance
	if first == nil || first.IssuerID != root.ID || first.IssuerVersion != root.Version || first.Purpose != "server" || len(issued.Certificates) != 2 || first.Fingerprint != issued.Certificates[0].SHA256 || first.IssuerFingerprint != issued.Certificates[1].SHA256 || first.Serial != issued.Certificates[0].Serial {
		t.Fatal(issued)
	}
	if _, e = v.IssueCertificate(ctx, a, root.ID, in, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("duplicate certificate ID accepted", e)
	}
	in.ID = "client"
	in.Usage = "client"
	in.Names = nil
	in.CommonName = "device"
	second, e := v.IssueCertificate(ctx, a, root.ID, in, now)
	if e != nil || second.Issuance == nil || second.Issuance.Serial == first.Serial || second.Issuance.Fingerprint == first.Fingerprint {
		t.Fatal(second, e)
	}
	// Failed attempt to forge a second issuance with the same issuer serial.
	if _, e = s.db.Exec("UPDATE certificate_issuances SET serial=? WHERE certificate_id='client'", first.Serial); e == nil {
		t.Fatal("duplicate issuer serial accepted")
	}
	var ct []byte
	if e = s.db.QueryRow("SELECT ciphertext FROM vault_records WHERE id='server'").Scan(&ct); e != nil || bytes.Contains(ct, []byte("PRIVATE KEY")) || bytes.Contains(ct, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("unprotected material", e)
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := v.loadPinnedTLS(ctx, tx, connectivity.VaultVersionRef{Ref: "vault://server", Version: 1}, "tls-keypair", now)
	tx.Rollback()
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	_, chain, e := tlsmaterial.ParseKeypair(raw)
	if e != nil || len(chain) != 2 {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(chain[1])
	if _, e = tlsmaterial.VerifyKeypair(raw, pool, "server", []string{"edge.home"}, now); e != nil {
		t.Fatal(e)
	}
	if _, e = v.Rotate(ctx, a, "server", 1, raw, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("generic rotation accepted", e)
	}
	if e = v.SetGrant(ctx, a, "server", "any-flux", true, now); !errors.Is(e, ErrVaultInvalid) {
		t.Fatal("Flux grant accepted", e)
	}
	disabled := false
	if _, e = v.Update(ctx, a, "server", VaultUpdate{ExpectedRevision: 1, Enabled: &disabled}, now); e != nil {
		t.Fatal(e)
	}
	if e = v.Delete(ctx, a, "server", 2, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("generic deletion accepted", e)
	}
	if _, e = v.RetireAuthority(ctx, a, root.ID, 1, now); e != nil {
		t.Fatal(e)
	}
	in.ID = "after-retirement"
	in.IssuerRevision = 2
	if _, e = v.IssueCertificate(ctx, a, root.ID, in, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("retired issuer accepted", e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	v, e = OpenVault(ctx, s, keys, now)
	if e != nil {
		t.Fatal(e)
	}
	inspected, e := v.InspectCertificateMaterial(ctx, a, "server", now)
	if e != nil || inspected.Issuance == nil || *inspected.Issuance != *first || inspected.Status != "disabled" {
		t.Fatal("lost issuance record", inspected, e)
	}
	inspected, e = v.InspectCertificateMaterial(ctx, a, "client", now)
	if e != nil || inspected.Status != "current" || inspected.Issuance == nil {
		t.Fatal("retirement unexpectedly altered leaf", inspected, e)
	}
	for _, q := range []string{"SELECT count(*) FROM connectivity_managed", "SELECT count(*) FROM client_identities", "SELECT count(*) FROM client_certificates"} {
		var n int
		if e = s.db.QueryRow(q).Scan(&n); e != nil || n != 0 {
			t.Fatal("issuance configured trust or access", q, n, e)
		}
	}
}
