package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestCSRRequestCustody(t *testing.T) {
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
	a := SessionActor{UserID: c.UserID, TokenHash: []byte("csr-session")}
	if _, e = s.CompleteLogin(ctx, c, "csr-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	root, e := v.CreateAuthority(ctx, a, AuthorityCreate{ID: "root", Name: "Root", AuthorityRequest: tlsmaterial.AuthorityRequest{CommonName: "Root", Days: 30}}, now)
	if e != nil {
		t.Fatal(e)
	}
	local, e := v.CreateRequest(ctx, a, CSRCreate{ID: "local", Name: "Local", Usage: "client", CommonName: "local-device"}, now)
	if e != nil || local.KeyCustody != "managed" {
		t.Fatal(local, e)
	}
	// Simulate a remote device retaining its private key; only CSR is provided.
	remoteRaw, _, e := tlsmaterial.GenerateCSR("server", "remote.home", []string{"remote.home"})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(remoteRaw)
	remote, _, e := tlsmaterial.ParseCSRValue(remoteRaw)
	if e != nil {
		t.Fatal(e)
	}
	external, e := v.ImportRequest(ctx, a, CSRImport{ID: "external", Name: "External", Usage: "server", CSRPEM: remote.CSRPEM}, now)
	if e != nil || external.KeyCustody != "external" {
		t.Fatal(external, e)
	}
	for _, r := range []CSRDetail{local, external} {
		b, _ := json.Marshal(r)
		if bytes.Contains(b, []byte("PRIVATE KEY")) || bytes.Contains(b, []byte("private_key_pem")) {
			t.Fatal("private key reached public response")
		}
		if _, e = v.Get(ctx, r.ID); !errors.Is(e, ErrNotFound) {
			t.Fatal("generic get accepted", e)
		}
		if e = v.SetGrant(ctx, a, r.ID, "any-flux", true, now); !errors.Is(e, ErrNotFound) {
			t.Fatal("generic grant accepted", e)
		}
		if raw, e := v.Resolve(ctx, security.Principal{Kind: security.Flux, ID: "any-flux"}, "vault://"+r.ID, now); !errors.Is(e, ErrDenied) || raw != nil {
			clear(raw)
			t.Fatal("generic resolution accepted", e)
		}
	}
	// Force a ledger error after conversion; original ciphertext and request
	// must be retained, and there must be no partially issued certificate.
	if _, e = s.db.Exec("CREATE TRIGGER fail_csr BEFORE INSERT ON certificate_csr_issuances BEGIN SELECT RAISE(ABORT,'test'); END"); e != nil {
		t.Fatal(e)
	}
	request := func(r CSRDetail) CSRSign {
		return CSRSign{CSRRevision: CSRRevision{ExpectedRevision: r.Revision, CSRSHA256: r.SHA256}, IssuerID: root.ID, IssuerRevision: 1, Days: 10}
	}
	if _, e = v.SignRequest(ctx, a, local.ID, request(local), now); e == nil {
		t.Fatal("ledger failure not returned")
	}
	after, e := v.InspectRequest(ctx, a, local.ID, now)
	if e != nil || after.SHA256 != local.SHA256 || after.Version != 1 {
		t.Fatal("pending key lost", after, e)
	}
	if _, e = s.db.Exec("DROP TRIGGER fail_csr"); e != nil {
		t.Fatal(e)
	}
	stale := request(local)
	stale.CSRSHA256 = external.SHA256
	if _, e = v.SignRequest(ctx, a, local.ID, stale, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("wrong CSR fingerprint accepted", e)
	}
	result, e := v.SignRequest(ctx, a, local.ID, request(local), now)
	if e != nil || result.Type != "tls-keypair" || result.Version != 2 || result.Issuance == nil || result.Issuance.KeyCustody != "managed" {
		t.Fatal(result, e)
	}
	signed, e := v.SignRequest(ctx, a, external.ID, request(external), now)
	if e != nil || signed.Type != "issued-public" || signed.Issuance == nil || signed.Issuance.KeyCustody != "external" {
		t.Fatal(signed, e)
	}
	if bytes.Contains([]byte(signed.CertificatePEM), []byte("PRIVATE KEY")) {
		t.Fatal("private key returned")
	}
	for _, id := range []string{local.ID, external.ID} {
		var n int
		if e = s.db.QueryRow("SELECT count(*) FROM vault_records WHERE id=? AND version=1", id).Scan(&n); e != nil || n != 0 {
			t.Fatal("pending ciphertext not consumed", e)
		}
		if _, e = v.InspectRequest(ctx, a, id, now); !errors.Is(e, ErrNotFound) {
			t.Fatal("completed request still pending", e)
		}
	}
	if _, e = v.SignRequest(ctx, a, external.ID, request(external), now); !errors.Is(e, ErrNotFound) {
		t.Fatal("duplicate signing accepted", e)
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"certificate", "tls-keypair"} {
		if raw, e := v.loadPinnedTLS(ctx, tx, connectivity.VaultVersionRef{Ref: "vault://external", Version: 2}, kind, now); !errors.Is(e, connectivity.ErrTLSMaterial) || raw != nil {
			clear(raw)
			t.Fatal("public-only chain resolved as trust/identity", e)
		}
	}
	tx.Rollback()
	if e = v.SetGrant(ctx, a, external.ID, "any-flux", true, now); !errors.Is(e, ErrNotFound) {
		t.Fatal("public grant accepted", e)
	}
	if _, e = v.RetireAuthority(ctx, a, root.ID, 1, now); e != nil {
		t.Fatal(e)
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
	chain, e := v.PublicCSRChain(ctx, a, external.ID, now)
	if e != nil || chain != signed.CertificatePEM {
		t.Fatal("chain not recoverable after restart/retirement", e)
	}
	material, e := v.InspectCertificateMaterial(ctx, a, external.ID, now)
	if e != nil || material.Issuance == nil || material.Issuance.CSRSHA256 != external.SHA256 {
		t.Fatal(material, e)
	}
	pending, e := v.CreateRequest(ctx, a, CSRCreate{ID: "cancel", Name: "Cancel", Usage: "client", CommonName: "cancel"}, now)
	if e != nil {
		t.Fatal(e)
	}
	retired := request(pending)
	retired.IssuerRevision = 2
	if _, e = v.SignRequest(ctx, a, pending.ID, retired, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("retired issuer signed CSR", e)
	}
	if e = v.CancelRequest(ctx, a, pending.ID, CSRRevision{1, pending.SHA256}, now); e != nil {
		t.Fatal(e)
	}
	if _, e = v.InspectRequest(ctx, a, pending.ID, now); !errors.Is(e, ErrNotFound) {
		t.Fatal("cancel failed", e)
	}
}
