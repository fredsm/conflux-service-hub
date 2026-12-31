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

func TestAuthorityCustody(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "db")
	now := time.Unix(1800000000, 0)
	s, e := Open(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.Close() }()
	keys := vault.NewKeyring(vault.DefaultKeyDir(p))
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
	a := SessionActor{UserID: c.UserID, TokenHash: []byte("admin-session")}
	if _, e = s.CompleteLogin(ctx, c, "admin-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	in := AuthorityCreate{ID: "home-root", Name: "Home root", AuthorityRequest: tlsmaterial.AuthorityRequest{CommonName: "Home root", Days: 365}}
	r, e := v.CreateAuthority(ctx, a, in, now)
	if e != nil {
		t.Fatal(e)
	}
	before, e := v.InspectAuthority(ctx, a, r.ID, now)
	if e != nil || before.Status != "current" || len(before.Certificates) != 1 {
		t.Fatal(before, e)
	}
	var ct []byte
	if e = s.db.QueryRow("SELECT ciphertext FROM vault_records WHERE id=?", r.ID).Scan(&ct); e != nil || bytes.Contains(ct, []byte("PRIVATE KEY")) || bytes.Contains(ct, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("plaintext or unreadable custody", e)
	}
	list, e := v.List(ctx, "", 100)
	if e != nil || len(list) != 0 {
		t.Fatal("CA shown in generic list", e)
	}
	if _, e = v.Get(ctx, r.ID); !errors.Is(e, ErrNotFound) {
		t.Fatal("generic read", e)
	}
	if _, e = v.InspectCertificateMaterial(ctx, a, r.ID, now); !errors.Is(e, ErrNotFound) {
		t.Fatal("generic certificate read", e)
	}
	raw, e := tlsmaterial.GenerateAuthority(in.AuthorityRequest, now)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	if _, e = v.Create(ctx, a, VaultCreate{ID: "other-root", Name: "Other", Type: "ca-keypair", Value: json.RawMessage(raw)}, now); !errors.Is(e, ErrVaultInvalid) {
		t.Fatal("generic creation", e)
	}
	if _, e = v.Rotate(ctx, a, r.ID, 1, raw, now); !errors.Is(e, ErrNotFound) {
		t.Fatal("generic rotate", e)
	}
	if e = v.SetGrant(ctx, a, r.ID, "any-flux", true, now); !errors.Is(e, ErrNotFound) {
		t.Fatal("generic grant", e)
	}
	// Even a preexisting/forged DB grant cannot enable generic resolution.
	if _, e = s.db.Exec("INSERT INTO vault_grants VALUES(?,?,?)", r.ID, "any-flux", now.Unix()); e != nil {
		t.Fatal(e)
	}
	if resolved, e := v.Resolve(ctx, security.Principal{Kind: security.Flux, ID: "any-flux"}, "vault://"+r.ID, now); !errors.Is(e, ErrDenied) || resolved != nil {
		clear(resolved)
		t.Fatal("CA resolved", e)
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"certificate", "tls-keypair"} {
		if b, e := v.loadPinnedTLS(ctx, tx, connectivity.VaultVersionRef{Ref: "vault://" + r.ID, Version: 1}, kind, now); !errors.Is(e, connectivity.ErrTLSMaterial) || b != nil {
			clear(b)
			t.Fatal("CA admitted as trust or TLS", e)
		}
	}
	tx.Rollback()
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	v, e = OpenVault(ctx, s, keys, now)
	if e != nil {
		t.Fatal(e)
	}
	after, e := v.InspectAuthority(ctx, a, r.ID, now)
	if e != nil || len(after.Certificates) != 1 || before.Certificates[0].SHA256 != after.Certificates[0].SHA256 {
		t.Fatal("authority not retained", e)
	}
	if _, e = v.RetireAuthority(ctx, a, r.ID, 2, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("stale revision accepted", e)
	}
	if _, e = v.RetireAuthority(ctx, a, r.ID, 1, now); e != nil {
		t.Fatal(e)
	}
	enabled := true
	if _, e = v.Update(ctx, a, r.ID, VaultUpdate{Enabled: &enabled, ExpectedRevision: 2}, now); !errors.Is(e, ErrNotFound) {
		t.Fatal("generic reactivation", e)
	}
	if e = v.Delete(ctx, a, r.ID, 2, now); !errors.Is(e, ErrNotFound) {
		t.Fatal("generic delete", e)
	}
	if _, e = v.RetireAuthority(ctx, a, r.ID, 2, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("repeated retirement", e)
	}
	after, e = v.InspectAuthority(ctx, a, r.ID, now)
	if e != nil || after.Enabled || after.Status != "disabled" || after.Revision != 2 || after.Version != 1 {
		t.Fatal(after, e)
	}
}
