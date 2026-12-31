package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestManagedCertificateCustody(t *testing.T) {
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
	a := SessionActor{UserID: c.UserID, TokenHash: []byte("human-session")}
	if _, e = s.CompleteLogin(ctx, c, "human-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	r, e := v.GenerateCertificateMaterial(ctx, a, CertificateGenerate{ID: "device", Name: "Device", SelfSignedRequest: tlsmaterial.SelfSignedRequest{Usage: "client", CommonName: "device", Days: 30}}, now)
	if e != nil {
		t.Fatal(e)
	}
	var ciphertext []byte
	if e = s.db.QueryRow("SELECT ciphertext FROM vault_records WHERE id=?", r.ID).Scan(&ciphertext); e != nil || bytes.Contains(ciphertext, []byte("PRIVATE KEY")) || bytes.Contains(ciphertext, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("unprotected key storage", e)
	}
	before, e := v.InspectCertificateMaterial(ctx, a, r.ID, now)
	if e != nil || len(before.Certificates) != 1 {
		t.Fatal(before, e)
	}
	if e = v.SetGrant(ctx, a, r.ID, "any-flux", true, now); !errors.Is(e, ErrVaultInvalid) {
		t.Fatal("grant accepted", e)
	}
	if raw, e := v.Resolve(ctx, security.Principal{Kind: security.Flux, ID: "any-flux"}, "vault://device", now); !errors.Is(e, ErrDenied) || raw != nil {
		clear(raw)
		t.Fatal("Flux resolved identity key", e)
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
	after, e := v.InspectCertificateMaterial(ctx, a, r.ID, now)
	if e != nil || len(after.Certificates) != 1 || after.Certificates[0].SHA256 != before.Certificates[0].SHA256 {
		t.Fatal("identity not retained", e)
	}
}
