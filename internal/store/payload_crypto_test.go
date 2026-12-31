package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestSchema12PayloadCryptoMigration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	d := examplePipeline()
	dr, err := s.SavePipelineDraft(ctx, d, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.PublishPipeline(ctx, d.ID, dr.Token); err != nil {
		t.Fatal(err)
	}
	dropSchema17ForTest(t,s)
	if _, err = s.db.Exec("DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE webdav_locks; DROP TABLE webdav_properties; DROP TABLE client_ssh_keys; DROP TABLE file_mutation_journal; DROP TABLE file_transfer_reservations; DROP TABLE file_client_quota_usage; DROP TABLE file_quota_usage; DROP TABLE file_upload_sessions; DROP TABLE payload_crypto_grants; DROP TABLE payload_crypto_usage; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=13; PRAGMA user_version=12"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Health(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = s.PipelineRevision(ctx, d.ID, 1); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = s.db.QueryRowContext(ctx, "SELECT count(*) FROM payload_crypto_usage").Scan(&n); err != nil || n != 0 {
		t.Fatal(err)
	}
}

func TestPayloadCryptoFraming(t *testing.T) {
	msg := []byte("payload")
	key := bytes.Repeat([]byte{7}, 32)
	public := ed25519.NewKeyFromSeed(key).Public().(ed25519.PublicKey)
	for _, v := range []struct {
		op, verify, alg string
		verifyKey       []byte
	}{
		{"mac", "verify-mac", "hmac-sha256", key}, {"mac", "verify-mac", "hmac-sha512", key}, {"sign", "verify-signature", "ed25519", public},
	} {
		use := processing.CryptoUse{Operation: v.op, Config: processing.CryptoConfig{Algorithm: v.alg}}
		signed, err := applyPayloadCrypto(use, key, msg, 1024)
		if err != nil {
			t.Fatal(err)
		}
		use.Operation = v.verify
		out, err := applyPayloadCrypto(use, v.verifyKey, signed, 1024)
		if err != nil || !bytes.Equal(out, msg) {
			t.Fatal(err)
		}
		signed[len(signed)-1] ^= 1
		if out, err = applyPayloadCrypto(use, v.verifyKey, signed, 1024); out != nil || !errors.Is(err, processing.ErrRejected) {
			t.Fatal(err)
		}
	}
}

func TestPayloadCryptoDurableBudget(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	path := filepath.Join(t.TempDir(), "db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := OpenVault(ctx, s, vault.NewKeyring(vault.DefaultKeyDir(path)), now)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	c, err := s.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	a := SessionActor{UserID: c.UserID, TokenHash: []byte("session")}
	if _, err = s.CompleteLogin(ctx, c, "session", a.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	for _, id := range []string{"first", "second"} {
		ref := "vault://" + id
		if _, err = v.Create(ctx, a, VaultCreate{ID: id, Type: "encryption-key", Name: id, Value: raw}, now); err != nil {
			t.Fatal(err)
		}
		if err = v.SetGrant(ctx, a, id, id, true, now); err != nil {
			t.Fatal(err)
		}
		if err = v.SetCryptoGrant(ctx, a, id, id, "encrypt", true, now); err != nil {
			t.Fatal(err)
		}
		d := examplePipeline()
		d.ID = id
		d.Limits = processing.Limits{InputBytes: 1024, IntermediateBytes: 1024, OutputBytes: 1024, DurationMillis: 3000}
		d.Steps = []processing.Step{{ID: "encrypt", Operation: "encrypt", Crypto: &processing.CryptoConfig{Algorithm: "aes-256-gcm", KeyRef: ref, KeyVersion: 1}}}
		dr, err := s.SavePipelineDraft(ctx, d, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.PublishPipeline(ctx, id, dr.Token); err != nil {
			t.Fatal(err)
		}
		f := flux.Definition{APIVersion: "conflux/v1alpha1", ID: id, Name: id, Type: flux.TransformType, Runtime: flux.Embedded, Enabled: true, SecretRefs: []string{ref}, RequestPipeline: id, RequestPipelineRevision: 1, Settings: json.RawMessage(`{"mode":"process"}`)}
		if _, err = s.SaveFlux(ctx, f, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = v.RunPipelineCrypto(ctx, "first", 1, processing.Request, "first", 1, "encrypt", []byte("a"), 1024); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE payload_crypto_usage SET encryptions=?", maxPayloadEncryptions); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, err = OpenVault(ctx, s, vault.NewKeyring(vault.DefaultKeyDir(path)), now)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := v.RunPipelineCrypto(ctx, "second", 1, processing.Request, "second", 1, "encrypt", []byte("a"), 1024); out != nil || !errors.Is(err, processing.ErrDependency) {
		t.Fatal("alias bypass", err)
	}
	if out, err := v.RunPipelineCrypto(ctx, "second", 2, processing.Request, "second", 1, "encrypt", []byte("a"), 1024); out != nil || !errors.Is(err, processing.ErrDependency) {
		t.Fatal("stale revision accepted", err)
	}
}
