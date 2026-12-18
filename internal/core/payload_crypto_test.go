package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func TestVaultCryptoDirectDispatch(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	a, err := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err = a.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	c, err := a.Store.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	actor := store.SessionActor{UserID: c.UserID, TokenHash: []byte("test-session")}
	if _, err = a.Store.CompleteLogin(ctx, c, "test-session", actor.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	key, _ := json.Marshal(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32)))
	rec, err := a.Vault.Create(ctx, actor, store.VaultCreate{ID: "payload-key", Type: "encryption-key", Name: "Payload key", Value: key}, now)
	if err != nil {
		t.Fatal(err)
	}
	ref := "vault://payload-key"
	for _, op := range []string{"encrypt", "decrypt"} {
		d := processing.Definition{APIVersion: processing.APIVersion, ID: op + "-plan", Name: op, Directions: []processing.Direction{processing.Direct}, InputFormat: processing.Bytes, OutputFormat: processing.Bytes, Limits: processing.Limits{InputBytes: 1024, IntermediateBytes: 1024, OutputBytes: 1024, DurationMillis: 3000}, Steps: []processing.Step{{ID: "crypto", Operation: op, Crypto: &processing.CryptoConfig{Algorithm: "aes-256-gcm", KeyRef: ref, KeyVersion: 1, AAD: "test"}}}}
		draft, err := a.Store.SavePipelineDraft(ctx, d, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		p, err := a.Store.PublishPipeline(ctx, d.ID, draft.Token)
		if err != nil {
			t.Fatal(err)
		}
		f := flux.Definition{APIVersion: "conflux/v1alpha1", ID: op, Name: op, Type: flux.TransformType, Runtime: flux.Embedded, Enabled: true, SecretRefs: []string{ref}, RequestPipeline: d.ID, RequestPipelineRevision: p.Revision, Settings: json.RawMessage(`{"mode":"process","methods":["POST"]}`)}
		if err = a.Vault.SetGrant(ctx, actor, rec.ID, f.ID, true, now); err != nil {
			t.Fatal(err)
		}
		if _, err = a.Orchestrator.Apply(ctx, f, 0); err == nil {
			t.Fatal("base grant alone authorized crypto")
		}
		if err = a.Vault.SetCryptoGrant(ctx, actor, rec.ID, f.ID, op, true, now); err != nil {
			t.Fatal(err)
		}
		if _, err = a.Orchestrator.Apply(ctx, f, 0); err != nil {
			t.Fatal(err)
		}
		if _, err = a.Vault.Resolve(ctx, security.Principal{Kind: security.Flux, ID: f.ID}, ref, now); err == nil {
			t.Fatal("raw key export allowed")
		}
	}
	send := func(id string, data []byte, want int) []byte {
		t.Helper()
		r := httptest.NewRequest("POST", "/invoke", bytes.NewReader(data))
		r = r.WithContext(runtime.WithAdmittedRoute(r.Context(), connectivity.Route{FluxID: id, PathPrefix: "/invoke", Action: "invoke"}))
		w := httptest.NewRecorder()
		if !a.Orchestrator.DispatchHTTP(id, 1, w, r) || w.Code != want {
			t.Fatalf("%s: %d expected %d", id, w.Code, want)
		}
		return w.Body.Bytes()
	}
	encrypted := send("encrypt", []byte("private payload"), 200)
	if bytes.Contains(encrypted, []byte("private payload")) {
		t.Fatal("plaintext returned")
	}
	if plain := send("decrypt", encrypted, 200); string(plain) != "private payload" {
		t.Fatal("bad roundtrip")
	}
	bad := bytes.Clone(encrypted)
	bad[len(bad)-1] ^= 1
	send("decrypt", bad, 400)
	if err = a.Vault.SetCryptoGrant(ctx, actor, rec.ID, "decrypt", "decrypt", false, now); err != nil {
		t.Fatal(err)
	}
	send("decrypt", encrypted, 503)
	if err = a.Vault.SetGrant(ctx, actor, rec.ID, "encrypt", false, now); err != nil {
		t.Fatal(err)
	}
	if err = a.Vault.SetGrant(ctx, actor, rec.ID, "encrypt", true, now); err != nil {
		t.Fatal(err)
	}
	send("encrypt", []byte("private payload"), 503)
	if err = a.Vault.SetCryptoGrant(ctx, actor, rec.ID, "encrypt", "encrypt", true, now); err != nil {
		t.Fatal(err)
	}
	rec, err = a.Vault.Rotate(ctx, actor, rec.ID, rec.Revision, key, now)
	if err != nil {
		t.Fatal(err)
	}
	send("encrypt", []byte("private payload"), 503)
}
