package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestCDNPurgeRequiresEmbeddedDesiredOwnership(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now := time.Now()
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	actor := SessionActor{UserID: admin.UserID, TokenHash: []byte("session")}
	if _, e = s.CompleteLogin(ctx, admin, "session", actor.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "maps", Name: "Maps", Type: flux.CDNType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"files-root", "cache"}, Settings: json.RawMessage(`{"sources":[{"kind":"local","resource_id":"files-root"}],"cache_policy_id":"cache","max_response_bytes":65536}`)}
	if _, e = flux.CDNSettingsFor(d); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	// Simulate persisted desired revisions independently of the runtime factory.
	if _, e = s.db.Exec("INSERT INTO fluxes(id,revision,definition) VALUES(?,1,?)", d.ID, raw); e != nil {
		t.Fatal(e)
	}
	if e = s.AuthorizeCDNPurge(ctx, actor, d.ID, 1, now); e != nil {
		t.Fatal("embedded purge rejected", e)
	}
	d.Runtime = flux.DedicatedWorker
	raw, e = json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec("UPDATE fluxes SET revision=2,definition=? WHERE id=?", raw, d.ID); e != nil {
		t.Fatal(e)
	}
	if e = s.AuthorizeCDNPurge(ctx, actor, d.ID, 1, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale purge", e)
	}
	if e = s.AuthorizeCDNPurge(ctx, actor, d.ID, 2, now); !errors.Is(e, flux.ErrCDNSettings) {
		t.Fatal("nonembedded purge", e)
	}
}
