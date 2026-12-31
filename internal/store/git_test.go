package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/gitconfig"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func dropSchema22ForTest(t *testing.T, s *Store) {
	t.Helper()
	dropSchema23ForTest(t, s)
	if _, e := s.db.Exec("DROP TABLE git_blueprint_imports; DROP TABLE git_sync_status; DROP TABLE git_snapshots; DROP TABLE git_credential_grants; DROP TABLE git_repository_revisions; DROP TABLE git_repositories; DELETE FROM permissions WHERE permission IN ('management.git.read','management.git.write','management.git.trust.write'); DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=22; PRAGMA user_version=21"); e != nil {
		t.Fatal(e)
	}
}
func TestGitRefreshGrantSnapshotAndImport(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	dropSchema22ForTest(t, s)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("git-session")}
	if _, e = s.CompleteLogin(ctx, admin, "git-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	v, e := OpenVault(ctx, s, vault.NewKeyring(vault.DefaultKeyDir(path)), now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = v.Create(ctx, a, VaultCreate{ID: "git-token", Name: "Git token", Type: "api-token", Value: []byte(`"test-token"`)}, now); e != nil {
		t.Fatal(e)
	}
	const commit = "1111111111111111111111111111111111111111"
	const tree = "2222222222222222222222222222222222222222"
	body := []byte(`{"api_version":"conflux/blueprint/v1alpha1","id":"demo","name":"Demo","services":[{"definition":{"apiVersion":"conflux/v1alpha1","id":"hello","name":"Hello","type":"direct-handler","runtime":"embedded","enabled":true,"settings":{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}}}]}`)
	sha := gitconfig.BlobSHA(body)
	repo := gitconfig.Repository{ID: "source", Name: "Source", Provider: "github", Repository: "owner/repo", RefKind: "commit", Ref: commit, Path: ".", Enabled: true, Credential: &software.CredentialPin{RecordID: "git-token", Version: 1}}
	if _, e = s.PutGitRepository(ctx, a, repo, 0, now); e != nil {
		t.Fatal(e)
	}
	calls := 0
	fetch := func(_ context.Context, repo, path string, token []byte) ([]byte, error) {
		calls++
		if repo != "owner/repo" || string(token) != "test-token" {
			t.Fatal("wrong repository or credential")
		}
		switch path {
		case "commits/" + commit:
			return json.Marshal(map[string]any{"sha": commit, "tree": map[string]any{"sha": tree}})
		case "trees/" + tree:
			return json.Marshal(map[string]any{"sha": tree, "tree": []map[string]any{{"path": "demo.json", "mode": "100644", "type": "blob", "sha": sha, "size": len(body)}}})
		case "blobs/" + sha:
			return json.Marshal(map[string]any{"sha": sha, "size": len(body), "encoding": "base64", "content": base64.StdEncoding.EncodeToString(body)})
		default:
			t.Fatalf("unexpected path %s", path)
			return nil, gitconfig.ErrProvider
		}
	}
	if _, e = s.refreshGit(ctx, v, a, repo.ID, 1, clock, fetch); !errors.Is(e, ErrDenied) || calls != 0 {
		t.Fatal("ungranted fetch", calls, e)
	}
	if e = s.SetGitCredentialGrant(ctx, a, repo.ID, 1, true, now); e != nil {
		t.Fatal(e)
	}
	info, e := s.refreshGit(ctx, v, a, repo.ID, 1, clock, fetch)
	if e != nil || info.FileCount != 1 || calls != 3 {
		t.Fatal(info, calls, e)
	}
	if _, e = s.Blueprint(ctx, "demo"); !errors.Is(e, ErrNotFound) {
		t.Fatal("refresh auto-imported", e)
	}
	if _, e = s.refreshGit(ctx, v, a, repo.ID, 1, clock, fetch); !errors.Is(e, gitconfig.ErrBusy) {
		t.Fatal("cooldown", e)
	}
	view, e := s.GitSnapshot(ctx, repo.ID, info.ID)
	if e != nil || view.Files[0].BlueprintID != "demo" {
		t.Fatal(view, e)
	}
	r, e := s.ImportGitBlueprint(ctx, a, repo.ID, info.ID, "demo.json", 0, now)
	if e != nil || r.Revision != 1 {
		t.Fatal(r, e)
	}
	src, e := s.GitBlueprintProvenance(ctx, "demo", 1)
	if e != nil || src.SnapshotID != info.ID || src.Commit != commit {
		t.Fatal(src, e)
	}
	if _, e = s.ImportGitBlueprint(ctx, a, repo.ID, info.ID, "demo.json", 0, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale import", e)
	}
	now = now.Add(31 * time.Second)
	again, e := s.refreshGit(ctx, v, a, repo.ID, 1, clock, fetch)
	if e != nil || again.ID != info.ID {
		t.Fatal(again, e)
	}
	now = now.Add(31 * time.Second)
	revokeFetch := func(c context.Context, repo, path string, token []byte) ([]byte, error) {
		raw, e := fetch(c, repo, path, token)
		if e == nil {
			if e = s.SetGitCredentialGrant(ctx, a, "source", 1, false, now); e != nil {
				t.Fatal(e)
			}
		}
		return raw, e
	}
	if _, e = s.refreshGit(ctx, v, a, repo.ID, 1, clock, revokeFetch); !errors.Is(e, ErrDenied) {
		t.Fatal("revoked refresh", e)
	}
	status, e := s.GitStatus(ctx, repo.ID)
	if e != nil || status.LatestSnapshot != info.ID || status.State != "authorization-changed" {
		t.Fatal(status, e)
	}
	snapshots, e := s.ListGitSnapshots(ctx, repo.ID, "", 20)
	if e != nil || len(snapshots) != 1 {
		t.Fatal(snapshots, e)
	}
}
func TestSchema22MigrationRollback(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	dropSchema22ForTest(t, s)
	if _, e = s.db.Exec("CREATE TABLE git_repository_revisions(id TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("migration conflict accepted")
	}
	var n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&n); e != nil || n != 21 {
		t.Fatal(n, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='git_repositories'").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
