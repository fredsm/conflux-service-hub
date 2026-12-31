package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func historicalMigrationFixture(t *testing.T, version int) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path, e := migrationPath(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	db, e := openMigration(path, true)
	if e != nil {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = migrateSteps(ctx, tx, 0, version); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.Exec("INSERT INTO platform_settings(key,value) VALUES('operator-setting','keep')"); e != nil {
		t.Fatal(e)
	}
	if version >= 2 {
		if _, e = tx.Exec("INSERT INTO fluxes(id,revision,definition) VALUES('fixture-flux',1,?)", []byte(`{"id":"fixture-flux","enabled":false}`)); e != nil {
			t.Fatal(e)
		}
	}
	if version >= 3 {
		if _, e = tx.Exec("INSERT INTO flux_revisions SELECT id,revision,definition FROM fluxes"); e != nil {
			t.Fatal(e)
		}
	}
	if version >= 4 {
		if _, e = tx.Exec("INSERT INTO users(id,username,password_hash,enabled,created_at) VALUES('fixture-user','operator','retained-hash',1,'2020-01-01')"); e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec("INSERT INTO user_roles VALUES('fixture-user','administrator')"); e != nil {
			t.Fatal(e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	return dir
}

func TestMigrationEveryHistoricalSchema(t *testing.T) {
	ctx := context.Background()
	for version := 1; version <= SchemaVersion; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			dir := historicalMigrationFixture(t, version)
			plan, e := RunMigration(ctx, dir, "plan", -1)
			if e != nil || plan.Source != version || len(plan.Steps) != SchemaVersion-version {
				t.Fatal(plan, e)
			}
			r, e := RunMigration(ctx, dir, "migrate", version)
			if e != nil || !r.IntegrityOK || !r.PreservationChecked || r.Target != SchemaVersion {
				t.Fatal(r, e)
			}
			r, e = RunMigration(ctx, dir, "validate", -1)
			if e != nil || !r.IntegrityOK {
				t.Fatal(r, e)
			}
			s, e := OpenExisting(ctx, filepath.Join(dir, MigrationDatabase))
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			var value string
			if e = s.db.QueryRow("SELECT value FROM platform_settings WHERE key='operator-setting'").Scan(&value); e != nil || value != "keep" {
				t.Fatal(value, e)
			}
			if version >= 2 {
				if e = s.db.QueryRow("SELECT CAST(definition AS TEXT) FROM flux_revisions WHERE flux_id='fixture-flux' AND revision=1").Scan(&value); e != nil || value != `{"id":"fixture-flux","enabled":false}` {
					t.Fatal("flux revision lost", e)
				}
			}
			if version >= 4 {
				if e = s.db.QueryRow("SELECT password_hash FROM users WHERE id='fixture-user'").Scan(&value); e != nil || value != "retained-hash" {
					t.Fatal("user credentials not preserved", e)
				}
			}
		})
	}
}

func TestMigratorInitializationAndStrictOpen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, MigrationDatabase)
	if s, e := OpenExisting(ctx, path); e == nil {
		s.Close()
		t.Fatal("strict mode created database")
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("unexpected file", e)
	}
	r, e := RunMigration(ctx, dir, "initialize", 0)
	if e != nil || !r.IntegrityOK || r.Source != 0 || r.VaultInitialized {
		t.Fatal(r, e)
	}
	if _, e := RunMigration(ctx, dir, "initialize", 0); e == nil {
		t.Fatal("overwrites database")
	}
	s, e := OpenExisting(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	s.Close()
	old := historicalMigrationFixture(t, 11)
	if s, e = OpenExisting(ctx, filepath.Join(old, MigrationDatabase)); e == nil {
		s.Close()
		t.Fatal("strict mode migrated historical database")
	}
	r, e = RunMigration(ctx, old, "inspect", -1)
	if e != nil || r.Source != 11 {
		t.Fatal(r, e)
	}
}

func TestMigrationRejectsInvalidAndRollsBack(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name, sql string
		version   int
	}{
		{"future", "PRAGMA user_version=28", 26},
		{"ledger", "DELETE FROM schema_migrations WHERE version=3", 11},
		{"collision", "CREATE TABLE remote_operations (x)", 11},
		{"legacy-vault", "INSERT INTO vault_records VALUES('legacy',1,1,x'00',x'00')", 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := historicalMigrationFixture(t, test.version)
			db, e := openMigration(filepath.Join(dir, MigrationDatabase), true)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = db.Exec(test.sql); e != nil {
				t.Fatal(e)
			}
			db.Close()
			if _, e = RunMigration(ctx, dir, "migrate", test.version); e == nil {
				t.Fatal("invalid migration accepted")
			}
			db, e = openMigration(filepath.Join(dir, MigrationDatabase), false)
			if e != nil {
				t.Fatal(e)
			}
			defer db.Close()
			var v int
			if e = db.QueryRow("PRAGMA user_version").Scan(&v); e != nil {
				t.Fatal(e)
			}
			expected := test.version
			if test.name == "future" {
				expected = 28
			}
			if v != expected {
				t.Fatal(v, expected)
			}
			if test.name == "collision" {
				var n int
				if e = db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='pipeline_heads'").Scan(&n); e != nil || n != 0 {
					t.Fatal("partial migration", n, e)
				}
			}
		})
	}
}

func TestMigrationWorkspaceAndKeys(t *testing.T) {
	ctx := context.Background()
	dir := historicalMigrationFixture(t, SchemaVersion)
	path := filepath.Join(dir, MigrationDatabase)
	s, e := OpenExisting(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = OpenVault(ctx, s, vault.NewKeyring(vault.DefaultKeyDir(path)), time.Now()); e != nil {
		t.Fatal(e)
	}
	s.Close()
	r, e := RunMigration(ctx, dir, "validate", -1)
	if e != nil || !r.VaultInitialized || !r.VaultKeysVerified {
		t.Fatal(r, e)
	}
	key := filepath.Join(vault.DefaultKeyDir(path), "key-0000000001")
	if e = os.Rename(key, key+".saved"); e != nil {
		t.Fatal(e)
	}
	if _, e = RunMigration(ctx, dir, "validate", -1); e == nil {
		t.Fatal("missing registered Vault key accepted")
	}
	if e = os.Rename(key+".saved", key); e != nil {
		t.Fatal(e)
	}
	if _, e = RunMigration(ctx, dir, "migrate", 25); e == nil {
		t.Fatal("wrong source schema accepted")
	}
	if e = os.WriteFile(path+"-wal", nil, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = RunMigration(ctx, dir, "inspect", -1); e == nil {
		t.Fatal("uncheckpointed workspace accepted")
	}
	if e = os.Remove(path + "-wal"); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(t.TempDir(), "link")
	if e = os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	if _, e = RunMigration(ctx, link, "inspect", -1); e == nil {
		t.Fatal("symlink accepted")
	}
}

func TestMigrationDigestDistinguishesRows(t *testing.T) {
	ctx := context.Background()
	dir := historicalMigrationFixture(t, 11)
	db, e := openMigration(filepath.Join(dir, MigrationDatabase), true)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	hash := func(tx *sql.Tx) [32]byte {
		h, e := migrationDigest(ctx, tx, "platform_settings", "*")
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	first := hash(tx)
	if _, e = tx.Exec("UPDATE platform_settings SET value='changed'"); e != nil {
		t.Fatal(e)
	}
	if reflect.DeepEqual(first, hash(tx)) {
		t.Fatal("changed record digest not detected")
	}
}

func TestSchema27StartsWithIndependentPolicies(t *testing.T) {
	ctx := context.Background()
	dir := historicalMigrationFixture(t, 26)
	path := filepath.Join(dir, MigrationDatabase)
	db, e := openMigration(path, true)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1700000000, 0)
	hash := make([]byte, 32)
	oldRules := []byte(`{"name":"old","rules":[{"effect":"allow","resource":"management:system","action":"read"}]}`)
	if _, e = db.Exec("INSERT INTO client_identities(id,name,enabled) VALUES('legacy','Legacy',1)"); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("INSERT INTO access_policies(id,definition,revision,client_id,enabled) VALUES('old',?,1,'legacy',1)", oldRules); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("INSERT INTO client_credentials(id,client_id,token_hash,label,scopes,created_at,expires_at) VALUES('old-token','legacy',?,'old',?,?,?)", hash, []byte(`[{"resource":"management:system","action":"read"}]`), now.Unix(), now.Add(time.Hour).Unix()); e != nil {
		t.Fatal(e)
	}
	db.Close()
	r, e := RunMigration(ctx, dir, "migrate", 26)
	if e != nil || !r.PreservationChecked || r.Target != SchemaVersion {
		t.Fatal(r, e)
	}
	s, e := OpenExisting(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e = s.CredentialByName(ctx, "operator"); e != nil {
		t.Fatal("administrator lost", e)
	}
	client, e := s.Client(ctx, "legacy")
	if e != nil || len(client.PolicyIDs) != 0 {
		t.Fatal(client, e)
	}
	list, e := s.ListPolicies(ctx, "", 100)
	if e != nil || len(list) != 0 {
		t.Fatal(list, e)
	}
	_, d, e := s.AuthorizeClientToken(ctx, hash, security.AccessRequest{Scope: security.Scope{Resource: "management:system", Action: "read"}, Method: "GET"}, now)
	if e != nil || d.Allowed || d.Reason != "invalid_credential" {
		t.Fatal(d, e)
	}
}

func TestSchema28AuthorityPermission(t *testing.T) {
	ctx := context.Background()
	dir := historicalMigrationFixture(t, 27)
	path := filepath.Join(dir, MigrationDatabase)
	db, e := openMigration(path, true)
	if e != nil {
		t.Fatal(e)
	}
	var n int
	if e = db.QueryRow("SELECT count(*) FROM permissions WHERE permission=?", security.CAWrite).Scan(&n); e != nil || n != 0 {
		t.Fatal("premature CA permission", n, e)
	}
	db.Close()
	r, e := RunMigration(ctx, dir, "migrate", 27)
	if e != nil || !r.PreservationChecked || r.Target != 28 {
		t.Fatal(r, e)
	}
	s, e := OpenExisting(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if !s.Allow(ctx, security.Principal{Kind: security.Human, ID: "fixture-user"}, security.CAWrite) {
		t.Fatal("CA permission not migrated")
	}
	if e = s.db.QueryRow("SELECT count(*) FROM permissions WHERE permission=? AND role_id!='administrator'", security.CAWrite).Scan(&n); e != nil || n != 0 {
		t.Fatal("CA permission over-granted", n, e)
	}
}
