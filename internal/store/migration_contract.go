package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fredsm/conflux-service-hub/internal/vault"
)

const MigrationProtocol = 1
const MigrationDatabase = "conflux.db"

type MigrationResult struct {
	Protocol            int    `json:"migration_protocol"`
	Action              string `json:"action"`
	Source              int    `json:"source_schema"`
	Target              int    `json:"target_schema"`
	Steps               []int  `json:"steps"`
	IntegrityOK         bool   `json:"integrity_ok"`
	PreservationChecked bool   `json:"preservation_checked"`
	VaultKeysVerified   bool   `json:"vault_keys_verified"`
	VaultInitialized    bool   `json:"vault_initialized"`
}

var errMigrationWorkspace = errors.New("migration requires a private owned standalone workspace")
var errMigrationIntegrity = errors.New("migration integrity or history validation failed")
var errMigrationPreservation = errors.New("migration record preservation failed")
var errMigrationVault = errors.New("migration Vault registry or key validation failed")

// Only a trusted, quiescent, owner-controlled workspace is supported. No
// caller-supplied SQL, arbitrary key path, live WAL or linked files are accepted.
func migrationPath(workspace string, create bool) (string, error) {
	if workspace == "" || !filepath.IsAbs(workspace) || filepath.Clean(workspace) != workspace {
		return "", errMigrationWorkspace
	}
	resolved, e := filepath.EvalSymlinks(workspace)
	if e != nil || resolved != workspace {
		return "", errMigrationWorkspace
	}
	info, e := os.Lstat(workspace)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return "", errMigrationWorkspace
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return "", errMigrationWorkspace
	}
	path := filepath.Join(workspace, MigrationDatabase)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e = os.Lstat(path + suffix); !os.IsNotExist(e) {
			return "", errMigrationWorkspace
		}
	}
	if create {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			return "", errMigrationWorkspace
		}
		if e = f.Close(); e != nil {
			return "", e
		}
	}
	info, e = os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", errMigrationWorkspace
	}
	st, ok = info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return "", errMigrationWorkspace
	}
	return path, nil
}

func openMigration(path string, write bool) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "ro")
	q.Set("immutable", "1")
	if write {
		q.Set("mode", "rw")
		q.Del("immutable")
	}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "trusted_schema(OFF)")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}

func migrationHistory(ctx context.Context, tx *sql.Tx) (int, error) {
	var version int
	if e := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); e != nil || version < 0 || version > SchemaVersion {
		return 0, errMigrationIntegrity
	}
	if version == 0 {
		var n int
		if e := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").Scan(&n); e != nil || n != 0 {
			return 0, errMigrationIntegrity
		}
		return 0, nil
	}
	rows, e := tx.QueryContext(ctx, "SELECT version,applied_at FROM schema_migrations ORDER BY version")
	if e != nil {
		return 0, errMigrationIntegrity
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var v int
		var at string
		n++
		if rows.Scan(&v, &at) != nil || v != n || at == "" || n > version {
			return 0, errMigrationIntegrity
		}
	}
	if rows.Err() != nil || n != version {
		return 0, errMigrationIntegrity
	}
	return version, nil
}

func migrationIntegrity(ctx context.Context, tx *sql.Tx) error {
	var status string
	if tx.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&status) != nil || status != "ok" {
		return errMigrationIntegrity
	}
	rows, e := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if e != nil {
		return errMigrationIntegrity
	}
	defer rows.Close()
	if rows.Next() || rows.Err() != nil {
		return errMigrationIntegrity
	}
	return nil
}

var requiredMigrationTables = []string{"access_policies", "policy_library", "client_policy_assignments", "audit_events", "blueprint_deployment_revisions", "blueprint_deployments", "blueprint_flux_owners", "blueprint_reconciliation_receipts", "blueprint_revisions", "blueprints", "certificate_issuances", "certificate_csr_issuances", "client_certificates", "client_credentials", "client_identities", "client_ssh_keys", "connectivity_managed", "file_client_quota_usage", "file_mutation_journal", "file_quota_usage", "file_transfer_reservations", "file_upload_sessions", "flux_drafts", "flux_revisions", "fluxes", "git_blueprint_imports", "git_credential_grants", "git_repositories", "git_repository_revisions", "git_snapshots", "git_sync_status", "payload_crypto_grants", "payload_crypto_usage", "permissions", "pipeline_drafts", "pipeline_heads", "pipeline_revisions", "platform_settings", "remote_agent_credentials", "remote_assignment_revisions", "remote_assignments", "remote_operations", "resources", "roles", "schema_migrations", "sessions", "software_artifacts", "software_definition_revisions", "software_definitions", "software_deployment_observations", "software_deployment_revisions", "software_deployments", "software_jobs", "software_operations", "software_publications", "software_registries", "software_registry_revisions", "software_release_artifacts", "software_releases", "software_retention_policies", "software_vault_grants", "software_verifications", "topology_core_identity", "topology_node_revisions", "topology_nodes", "user_roles", "users", "vault_entries", "vault_grants", "vault_keys", "vault_records", "vault_state", "webdav_locks", "webdav_properties", "worker_group_revisions", "worker_groups"}

func migrationDomain(ctx context.Context, tx *sql.Tx) error {
	for _, name := range requiredMigrationTables {
		var n int
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?", name).Scan(&n) != nil || n != 1 {
			return errMigrationIntegrity
		}
	}
	// Current revision pointers must resolve. Do not reinterpret historical
	// serialized definitions using today's stricter runtime configuration policy.
	for _, q := range []string{
		"SELECT count(*) FROM fluxes h LEFT JOIN flux_revisions r ON h.id=r.flux_id AND h.revision=r.revision WHERE r.flux_id IS NULL",
		"SELECT count(*) FROM pipeline_heads h LEFT JOIN pipeline_revisions r ON h.id=r.id AND h.latest_revision=r.revision WHERE r.id IS NULL",
		"SELECT count(*) FROM blueprints h LEFT JOIN blueprint_revisions r ON h.id=r.blueprint_id AND h.revision=r.revision WHERE r.blueprint_id IS NULL",
		"SELECT count(*) FROM topology_nodes h LEFT JOIN topology_node_revisions r ON h.id=r.node_id AND h.revision=r.revision WHERE r.node_id IS NULL",
		"SELECT count(*) FROM certificate_issuances i JOIN vault_entries c ON c.id=i.certificate_id JOIN vault_entries a ON a.id=i.issuer_id WHERE c.kind NOT IN ('tls-keypair','issued-public') OR a.kind<>'ca-keypair'",
		"SELECT count(*) FROM certificate_issuances i JOIN vault_entries v ON v.id=i.certificate_id LEFT JOIN certificate_csr_issuances c ON c.certificate_id=i.certificate_id AND c.certificate_version=i.certificate_version WHERE (v.kind='issued-public' AND (c.key_custody IS NULL OR c.key_custody<>'external')) OR (v.kind='tls-keypair' AND c.key_custody='external')",
	} {
		var n int
		if tx.QueryRowContext(ctx, q).Scan(&n) != nil || n != 0 {
			return errMigrationIntegrity
		}
	}
	return nil
}

func migrationKeys(ctx context.Context, tx *sql.Tx, path string) (bool, error) {
	var count, active, states int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM vault_keys").Scan(&count) != nil ||
		tx.QueryRowContext(ctx, "SELECT count(*) FROM vault_state").Scan(&states) != nil {
		return false, errMigrationVault
	}
	var bad int
	if tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM vault_records r LEFT JOIN vault_entries v ON r.id=v.id LEFT JOIN vault_keys k ON r.key_version=k.version WHERE v.id IS NULL OR k.version IS NULL OR r.version>v.version)+(SELECT count(*) FROM vault_entries v WHERE NOT EXISTS (SELECT 1 FROM vault_records r WHERE r.id=v.id AND r.version=v.version))").Scan(&bad) != nil || bad != 0 {
		return false, errMigrationVault
	}
	if count == 0 && states == 0 {
		return false, nil
	} // fresh DB; Core provisions first key
	if count < 1 || count > 1024 || states != 1 || tx.QueryRowContext(ctx, "SELECT active_version FROM vault_state WHERE id=1").Scan(&active) != nil || active != count {
		return false, errMigrationVault
	}
	rows, e := tx.QueryContext(ctx, "SELECT version,fingerprint FROM vault_keys ORDER BY version")
	if e != nil {
		return false, errMigrationVault
	}
	defer rows.Close()
	ring := vault.NewKeyring(vault.DefaultKeyDir(path))
	n := 0
	for rows.Next() {
		n++
		var v int64
		var fp []byte
		if rows.Scan(&v, &fp) != nil || v != int64(n) || len(fp) != 32 {
			return false, errMigrationVault
		}
		b, e := ring.Load(v, fp)
		if e != nil {
			return false, errMigrationVault
		}
		clear(b)
	}
	if rows.Err() != nil || n != count {
		return false, errMigrationVault
	}
	return true, nil
}

func quotedIdentifier(s string) string { return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\"" }

// Hash rows in deterministic column order without logging values. Historical
// schemas 11..26 only add tables/permissions, so every pre-existing user table
// except the ledger and system-owned permission catalog must be identical.
func migrationDigest(ctx context.Context, tx *sql.Tx, table, columns string) ([32]byte, error) {
	var result [32]byte
	query := "SELECT " + columns + " FROM " + quotedIdentifier(table)
	probe, e := tx.QueryContext(ctx, query+" LIMIT 0")
	if e != nil {
		return result, e
	}
	names, e := probe.Columns()
	ce := probe.Close()
	if e != nil || ce != nil || len(names) == 0 {
		return result, errMigrationPreservation
	}
	order := make([]string, len(names))
	for i := range names {
		order[i] = fmt.Sprintf("%d COLLATE BINARY", i+1)
	}
	rows, e := tx.QueryContext(ctx, query+" ORDER BY "+strings.Join(order, ","))
	if e != nil {
		return result, e
	}
	defer rows.Close()
	h := sha256.New()
	enc := json.NewEncoder(h)
	vals := make([]any, len(names))
	ptrs := make([]any, len(names))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if e = rows.Scan(ptrs...); e != nil {
			return result, e
		}
		// Include SQLite value types so text and BLOB values cannot collide.
		typed := make([][2]any, len(vals))
		for i, v := range vals {
			typed[i] = [2]any{fmt.Sprintf("%T", v), v}
		}
		if e = enc.Encode(typed); e != nil {
			return result, e
		}
	}
	if e = rows.Err(); e != nil {
		return result, e
	}
	copy(result[:], h.Sum(nil))
	return result, nil
}

type preservedRows struct {
	table, columns string
	digest         [32]byte
}
type preservedPermission struct{ role, permission string }

func readMigrationPermissions(ctx context.Context, tx *sql.Tx) ([]preservedPermission, error) {
	rows, e := tx.QueryContext(ctx, "SELECT role_id,permission FROM permissions ORDER BY role_id,permission")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []preservedPermission
	for rows.Next() {
		var p preservedPermission
		if rows.Scan(&p.role, &p.permission) != nil || len(out) >= 10000 {
			return nil, errMigrationPreservation
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func migrationPreservation(ctx context.Context, tx *sql.Tx, source int) ([]preservedRows, error) {
	var out []preservedRows
	add := func(table, cols string) error {
		h, e := migrationDigest(ctx, tx, table, cols)
		if e != nil {
			return errMigrationPreservation
		}
		out = append(out, preservedRows{table, cols, h})
		return nil
	}
	if source >= 11 {
		rows, e := tx.QueryContext(ctx, "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT IN ('schema_migrations','permissions') ORDER BY name")
		if e != nil {
			return nil, e
		}
		var names []string
		for rows.Next() {
			var n string
			if rows.Scan(&n) != nil || len(names) >= 512 {
				rows.Close()
				return nil, errMigrationPreservation
			}
			names = append(names, n)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, e
		}
		for _, n := range names {
			if e = add(n, "*"); e != nil {
				return nil, e
			}
		}
	} else {
		// Before schema 11, known security migrations intentionally rebuild
		// experimental sessions/credentials and change security catalog metadata.
		for _, v := range []struct {
			min         int
			table, cols string
		}{
			{1, "platform_settings", "*"},
			{2, "fluxes", "*"},
			{3, "flux_revisions", "*"}, {3, "flux_drafts", "*"}, {3, "resources", "*"},
			{4, "users", "id,username,password_hash,enabled,created_at"},
			{4, "user_roles", "*"}, {4, "audit_events", "*"},
			{4, "client_identities", "id,name,enabled"}, {4, "access_policies", "id,definition,revision"},
			{7, "vault_records", "*"}, {7, "vault_keys", "*"}, {7, "vault_state", "*"}, {7, "vault_entries", "*"}, {7, "vault_grants", "*"},
		} {
			if source >= v.min {
				if e := add(v.table, v.cols); e != nil {
					return nil, e
				}
			}
		}
	}
	return out, nil
}

// RunMigration is the versioned local contract. Mutations apply only to the
// supplied stopped, staged database; callers own staging, backups and activation.
func RunMigration(ctx context.Context, workspace, action string, expected int) (MigrationResult, error) {
	r := MigrationResult{Protocol: MigrationProtocol, Action: action, Target: SchemaVersion, Steps: []int{}}
	write := action == "initialize" || action == "migrate"
	if action != "inspect" && action != "plan" && action != "validate" && !write {
		return r, errors.New("invalid migration action")
	}
	if (action == "initialize" && expected != 0) || (action == "migrate" && (expected < 1 || expected > SchemaVersion)) || (!write && expected != -1) {
		return r, errors.New("invalid expected source schema")
	}
	path, e := migrationPath(workspace, action == "initialize")
	if e != nil {
		return r, e
	}
	db, e := openMigration(path, write)
	if e != nil {
		return r, e
	}
	defer db.Close()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return r, e
	}
	defer tx.Rollback()
	source, e := migrationHistory(ctx, tx)
	if e != nil {
		return r, e
	}
	r.Source = source
	if e = migrationIntegrity(ctx, tx); e != nil {
		return r, e
	}
	if write && source != expected {
		return r, errors.New("source schema does not match migration request")
	}
	if action == "validate" && source != SchemaVersion {
		return r, errors.New("database is not at target schema")
	}
	for i := source + 1; i <= SchemaVersion; i++ {
		r.Steps = append(r.Steps, i)
	}
	if source >= 7 {
		r.VaultInitialized, e = migrationKeys(ctx, tx, path)
		if e != nil {
			return r, e
		}
		r.VaultKeysVerified = true
	}
	if write {
		before, e := migrationPreservation(ctx, tx, source)
		if e != nil {
			return r, e
		}
		var permissions []preservedPermission
		if source >= 11 {
			permissions, e = readMigrationPermissions(ctx, tx)
			if e != nil {
				return r, errMigrationPreservation
			}
		}
		if e = migrateSteps(ctx, tx, source, SchemaVersion); e != nil {
			return r, e
		}
		if actual, e := migrationHistory(ctx, tx); e != nil || actual != SchemaVersion {
			return r, errMigrationIntegrity
		}
		for _, v := range before {
			h, e := migrationDigest(ctx, tx, v.table, v.columns)
			if e != nil || h != v.digest {
				return r, errMigrationPreservation
			}
		}
		for _, p := range permissions {
			var n int
			if tx.QueryRowContext(ctx, "SELECT count(*) FROM permissions WHERE role_id=? AND permission=?", p.role, p.permission).Scan(&n) != nil || n != 1 {
				return r, errMigrationPreservation
			}
		}
		r.PreservationChecked = true
		if e = migrationIntegrity(ctx, tx); e != nil {
			return r, e
		}
		r.VaultInitialized, e = migrationKeys(ctx, tx, path)
		if e != nil {
			return r, e
		}
		r.VaultKeysVerified = true
	}
	if write || source == SchemaVersion {
		if e = migrationDomain(ctx, tx); e != nil {
			return r, e
		}
	}
	if e = tx.Commit(); e != nil {
		return r, e
	}
	if e = db.Close(); e != nil {
		return r, e
	}
	if write {
		// A reported success must leave a standalone, durable database. A
		// post-commit sync failure leaves the staged copy for inspection.
		if _, e = migrationPath(workspace, false); e != nil {
			return r, e
		}
		for _, p := range []string{path, workspace} {
			fd, err := os.Open(p)
			if err != nil {
				return r, err
			}
			err = fd.Sync()
			closeErr := fd.Close()
			if err != nil {
				return r, err
			}
			if closeErr != nil {
				return r, closeErr
			}
		}
	}
	r.IntegrityOK = true
	return r, nil
}
