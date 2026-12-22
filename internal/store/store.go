// Package store owns the local SQLite configuration database.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/schema"

	_ "modernc.org/sqlite"
)

const SchemaVersion = schema.Current

type Store struct {
	discoveryMu       sync.Mutex
	discoveryActive   map[string]bool
	db                *sql.DB
 stateDirectory string
 remoteReceiptHours atomic.Int64
	httpsFiles        atomic.Bool
	workerExecution   atomic.Bool
	tcpDeployment     atomic.Pointer[tcpDeployment]
	udpDeployment     atomic.Pointer[udpDeployment]
	forwardDeployment atomic.Pointer[forwardDeployment]
	sftpFiles         atomic.Bool
	davFiles          atomic.Bool
}

// Open initializes a local database. The parent directory must be trusted and
// must not be a network filesystem. One connection serializes configuration writes.
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path required")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	// Reject symlinks and exposed files in the trusted local state directory.
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("database must be a private regular file")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	// Pre-create the file with restrictive permissions before SQLite opens it.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: path}
	q := uri.Query()
	for _, pragma := range []string{"busy_timeout(5000)", "foreign_keys(1)", "synchronous(FULL)"} {
		q.Add("_pragma", pragma)
	}
	uri.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Store{db: db,stateDirectory:filepath.Dir(path)}
	if err := s.initialize(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) initialize(ctx context.Context) error {
	for _, stmt := range []string{
		"PRAGMA busy_timeout = 5000",
		"PRAGMA foreign_keys = ON",
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = FULL",
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlite initialization: %w", err)
		}
	}
	return s.migrate(ctx)
}

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	if current > SchemaVersion || current < 0 {
		return fmt.Errorf("unsupported database schema %d", current)
	}
	if current == 0 {
		for _, stmt := range []string{
			"CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
			"CREATE TABLE platform_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
			"INSERT INTO schema_migrations (version, applied_at) VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
			"PRAGMA user_version = 1",
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 1: %w", err)
			}
		}
	}
	if current < 2 {
		for _, stmt := range []string{
			"CREATE TABLE fluxes (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision > 0), definition BLOB NOT NULL)",
			"INSERT INTO schema_migrations (version, applied_at) VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
			"PRAGMA user_version = 2",
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 2: %w", err)
			}
		}
	}
	if current < 3 {
		for _, stmt := range []string{
			"CREATE TABLE flux_revisions (flux_id TEXT NOT NULL, revision INTEGER NOT NULL, definition BLOB NOT NULL, PRIMARY KEY(flux_id,revision), FOREIGN KEY(flux_id) REFERENCES fluxes(id))",
			"INSERT INTO flux_revisions SELECT id,revision,definition FROM fluxes",
			"CREATE TABLE flux_drafts (id TEXT PRIMARY KEY, base_revision INTEGER NOT NULL, definition BLOB NOT NULL)",
			"CREATE TABLE resources (id TEXT PRIMARY KEY, definition BLOB NOT NULL)",
			"INSERT INTO schema_migrations (version, applied_at) VALUES (3, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
			"PRAGMA user_version = 3",
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 3: %w", err)
			}
		}
	}
	if current < 4 {
		for _, stmt := range securitySchema {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 4: %w", err)
			}
		}
	}
	if current < 5 {
		if err := migrateHumanSecurity(ctx, tx); err != nil {
			return fmt.Errorf("migration 5: %w", err)
		}
	}
	if current < 6 {
		if err := migrateClientSecurity(ctx, tx); err != nil {
			return fmt.Errorf("migration 6: %w", err)
		}
	}
	if current < 7 {
		if err := migrateVault(ctx, tx); err != nil {
			return fmt.Errorf("migration 7: %w", err)
		}
	}
	if current < 8 {
		if err := migrateConnectivity(ctx, tx); err != nil {
			return fmt.Errorf("migration 8: %w", err)
		}
	}
	if current < 9 {
		// Schema 9 admits new TLS profile and Vault material types. Old
		// executables must not interpret their configuration as schema 8.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (9,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=9"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 9: %w", err)
			}
		}
	}
	if current < 10 {
		if err := migrateClientCertificates(ctx, tx); err != nil {
			return fmt.Errorf("migration 10: %w", err)
		}
	}
	if current < 11 {
		// Schema 11 permits explicit listener activation. Legacy records remain disabled.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (11,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=11"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 11: %w", err)
			}
		}
	}
	if current < 12 {
		if err := migratePipelines(ctx, tx); err != nil {
			return fmt.Errorf("migration 12: %w", err)
		}
	}
	if current < 13 {
		if err := migratePayloadCrypto(ctx, tx); err != nil {
			return fmt.Errorf("migration 13: %w", err)
		}
	}
	if current < 14 {
		// Schema 14 introduces CDN settings and typed cache policies; older binaries cannot safely interpret them.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (14,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=14"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 14: %w", err)
			}
		}
	}
	if current < 15 {
		if err := migrateFileServices(ctx, tx); err != nil {
			return fmt.Errorf("migration 15: %w", err)
		}
	}
	if current < 16 {
		if err := migrateWorkerGroups(ctx, tx); err != nil {
			return fmt.Errorf("migration 16: %w", err)
		}
	}
	if current < 17 {
		if err := migrateSoftware(ctx, tx); err != nil {
			return fmt.Errorf("migration 17: %w", err)
		}
	}
	if current < 18 {
		// Network resource and listener contracts cannot be decoded by schema-17 binaries.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (18,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=18"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 18: %w", err)
			}
		}
	}
	if current < 19 {
		// Schema 19 adds restrictive destination policy fields. Older binaries must never ignore them.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (19,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=19"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 19: %w", err)
			}
		}
	}
	if current < 20 {
		if err := migrateBlueprints(ctx, tx); err != nil {
			return fmt.Errorf("migration 20: %w", err)
		}
	}
	if current < 21 {
		if err := migrateBlueprintDeployments(ctx, tx); err != nil {
			return fmt.Errorf("migration 21: %w", err)
		}
	}
	if current < 22 {
		if err := migrateGitConfiguration(ctx, tx); err != nil {
			return fmt.Errorf("migration 22: %w", err)
		}
	}
	if current < 23 {
		if err := migrateReconciliation(ctx, tx); err != nil {
			return fmt.Errorf("migration 23: %w", err)
		}
	}
	if current < 24 {
		if err := migrateTopology(ctx, tx); err != nil {
			return fmt.Errorf("migration 24: %w", err)
		}
	}
	if current < 25 {
		if err := migrateRemoteAgents(ctx, tx); err != nil {
			return fmt.Errorf("migration 25: %w", err)
		}
	}
	if current < 26 {
		if err := migrateRemoteWork(ctx, tx); err != nil {
			return fmt.Errorf("migration 26: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) Health(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != SchemaVersion {
		return fmt.Errorf("unexpected schema %d", version)
	}
	return nil
}

func (s *Store) Close() error { return s.db.Close() }
