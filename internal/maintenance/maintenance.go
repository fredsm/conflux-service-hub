// Package maintenance implements local-only SQLite diagnostics and recovery bundles.
// It never migrates, replaces, or starts a live database.
package maintenance

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	"github.com/fredsm/conflux-service-hub/internal/schema"
	_ "modernc.org/sqlite"
)

var ErrInvalid = errors.New("maintenance validation failed")
var ErrIntegrity = errors.New("database integrity or foreign key check failed")
var ErrIO = errors.New("maintenance storage operation failed")
var ErrKeys = errors.New("vault key verification failed")
var ErrSchema = errors.New("maintenance requires current database schema")

type Health struct {
	Schema      int    `json:"schema"`
	JournalMode string `json:"journal_mode"`
	Pages       int64  `json:"pages"`
	FreePages   int64  `json:"free_pages"`
	PageBytes   int64  `json:"page_bytes"`
	IntegrityOK bool   `json:"integrity_ok"`
}
type CheckpointResult struct {
	Busy              int `json:"busy"`
	WALPages          int `json:"wal_pages"`
	CheckpointedPages int `json:"checkpointed_pages"`
}

// privatePath rejects symlinks including ancestors, shared permissions and
// non-owned files. All operations assume a trusted local filesystem and UID.
func privatePath(path string, dir bool) (string, error) {
	abs, e := filepath.Abs(path)
	if e != nil || path == "" {
		return "", ErrInvalid
	}
	resolved, e := filepath.EvalSymlinks(abs)
	if e != nil || resolved != abs {
		return "", ErrInvalid
	}
	i, e := os.Lstat(abs)
	if e != nil || i.Mode().Perm()&0077 != 0 {
		return "", ErrInvalid
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return "", ErrInvalid
	}
	if dir {
		if !i.IsDir() || i.Mode().Perm() != 0700 {
			return "", ErrInvalid
		}
	} else if !i.Mode().IsRegular() || st.Nlink != 1 {
		return "", ErrInvalid
	}
	return abs, nil
}

func open(path, mode string, immutable bool) (*sql.DB, error) {
	p, e := privatePath(path, false)
	if e != nil {
		return nil, e
	}
	u := url.URL{Scheme: "file", Path: p}
	q := u.Query()
	q.Set("mode", mode)
	q.Add("_pragma", "busy_timeout(3000)")
	if immutable {
		q.Set("immutable", "1")
	}
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, ErrIO
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}

func inspect(ctx context.Context, db *sql.DB) (Health, error) {
	var r Health
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return r, ErrIO
	}
	defer tx.Rollback()
	for _, v := range []struct {
		query string
		out   any
	}{
		{"PRAGMA user_version", &r.Schema},
		{"PRAGMA journal_mode", &r.JournalMode},
		{"PRAGMA page_count", &r.Pages},
		{"PRAGMA freelist_count", &r.FreePages},
		{"PRAGMA page_size", &r.PageBytes},
	} {
		if e = tx.QueryRowContext(ctx, v.query).Scan(v.out); e != nil {
			return r, ErrIO
		}
	}
	if r.Schema != schema.Current {
		return r, ErrSchema
	}
	var status string
	if e = tx.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&status); e != nil || status != "ok" {
		return r, ErrIntegrity
	}
	rows, e := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if e != nil {
		return r, ErrIntegrity
	}
	bad := rows.Next()
	e = rows.Err()
	ce := rows.Close()
	if bad || e != nil || ce != nil {
		return r, ErrIntegrity
	}
	if tx.Commit() != nil {
		return r, ErrIO
	}
	r.IntegrityOK = true
	return r, nil
}
func Check(ctx context.Context, path string) (Health, error) {
	db, e := open(path, "ro", false)
	if e != nil {
		return Health{}, e
	}
	defer db.Close()
	return inspect(ctx, db)
}

// Checkpoint is deliberately PASSIVE: it never forces readers out or truncates WAL.
func Checkpoint(ctx context.Context, path string) (CheckpointResult, error) {
	db, e := open(path, "rw", false)
	if e != nil {
		return CheckpointResult{}, e
	}
	defer db.Close()
	var v int
	if db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v) != nil || v != schema.Current {
		return CheckpointResult{}, ErrSchema
	}
	return Passive(ctx, db)
}
func Passive(ctx context.Context, db *sql.DB) (CheckpointResult, error) {
	var r CheckpointResult
	if e := db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)").Scan(&r.Busy, &r.WALPages, &r.CheckpointedPages); e != nil {
		return r, ErrIO
	}
	return r, nil
}
