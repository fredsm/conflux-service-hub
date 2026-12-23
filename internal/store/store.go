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
 return openDatabase(ctx,path,false)
}

// OpenExisting never creates or migrates a database. Normal deployment will
// switch to this path after the independent updater transition in 13Z.
func OpenExisting(ctx context.Context,path string)(*Store,error){return openDatabase(ctx,path,true)}

func openDatabase(ctx context.Context, path string, strict bool) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path required")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if !strict { if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
 }
	// Reject symlinks and exposed files in the trusted local state directory.
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("database must be a private regular file")
		}
	} else if strict || !os.IsNotExist(err) {
		return nil, err
	}
	// Pre-create the file with restrictive permissions before SQLite opens it.
 if !strict {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
 }
	uri := url.URL{Scheme: "file", Path: path}
	q := uri.Query()
 if strict {q.Set("mode","rw")}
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
 if strict {
  tx,e:=db.BeginTx(ctx,nil);if e!=nil{db.Close();return nil,e}
  v,e:=migrationHistory(ctx,tx);_ = tx.Rollback()
  if e!=nil||v!=SchemaVersion{db.Close();return nil,errors.New("initialized database with current migration history required")}
 }
	if err := s.configure(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
 if !strict {if err:=s.migrate(ctx);err!=nil{db.Close();return nil,err}}
	return s, nil
}

func (s *Store) configure(ctx context.Context) error {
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
	return nil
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
	if err := migrateSteps(ctx, tx, current, SchemaVersion); err != nil { return err }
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
