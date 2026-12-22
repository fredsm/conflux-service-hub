package maintenance_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/maintenance"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestBackupVerifyRestore(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	// testing.TempDir creates numbered children with 0777 subject to umask.
	// A backup destination requires an explicitly private parent.
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	dbPath := filepath.Join(root, "source.db")
	s, e := store.Open(ctx, dbPath)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	keys := vault.DefaultKeyDir(dbPath)
	v, e := store.OpenVault(ctx, s, vault.NewKeyring(keys), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = v.RotateKey(ctx, time.Now()); e != nil {
		t.Fatal(e)
	}
	live, e := sql.Open("sqlite", dbPath)
	if e != nil {
		t.Fatal(e)
	}
	defer live.Close()
	if _, e = live.Exec("INSERT INTO platform_settings(key,value) VALUES('maintenance-test','committed')"); e != nil {
		t.Fatal(e)
	}
	h, e := maintenance.Check(ctx, dbPath)
	if e != nil || !h.IntegrityOK || h.Pages == 0 {
		t.Fatalf("check: %+v %v", h, e)
	}
	if _, e = maintenance.Checkpoint(ctx, dbPath); e != nil {
		t.Fatal(e)
	}
	if _, e = live.Exec("UPDATE platform_settings SET value='wal-value' WHERE key='maintenance-test'"); e != nil {
		t.Fatal(e)
	}
	unsafeParent := filepath.Join(root, "shared")
	if e = os.Mkdir(unsafeParent, 0755); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(unsafeParent, 0755); e != nil {
		t.Fatal(e)
	}
	unsafeDestination := filepath.Join(unsafeParent, "backup")
	if _, e = maintenance.Backup(ctx, dbPath, keys, unsafeDestination, "database"); !errors.Is(e, maintenance.ErrInvalid) {
		t.Fatalf("expected unsafe destination rejection, got %v", e)
	}
	if _, e = os.Stat(unsafeDestination); !os.IsNotExist(e) {
		t.Fatal("published backup under unsafe parent")
	}
	database := filepath.Join(root, "database")
	m, e := maintenance.Backup(ctx, dbPath, keys, database, "database")
	if e != nil || len(m.Files) != 1 {
		t.Fatalf("database backup: %+v %v", m, e)
	}
	if _, e = os.Stat(filepath.Join(database, maintenance.KeyDirectory)); !os.IsNotExist(e) {
		t.Fatal("database-only exported keys")
	}
	if _, e = maintenance.Backup(ctx, dbPath, keys, database, "database"); e == nil {
		t.Fatal("overwrote backup")
	}
	recovery := filepath.Join(root, "recovery")
	m, e = maintenance.Backup(ctx, dbPath, keys, recovery, "recovery")
	if e != nil || len(m.Files) != 3 {
		t.Fatalf("recovery backup: %+v %v", m, e)
	}
	if _, e = maintenance.Verify(ctx, recovery); e != nil {
		t.Fatal(e)
	}
	staged := filepath.Join(root, "staged")
	if _, e = maintenance.Restore(ctx, recovery, "", staged); e != nil {
		t.Fatal(e)
	}
	if _, e = maintenance.Restore(ctx, recovery, "", staged); e == nil {
		t.Fatal("overwrote restore")
	}
	restored, e := store.Open(ctx, filepath.Join(staged, maintenance.Database))
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if _, e = store.OpenVault(ctx, restored, vault.NewKeyring(filepath.Join(staged, maintenance.KeyDirectory)), time.Now()); e != nil {
		t.Fatal(e)
	}
	copyDB, e := sql.Open("sqlite", filepath.Join(staged, maintenance.Database))
	if e != nil {
		t.Fatal(e)
	}
	defer copyDB.Close()
	var value string
	if e = copyDB.QueryRow("SELECT value FROM platform_settings WHERE key='maintenance-test'").Scan(&value); e != nil || value != "wal-value" {
		t.Fatalf("WAL value %q: %v", value, e)
	}
	if _, e = maintenance.Restore(ctx, database, keys, filepath.Join(root, "staged2")); e != nil {
		t.Fatal(e)
	}
	if _, e = maintenance.Restore(ctx, database, filepath.Join(root, "missing"), filepath.Join(root, "bad")); e == nil {
		t.Fatal("accepted missing keys")
	}
	if _, e = os.Stat(filepath.Join(root, "bad")); !os.IsNotExist(e) {
		t.Fatal("published rejected restore")
	}
	if e = os.WriteFile(filepath.Join(recovery, maintenance.KeyDirectory, "key-0000000001"), make([]byte, 32), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = maintenance.Verify(ctx, recovery); e == nil {
		t.Fatal("accepted corrupted key")
	}
	if e = os.WriteFile(filepath.Join(database, "unexpected"), []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = maintenance.Verify(ctx, database); e == nil {
		t.Fatal("accepted unexpected file")
	}
	if e = os.Remove(filepath.Join(database, "unexpected")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(database, maintenance.Database), []byte("bad"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = maintenance.Verify(ctx, database); e == nil {
		t.Fatal("accepted corrupted database")
	}
}

func TestRetention(t *testing.T) {
	values := map[string]string{"CONFLUX_EVENT_RETENTION": "42", "CONFLUX_TRACE_RETENTION": "100", "CONFLUX_SQLITE_CHECKPOINT_MINUTES": "30", "CONFLUX_REMOTE_RECEIPT_RETENTION_HOURS": "48"}
	env := func(k string) string { return values[k] }
	r, e := maintenance.ParseRetention(env)
	if e != nil || r.Events != 42 || r.Traces != 100 || r.CheckpointInterval != 30*time.Minute || r.RemoteReceiptHours != 48 {
		t.Fatalf("%+v %v", r, e)
	}
	values["CONFLUX_SQLITE_CHECKPOINT_MINUTES"] = "1"
	if _, e = maintenance.ParseRetention(env); e == nil {
		t.Fatal("accepted too frequent checkpoint")
	}
	values["CONFLUX_SQLITE_CHECKPOINT_MINUTES"] = "0"
	values["CONFLUX_REMOTE_RECEIPT_RETENTION_HOURS"] = "23"
	if _, e = maintenance.ParseRetention(env); e == nil {
		t.Fatal("shortened receipt safety window")
	}
}
