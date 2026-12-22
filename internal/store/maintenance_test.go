package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestMaintenanceRetentionAndLayout(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if v, e := s.DatabaseLayout(ctx); e != nil || v.Pages <= 0 || v.PageBytes <= 0 {
		t.Fatalf("layout %#v %v", v, e)
	}
	if e = s.PassiveCheckpoint(ctx); e != nil {
		t.Fatal(e)
	}
	if s.remoteReceiptRetention() != 24*time.Hour {
		t.Fatal("default receipt retention changed")
	}
	if e = s.SetRemoteReceiptRetention(48); e != nil {
		t.Fatal(e)
	}
	if e = s.SetRemoteReceiptRetention(23); e == nil {
		t.Fatal("unsafe retention accepted")
	}
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	now := time.Now().Truncate(time.Second)
	if _, e = db.Exec("CREATE TABLE remote_operations(id TEXT,state TEXT,created_at INTEGER,expires_at INTEGER)"); e != nil {
		t.Fatal(e)
	}
	for _, r := range []struct {
		id, state        string
		created, expires time.Time
	}{
		{"old", "succeeded", now.Add(-49 * time.Hour), now.Add(-48 * time.Hour)},
		{"retained", "failed", now.Add(-25 * time.Hour), now.Add(-24 * time.Hour)},
		{"active", "dispatched", now.Add(-time.Second), now.Add(time.Minute)},
		{"expired", "queued", now.Add(-2 * time.Minute), now.Add(-time.Minute)},
	} {
		if _, e = db.Exec("INSERT INTO remote_operations VALUES(?,?,?,?)", r.id, r.state, r.created.Unix(), r.expires.Unix()); e != nil {
			t.Fatal(e)
		}
	}
	tx, e := db.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = expireRemoteOperations(ctx, tx, now, s.remoteReceiptRetention()); e != nil {
		t.Fatal(e)
	}
	var count int
	if e = tx.QueryRow("SELECT count(*) FROM remote_operations WHERE id='old'").Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
	for id, want := range map[string]string{"retained": "failed", "active": "dispatched", "expired": "expired"} {
		var state string
		if e = tx.QueryRow("SELECT state FROM remote_operations WHERE id=?", id).Scan(&state); e != nil || state != want {
			t.Fatal(id, state, e)
		}
	}
}
