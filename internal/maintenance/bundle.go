package maintenance

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/schema"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"golang.org/x/sys/unix"
)

const Database = "conflux.db"
const KeyDirectory = Database + ".vault-keys"
const manifestName = "manifest.json"
const maxManifest = 256 << 10

type File struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type Manifest struct {
	Format    int       `json:"format"`
	Kind      string    `json:"kind"`
	Schema    int       `json:"schema"`
	CreatedAt time.Time `json:"created_at"`
	Files     []File    `json:"files"`
}

func syncPath(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return ErrIO
	}
	defer f.Close()
	if f.Sync() != nil {
		return ErrIO
	}
	return nil
}
func writePrivate(path string, r io.Reader) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return ErrIO
	}
	_, e = io.Copy(f, r)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil || ce != nil {
		return ErrIO
	}
	return nil
}
func digest(ctx context.Context, root, name string) (File, error) {
	path, e := privatePath(filepath.Join(root, name), false)
	if e != nil {
		return File{}, e
	}
	f, e := os.Open(path)
	if e != nil {
		return File{}, ErrIO
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, &contextReader{ctx: ctx, r: f})
	if e != nil {
		return File{}, ErrIO
	}
	return File{Path: name, Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}
func keyName(v int64) string { return fmt.Sprintf("key-%010d", v) }

type keyRef struct {
	version     int64
	fingerprint []byte
}

func registry(ctx context.Context, db *sql.DB) ([]keyRef, error) {
	var active int64
	if db.QueryRowContext(ctx, "SELECT active_version FROM vault_state WHERE id=1").Scan(&active) != nil || active < 1 || active > 1024 {
		return nil, ErrKeys
	}
	rows, e := db.QueryContext(ctx, "SELECT version,fingerprint FROM vault_keys ORDER BY version LIMIT 1025")
	if e != nil {
		return nil, ErrKeys
	}
	defer rows.Close()
	refs := make([]keyRef, 0, active)
	for rows.Next() {
		var r keyRef
		if rows.Scan(&r.version, &r.fingerprint) != nil || r.version != int64(len(refs)+1) || len(r.fingerprint) != 32 {
			return nil, ErrKeys
		}
		refs = append(refs, r)
	}
	if rows.Err() != nil || int64(len(refs)) != active || rows.Close() != nil {
		return nil, ErrKeys
	}
	var bad int
	e = db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM vault_records r LEFT JOIN vault_keys k ON r.key_version=k.version LEFT JOIN vault_entries v ON r.id=v.id WHERE k.version IS NULL OR v.id IS NULL OR r.version>v.version)
 +(SELECT count(*) FROM vault_entries v WHERE NOT EXISTS(SELECT 1 FROM vault_records r WHERE r.id=v.id AND r.version=v.version))`).Scan(&bad)
	if e != nil || bad != 0 {
		return nil, ErrKeys
	}
	return refs, nil
}
func loadKeys(ctx context.Context, root, source string, refs []keyRef) ([]File, error) {
	ks, e := privatePath(source, true)
	if e != nil {
		return nil, ErrKeys
	}
	dir := filepath.Join(root, KeyDirectory)
	if os.Mkdir(dir, 0700) != nil {
		return nil, ErrIO
	}
	ring := vault.NewKeyring(ks)
	var files []File
	for _, ref := range refs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		b, e := ring.Load(ref.version, ref.fingerprint)
		if e != nil {
			return nil, ErrKeys
		}
		name := KeyDirectory + "/" + keyName(ref.version)
		e = writePrivate(filepath.Join(root, name), bytesReader(b))
		clear(b)
		if e != nil {
			return nil, e
		}
		file, e := digest(ctx, root, name)
		if e != nil {
			return nil, e
		}
		files = append(files, file)
	}
	return files, syncPath(dir)
}

// sliceReader avoids copying key material into immutable strings.
type sliceReader struct{ data []byte }

func bytesReader(b []byte) *sliceReader { return &sliceReader{b} }
func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func snapshot(ctx context.Context, source, dest string) error {
	db, e := open(source, "ro", false)
	if e != nil {
		return e
	}
	defer db.Close()
	if _, e = db.ExecContext(ctx, "VACUUM INTO ?", dest); e != nil {
		return ErrIO
	}
	if os.Chmod(dest, 0600) != nil {
		return ErrIO
	}
	return syncPath(dest)
}
func standalone(ctx context.Context, root string) (Health, []keyRef, error) {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(filepath.Join(root, Database+suffix)); !os.IsNotExist(e) {
			return Health{}, nil, ErrInvalid
		}
	}
	db, e := open(filepath.Join(root, Database), "ro", true)
	if e != nil {
		return Health{}, nil, e
	}
	defer db.Close()
	h, e := inspect(ctx, db)
	if e != nil {
		return h, nil, e
	}
	refs, e := registry(ctx, db)
	return h, refs, e
}
func publish(ctx context.Context, destination string, build func(string) (Manifest, error)) (Manifest, error) {
	dest, e := filepath.Abs(destination)
	if e != nil || destination == "" {
		return Manifest{}, ErrInvalid
	}
	parent, e := privatePath(filepath.Dir(dest), true)
	if e != nil {
		return Manifest{}, e
	}
	if _, e = os.Lstat(dest); !os.IsNotExist(e) {
		return Manifest{}, ErrInvalid
	}
	temp, e := os.MkdirTemp(parent, ".conflux-backup-")
	if e != nil {
		return Manifest{}, ErrIO
	}
	defer os.RemoveAll(temp)
	m, e := build(temp)
	if e != nil {
		return Manifest{}, e
	}
	if ctx.Err() != nil {
		return Manifest{}, ctx.Err()
	}
	if e = syncPath(temp); e != nil {
		return Manifest{}, e
	}
	if e = unix.Renameat2(unix.AT_FDCWD, temp, unix.AT_FDCWD, dest, unix.RENAME_NOREPLACE); e != nil {
		return Manifest{}, ErrIO
	}
	return m, syncPath(parent)
}
func finish(ctx context.Context, root, keySource, kind string) (Manifest, error) {
	_, refs, e := standalone(ctx, root)
	if e != nil {
		return Manifest{}, e
	}
	dbFile, e := digest(ctx, root, Database)
	if e != nil {
		return Manifest{}, e
	}
	m := Manifest{Format: 1, Kind: kind, Schema: schema.Current, CreatedAt: time.Now().UTC(), Files: []File{dbFile}}
	if kind == "recovery" {
		keys, e := loadKeys(ctx, root, keySource, refs)
		if e != nil {
			return Manifest{}, e
		}
		m.Files = append(m.Files, keys...)
	}
	raw, e := json.MarshalIndent(m, "", "  ")
	if e != nil {
		return Manifest{}, ErrIO
	}
	if e = writePrivate(filepath.Join(root, manifestName), bytesReader(raw)); e != nil {
		return Manifest{}, e
	}
	return Verify(ctx, root)
}

// Backup captures committed WAL data without copying the live DB file directly.
func Backup(ctx context.Context, source, keySource, destination, kind string) (Manifest, error) {
	if kind != "database" && kind != "recovery" {
		return Manifest{}, ErrInvalid
	}
	return publish(ctx, destination, func(root string) (Manifest, error) {
		if e := snapshot(ctx, source, filepath.Join(root, Database)); e != nil {
			return Manifest{}, e
		}
		return finish(ctx, root, keySource, kind)
	})
}
func readManifest(root string) (Manifest, error) {
	var m Manifest
	p, e := privatePath(filepath.Join(root, manifestName), false)
	if e != nil {
		return m, e
	}
	f, e := os.Open(p)
	if e != nil {
		return m, ErrIO
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || i.Size() > maxManifest {
		return m, ErrInvalid
	}
	d := json.NewDecoder(io.LimitReader(f, maxManifest))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || m.Format != 1 || m.Schema != schema.Current || m.CreatedAt.IsZero() || (m.Kind != "database" && m.Kind != "recovery") || len(m.Files) < 1 || len(m.Files) > 1025 {
		return Manifest{}, ErrInvalid
	}
	return m, nil
}
func exactEntries(dir string, names map[string]bool) error {
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != len(names) {
		return ErrInvalid
	}
	for _, entry := range entries {
		if !names[entry.Name()] {
			return ErrInvalid
		}
	}
	return nil
}

// Verify requires a standalone, exact allowlisted bundle. Hashes detect
// accidental damage, not malicious replacement by someone with bundle access.
func Verify(ctx context.Context, source string) (Manifest, error) {
	root, e := privatePath(source, true)
	if e != nil {
		return Manifest{}, e
	}
	m, e := readManifest(root)
	if e != nil {
		return Manifest{}, e
	}
	names := map[string]bool{Database: true, manifestName: true}
	if m.Kind == "recovery" {
		names[KeyDirectory] = true
	}
	if e = exactEntries(root, names); e != nil {
		return Manifest{}, e
	}
	// Check database hash before opening SQLite.
	if m.Files[0].Path != Database {
		return Manifest{}, ErrInvalid
	}
	actual, e := digest(ctx, root, Database)
	if e != nil || actual != m.Files[0] {
		return Manifest{}, ErrInvalid
	}
	_, refs, e := standalone(ctx, root)
	if e != nil {
		return Manifest{}, e
	}
	if m.Kind == "database" {
		if len(m.Files) != 1 {
			return Manifest{}, ErrInvalid
		}
		return m, nil
	}
	if len(m.Files) != len(refs)+1 {
		return Manifest{}, ErrInvalid
	}
	dir, e := privatePath(filepath.Join(root, KeyDirectory), true)
	if e != nil {
		return Manifest{}, e
	}
	keys := map[string]bool{}
	for _, ref := range refs {
		keys[keyName(ref.version)] = true
	}
	if e = exactEntries(dir, keys); e != nil {
		return Manifest{}, e
	}
	ring := vault.NewKeyring(dir)
	for i, ref := range refs {
		if ctx.Err() != nil {
			return Manifest{}, ctx.Err()
		}
		name := KeyDirectory + "/" + keyName(ref.version)
		if m.Files[i+1].Path != name {
			return Manifest{}, ErrInvalid
		}
		file, e := digest(ctx, root, name)
		if e != nil || file != m.Files[i+1] {
			return Manifest{}, ErrInvalid
		}
		b, e := ring.Load(ref.version, ref.fingerprint)
		clear(b)
		if e != nil {
			return Manifest{}, ErrKeys
		}
	}
	return m, nil
}

// Restore stages a new verified recovery directory; it cannot overwrite an
// existing destination, start Core, modify source data or replace live state.
func Restore(ctx context.Context, source, externalKeys, destination string) (Manifest, error) {
	m, e := Verify(ctx, source)
	if e != nil {
		return Manifest{}, e
	}
	root, e := privatePath(source, true)
	if e != nil {
		return Manifest{}, e
	}
	if m.Kind == "recovery" {
		externalKeys = filepath.Join(root, KeyDirectory)
	}
	return publish(ctx, destination, func(temp string) (Manifest, error) {
		f, e := os.Open(filepath.Join(root, Database))
		if e != nil {
			return Manifest{}, ErrIO
		}
		defer f.Close()
		if e = writePrivate(filepath.Join(temp, Database), &contextReader{ctx: ctx, r: f}); e != nil {
			return Manifest{}, e
		}
		actual, e := digest(ctx, temp, Database)
		if e != nil || actual != m.Files[0] {
			return Manifest{}, ErrInvalid
		}
		return finish(ctx, temp, externalKeys, "recovery")
	})
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}
