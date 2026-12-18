// Package storage provides root-scoped file access for trusted
// runtime adapters. It is not a user authentication or service admission API.
package storage

import (
	"context"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

var (
	ErrBusy        = errors.New("storage reader limit reached")
	ErrDenied      = errors.New("storage access denied")
	ErrInvalidPath = errors.New("invalid storage object path")
	ErrNotFound    = errors.New("storage object not found")
	ErrUnavailable = errors.New("storage unavailable")
	ErrUnsupported = errors.New("secure storage unsupported")
	ErrConflict = errors.New("storage object conflict")
	ErrLimit = errors.New("storage operation limit exceeded")
	ErrPublicationUncertain = errors.New("storage publication requires reconciliation")
)

type Metadata struct {
	Size     int64
	Modified time.Time
	// Version is an opaque weak representation identity, not a content digest.
	Version string
}

type Object interface {
	io.Reader
	io.ReaderAt
	io.Seeker
	io.Closer
	Metadata() Metadata
}

type Capabilities struct {
	Read  bool `json:"read"`
	Seek  bool `json:"seek"`
	Write bool `json:"write"`
}

// Root is bound to a validated definition and an operator-approved physical
// root. No OS access occurs during construction. No write API is implemented.
type Root struct{ definition connectivity.Storage }

// New requires an exact deployment-approved root, not merely a value supplied
// by the resource registry. Additional protected roots must include any custom
// state, database, Vault, updater and release directories.
func New(def connectivity.Storage, approved, additionalProtected []string) (*Root, error) {
	if !def.Valid() || connectivity.ReservedFilePath(def.Root) {
		return nil, ErrDenied
	}
	allowed := false
	for _, root := range approved {
		if root == def.Root {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, ErrDenied
	}
	protected := []string{"/etc", "/proc", "/sys", "/dev", "/run", "/root", "/home", "/var/lib/conflux", "/var/lib/conflux-updater", "/var/lib/private", "/var/cache/conflux", "/opt/conflux", "/var/log", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot"}
	protected = append(protected, additionalProtected...)
	for _, other := range protected {
		if !strings.HasPrefix(other, "/") || path.Clean(other) != other || overlaps(def.Root, other) {
			return nil, ErrDenied
		}
	}
	return &Root{definition: def}, nil
}

func overlaps(a, b string) bool {
	return a == "/" || b == "/" || a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (r *Root) Capabilities() Capabilities { return Capabilities{Read: true, Seek: true} }

// Open returns an owned read-only descriptor to a regular file. The caller
// must close it. Paths are canonical relative names; no path is cleaned or
// decoded on behalf of a caller. Context is checked before and after opening;
// a stalled kernel filesystem operation itself cannot be interrupted here.
func (r *Root) Open(ctx context.Context, name string) (Object, error) {
	if r == nil || !r.definition.Valid() {
		return nil, ErrDenied
	}
	if !connectivity.ValidObjectPath(name) {
		return nil, ErrInvalidPath
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	obj, err := openObject(r.definition, name)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		obj.Close()
		return nil, err
	}
	return obj, nil
}

// Check reports root or mount availability without listing content.
func (r *Root) Check(ctx context.Context) error {
	if r == nil || !r.definition.Valid() {
		return ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkStorageRoot(r.definition); err != nil {
		return err
	}
	return ctx.Err()
}

// Status is safe management metadata, never a path or raw operating error.
type Status struct {
	Revision            int64        `json:"revision"`
	Backend             string       `json:"backend"`
	Available           bool         `json:"available"`
	Code                string       `json:"code"`
	Capabilities        Capabilities `json:"capabilities"`
	ActiveReaders       int          `json:"active_readers"`
	ReaderLimit         int          `json:"reader_limit"`
	GlobalActiveReaders int          `json:"global_active_readers"`
	GlobalReaderLimit   int          `json:"global_reader_limit"`
}
