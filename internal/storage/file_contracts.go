package storage

import (
	"context"
	"io"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

// FileOperation describes an operation within a virtual share, never an
// absolute host path. Cross-object operations require separate authorization
// for the source and destination. No interface is implemented in 8A–8C.
type FileOperation struct {
	Operation string
	Name string
	Destination string
}

func (o FileOperation) Valid(writable bool) bool {
	if !connectivity.ValidFileOperations([]string{o.Operation}, writable) ||
		!connectivity.ValidFileRelativePath(o.Name) ||
		(o.Name == "" && o.Operation != connectivity.FileList && o.Operation != connectivity.FileStat) {
		return false
	}
	if o.Operation == connectivity.FileRename || o.Operation == connectivity.FileCopy {
		return o.Destination != "" && o.Destination != o.Name && connectivity.ValidFileRelativePath(o.Destination)
	}
	return o.Destination == ""
}

// FileAuthorizer is an operation guard that future scopes must call before
// acquisition and mutation/publication. Only trusted runtime code may
// construct it from live admission; nil must never grant access.
type FileAuthorizer func(context.Context, FileOperation) error

// DirectoryEntry contains only share-relative metadata, no OS path,
// credentials, mode or ownership attributes.
type DirectoryEntry struct {
	Name string
	Directory bool
	Metadata Metadata
}

// DirectoryPage uses bounded pagination; cursors are scoped and opaque.
type DirectoryPage struct {
	Entries []DirectoryEntry
	NextCursor string
}

// AtomicWriteOptions bind expectations to a staging transaction. Publication
// must recheck authorization, mount identity, size and destination version.
// ExpectedVersion is opaque; empty denotes an absent destination.
type AtomicWriteOptions struct {
	ExpectedBytes int64
	ExpectedVersion string
	Overwrite bool
}

// AtomicWriter owns private stage data. Close aborts an uncommitted writer;
// Commit publishes only complete verified data. Implementations must release
// resources on every error and report ambiguous commits for reconciliation.
type AtomicWriter interface {
	io.Writer
	io.Closer
	Commit(context.Context) (Metadata, error)
}

// FileScope is the intended shared adapter boundary. All names are canonical
// share-relative names. Implementations must use descriptor-relative access,
// live guards, independent resource limits and a quota reservation before
// any write. The current read-only Service exposes no FileScope factory.
type FileScope interface {
	Open(context.Context, string) (Object, error)
	StatEntry(context.Context, string) (DirectoryEntry, error)
	List(context.Context, string, string, int) (DirectoryPage, error)
	BeginWrite(context.Context, string, AtomicWriteOptions) (AtomicWriter, error)
	Mutate(context.Context, FileOperation) error
}
