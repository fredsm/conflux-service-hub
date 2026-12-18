package connectivity

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	FileList = "list"
	FileStat = "stat"
	FileRead = "read"
	FileCreate = "create"
	FileOverwrite = "overwrite"
	FileMkdir = "mkdir"
	FileRename = "rename"
	FileCopy = "copy"
	FileDelete = "delete"
	FileRmdir = "rmdir"
	FileStagingName = ".conflux-staging"
)

// ReservedFilePath fences the internal staging namespace in both file
// service and CDN paths, including explicit deployment roots.
func ReservedFilePath(name string) bool {
	for _, part := range strings.Split(name, "/") {
		if strings.EqualFold(part, FileStagingName) { return true }
	}
	return false
}

// ValidFileRelativePath accepts UTF-8 filesystem names, including interior
// spaces. Names are exact bytes, never URL-decoded, cleaned or normalized.
// Protocol adapters must decode exactly once before calling this layer.
func ValidFileRelativePath(name string) bool {
	if name == "" { return true }
	if len(name) > 1024 || !utf8.ValidString(name) || ReservedFilePath(name) {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if len(part) == 0 || len(part) > 255 || part == "." || part == ".." ||
			strings.TrimSpace(part) != part || strings.HasSuffix(part, ".") ||
			strings.ContainsAny(part, "\\%:?#*\"<>|") {
			return false
		}
		for _, r := range part {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || (unicode.IsSpace(r) && r != ' ') { return false }
		}
	}
	return true
}

func FileMutation(op string) bool {
	switch op {
	case FileCreate, FileOverwrite, FileMkdir, FileRename, FileCopy, FileDelete, FileRmdir:
		return true
	}
	return false
}

func ValidFileOperations(ops []string, writable bool) bool {
	if len(ops) == 0 || len(ops) > 10 {
		return false
	}
	seen := map[string]bool{}
	for _, op := range ops {
		if seen[op] || (op != FileList && op != FileStat && op != FileRead && (!writable || !FileMutation(op))) {
			return false
		}
		seen[op] = true
	}
	return true
}

// FileQuota describes logical limits, not a reservation or OS quota.
// Writable shares require explicit limits; alias and physical free-space
// enforcement occur in the transfer manager, not in metadata validation.
type FileQuota struct {
	MaxBytes int64 `json:"max_bytes"`
	MaxFiles int64 `json:"max_files"`
	MaxPendingBytes int64 `json:"max_pending_bytes"`
	MaxClientBytes int64 `json:"max_client_bytes,omitempty"`
}

func (q FileQuota) valid(writable bool) bool {
	if !writable {
		return q == (FileQuota{})
	}
	return q.MaxBytes > 0 && q.MaxBytes <= 1<<50 &&
		q.MaxFiles > 0 && q.MaxFiles <= 100000000 &&
		q.MaxPendingBytes > 0 && q.MaxPendingBytes <= q.MaxBytes &&
		q.MaxClientBytes >= 0 && q.MaxClientBytes <= q.MaxBytes
}

// FileGrant is configuration for one existing client identity, relative
// to a share root. Explicit deny takes precedence over allow.
type FileGrant struct {
	ClientID string `json:"client_id"`
	Prefix string `json:"prefix,omitempty"`
	Effect string `json:"effect"`
	Operations []string `json:"operations"`
}

// FileShare is revisioned metadata; it never confers filesystem access.
type FileShare struct {
	StorageID string `json:"storage_id"`
	Prefix string `json:"prefix,omitempty"`
	Writable bool `json:"writable,omitempty"`
	Quota FileQuota `json:"quota"`
	Grants []FileGrant `json:"grants,omitempty"`
}

func (s FileShare) Valid() bool {
	if !ValidID(s.StorageID) || !ValidFileRelativePath(s.Prefix) || !s.Quota.valid(s.Writable) || len(s.Grants) > 128 {
		return false
	}
	seen := map[string]bool{}
	for _, g := range s.Grants {
		if !ValidID(g.ClientID) || !ValidFileRelativePath(g.Prefix) || (g.Effect != "allow" && g.Effect != "deny") ||
			!ValidFileOperations(g.Operations, s.Writable || g.Effect == "deny") {
			return false
		}
		for _, op := range g.Operations {
			key := g.ClientID + "\x00" + g.Prefix + "\x00" + g.Effect + "\x00" + op
			if seen[key] { return false }
			seen[key] = true
		}
	}
	return true
}

func within(prefix, name string) bool {
	return prefix == "" || name == prefix || strings.HasPrefix(name, prefix+"/")
}

// Allows is only a grant-metadata decision, not authentication or admission.
// Runtime callers must independently validate the principal, credential,
// Flux and storage revisions, protocol, both paths for moves/copies, OS
// permissions, mount identity, quotas and the live operation lease.
func (s FileShare) Allows(clientID, name, op string) bool {
	if !s.Valid() || !ValidID(clientID) || !ValidFileRelativePath(name) ||
		!ValidFileOperations([]string{op}, s.Writable) ||
		(name == "" && op != FileList && op != FileStat) {
		return false
	}
	allowed := false
	for _, g := range s.Grants {
		if g.ClientID != clientID || !within(g.Prefix, name) {
			continue
		}
		for _, candidate := range g.Operations {
			if candidate == op {
				if g.Effect == "deny" { return false }
				allowed = true
			}
		}
	}
	return allowed
}

// Lexically overlapping writable shares could evade independent quotas.
// A single share can be used by multiple protocol Fluxes instead.
// Physical aliases (e.g. bind mounts) require runtime identity checks.
func validateFileShares(defs []Definition, byID map[string]Definition) error {
	var roots []string
	for _, d := range defs {
		s := d.FileShare
		if s == nil { continue }
		storage := byID[s.StorageID].Storage
		if storage == nil || (s.Writable && !storage.Writable) {
			return ErrReference
		}
		if !s.Writable { continue }
		root := path.Join(storage.Root, s.Prefix)
		for _, other := range roots {
			if within(other, root) || within(root, other) {
				return ErrConflict
			}
		}
		roots = append(roots, root)
	}
	return nil
}

// Decode exact fields, rejecting duplicates, unknown keys and nulls even
// inside nested share grants and quotas. The enclosing registry still
// validates the complete union and graph before persistence.
func decodeFileFields(data []byte, fields map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') { return ErrInvalid }
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		k, ok := t.(string)
		if err != nil || !ok || seen[k] || fields[k] == nil { return ErrInvalid }
		seen[k] = true
		var raw json.RawMessage
		if dec.Decode(&raw) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, fields[k]) != nil {
			return ErrInvalid
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') { return ErrInvalid }
	if dec.Decode(new(any)) != io.EOF { return ErrInvalid }
	return nil
}

func (s *FileShare) UnmarshalJSON(data []byte) error {
	*s = FileShare{}
	return decodeFileFields(data, map[string]any{
		"storage_id": &s.StorageID, "prefix": &s.Prefix, "writable": &s.Writable,
		"quota": &s.Quota, "grants": &s.Grants,
	})
}

func (q *FileQuota) UnmarshalJSON(data []byte) error {
	*q = FileQuota{}
	return decodeFileFields(data, map[string]any{
		"max_bytes": &q.MaxBytes, "max_files": &q.MaxFiles,
		"max_pending_bytes": &q.MaxPendingBytes, "max_client_bytes": &q.MaxClientBytes,
	})
}

func (g *FileGrant) UnmarshalJSON(data []byte) error {
	*g = FileGrant{}
	return decodeFileFields(data, map[string]any{
		"client_id": &g.ClientID, "prefix": &g.Prefix, "effect": &g.Effect, "operations": &g.Operations,
	})
}
