// Package gitconfig implements read-only Git configuration discovery. It has
// no working tree, shell, hook, executable or arbitrary remote URL support.
package gitconfig

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/software"
)

var ErrInvalid = errors.New("invalid Git configuration")
var ErrProvider = errors.New("Git provider unavailable")
var ErrLimit = errors.New("Git discovery limit exceeded")
var ErrBusy = errors.New("Git refresh busy")

const MaxRepositories = 64
const MaxRevisions = 128
const MaxSnapshots = 64
const MaxFiles = 32
const MaxSourceBytes = 1 << 20
const MaxSnapshotBytes = 2 << 20
const MaxTrees = 32
const MaxEntries = 4096
const MaxRequests = 72
const MaxDepth = 8
const MaxMetadataBytes = 2 << 20

var shaPattern = regexp.MustCompile("^[0-9a-f]{40}$")
var segmentPattern = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")

func ValidSHA(s string) bool { return shaPattern.MatchString(s) }
func validSegment(s string) bool {
	return segmentPattern.MatchString(s) && !strings.Contains(s, "..") && !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, ".lock")
}
func validPath(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) > MaxDepth+1 {
		return false
	}
	for _, p := range parts {
		if !validSegment(p) {
			return false
		}
	}
	return true
}
func validRef(s string) bool {
	if len(s) > 128 || s == "" || strings.HasPrefix(s, "-") {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if !validSegment(p) {
			return false
		}
	}
	return true
}

type Repository struct {
	ID         string                  `json:"id"`
	Name       string                  `json:"name"`
	Provider   string                  `json:"provider"`
	Repository string                  `json:"repository"`
	RefKind    string                  `json:"ref_kind"`
	Ref        string                  `json:"ref"`
	Path       string                  `json:"path"`
	Enabled    bool                    `json:"enabled"`
	Credential *software.CredentialPin `json:"credential,omitempty"`
}

func (r Repository) Validate() error {
	reg := software.Registry{ID: r.ID, Name: r.Name, Provider: software.GitHub, Repository: r.Repository, Enabled: r.Enabled, Credential: r.Credential}
	if r.Provider != "github" || reg.Validate() != nil || !utf8.ValidString(r.Name) || strings.IndexFunc(r.Name, unicode.IsControl) >= 0 || r.Path != "." && !validPath(r.Path) {
		return ErrInvalid
	}
	switch r.RefKind {
	case "branch", "tag":
		if !validRef(r.Ref) {
			return ErrInvalid
		}
	case "commit":
		if !ValidSHA(r.Ref) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

type File struct {
	Path        string `json:"path"`
	BlobSHA     string `json:"blob_sha"`
	SHA256      string `json:"sha256"`
	BlueprintID string `json:"blueprint_id"`
	Content     []byte `json:"content"` // exact source bytes, base64 in JSON
}

func BlobSHA(raw []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(raw))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
func NewFile(path, sha string, raw []byte) (File, error) {
	var f File
	if !validPath(path) || !strings.HasSuffix(path, ".json") || !ValidSHA(sha) || len(raw) == 0 || len(raw) > blueprint.MaxBytes || BlobSHA(raw) != sha {
		return f, ErrInvalid
	}
	var d blueprint.Definition
	if json.Unmarshal(raw, &d) != nil {
		return f, ErrInvalid
	}
	sum := sha256.Sum256(raw)
	return File{Path: path, BlobSHA: sha, SHA256: hex.EncodeToString(sum[:]), BlueprintID: d.ID, Content: append([]byte(nil), raw...)}, nil
}

func (f File) Definition() (blueprint.Definition, error) {
	var d blueprint.Definition
	canonical, e := NewFile(f.Path, f.BlobSHA, f.Content)
	if e != nil || canonical.SHA256 != f.SHA256 || canonical.BlueprintID != f.BlueprintID {
		return d, ErrInvalid
	}
	if json.Unmarshal(f.Content, &d) != nil {
		return d, ErrInvalid
	}
	return d, nil
}

type Snapshot struct {
	ID                 string `json:"id"`
	RepositoryID       string `json:"repository_id"`
	RepositoryRevision uint64 `json:"repository_revision"`
	Commit             string `json:"commit"`
	Tree               string `json:"tree"`
	Files              []File `json:"files"`
}

func (s *Snapshot) Seal() error {
	s.ID = ""
	if !software.ValidID(s.RepositoryID) || s.RepositoryRevision == 0 || s.RepositoryRevision > MaxRevisions || !ValidSHA(s.Commit) || !ValidSHA(s.Tree) || len(s.Files) > MaxFiles {
		return ErrInvalid
	}
	sort.Slice(s.Files, func(i, j int) bool { return s.Files[i].Path < s.Files[j].Path })
	paths := map[string]bool{}
	ids := map[string]bool{}
	size := 0
	for _, f := range s.Files {
		if _, e := f.Definition(); e != nil || paths[f.Path] || ids[f.BlueprintID] {
			return ErrInvalid
		}
		paths[f.Path] = true
		ids[f.BlueprintID] = true
		size += len(f.Content)
		if size > MaxSourceBytes {
			return ErrLimit
		}
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > MaxSnapshotBytes-128 {
		return ErrLimit
	}
	sum := sha256.Sum256(raw)
	s.ID = hex.EncodeToString(sum[:])
	return nil
}
