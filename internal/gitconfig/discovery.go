package gitconfig

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
)

// Fetch accepts only a generated Git data API path, after the repository
// prefix. The caller rechecks credentials and authorization on every fetch.
type Fetch func(context.Context, string) ([]byte, error)

type object struct {
	Type string `json:"type"`
	SHA  string `json:"sha"`
}
type entry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}
type tree struct {
	SHA       string  `json:"sha"`
	Truncated bool    `json:"truncated"`
	Entries   []entry `json:"tree"`
}

func Discover(ctx context.Context, r Repository, rev uint64, fetch Fetch) (Snapshot, error) {
	var s Snapshot
	if r.Validate() != nil || !r.Enabled || rev == 0 || rev > MaxRevisions || fetch == nil {
		return s, ErrInvalid
	}
	requests := 0
	get := func(path string, out any) error {
		requests++
		if requests > MaxRequests {
			return ErrLimit
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		raw, e := fetch(ctx, path)
		if e != nil {
			return e
		}
		if len(raw) > MaxMetadataBytes || json.Unmarshal(raw, out) != nil {
			return ErrProvider
		}
		return nil
	}
	commit := r.Ref
	if r.RefKind != "commit" {
		prefix := "heads/"
		if r.RefKind == "tag" {
			prefix = "tags/"
		}
		var ref struct {
			Ref    string `json:"ref"`
			Object object `json:"object"`
		}
		if e := get("ref/"+prefix+r.Ref, &ref); e != nil {
			return s, e
		}
		if ref.Ref != "refs/"+prefix+r.Ref || !ValidSHA(ref.Object.SHA) {
			return s, ErrProvider
		}
		obj := ref.Object
		if r.RefKind == "branch" && obj.Type != "commit" {
			return s, ErrProvider
		}
		for i := 0; obj.Type == "tag" && i < 4; i++ {
			var tag struct {
				SHA    string `json:"sha"`
				Object object `json:"object"`
			}
			if e := get("tags/"+obj.SHA, &tag); e != nil {
				return s, e
			}
			if tag.SHA != obj.SHA || !ValidSHA(tag.Object.SHA) {
				return s, ErrProvider
			}
			obj = tag.Object
		}
		if obj.Type != "commit" {
			return s, ErrProvider
		}
		commit = obj.SHA
	}
	var co struct {
		SHA  string `json:"sha"`
		Tree object `json:"tree"`
	}
	if e := get("commits/"+commit, &co); e != nil {
		return s, e
	}
	if co.SHA != commit || !ValidSHA(co.Tree.SHA) {
		return s, ErrProvider
	}
	s = Snapshot{RepositoryID: r.ID, RepositoryRevision: rev, Commit: commit, Tree: co.Tree.SHA, Files: []File{}}
	treeCount, entryCount, total := 0, 0, 0
	readTree := func(sha string) (tree, error) {
		var t tree
		treeCount++
		if treeCount > MaxTrees {
			return t, ErrLimit
		}
		if !ValidSHA(sha) {
			return t, ErrProvider
		}
		if e := get("trees/"+sha, &t); e != nil {
			return t, e
		}
		if t.SHA != sha || t.Truncated || t.Entries == nil {
			return t, ErrProvider
		}
		entryCount += len(t.Entries)
		if entryCount > MaxEntries {
			return t, ErrLimit
		}
		seen := map[string]bool{}
		for _, v := range t.Entries {
			if v.Path == "" || strings.ContainsAny(v.Path, "/\\") || seen[v.Path] || !ValidSHA(v.SHA) {
				return t, ErrProvider
			}
			seen[v.Path] = true
		}
		return t, nil
	}
	root := co.Tree.SHA
	prefix := ""
	if r.Path != "." {
		for _, part := range strings.Split(r.Path, "/") {
			t, e := readTree(root)
			if e != nil {
				return s, e
			}
			found := false
			for _, v := range t.Entries {
				if v.Path == part && v.Type == "tree" && v.Mode == "040000" {
					root = v.SHA
					found = true
					break
				}
			}
			if !found {
				return s, ErrInvalid
			}
		}
		prefix = r.Path + "/"
	}
	var walk func(string, string, int) error
	walk = func(sha, base string, depth int) error {
		if depth > MaxDepth {
			return ErrLimit
		}
		t, e := readTree(sha)
		if e != nil {
			return e
		}
		for _, v := range t.Entries {
			path := base + v.Path
			if v.Type == "tree" {
				if v.Mode != "040000" || !validPath(path) {
					return ErrProvider
				}
				if e = walk(v.SHA, path+"/", depth+1); e != nil {
					return e
				}
				continue
			}
			if !strings.HasSuffix(v.Path, ".json") {
				continue
			}
			if v.Type != "blob" || v.Mode != "100644" || !validPath(path) || v.Size < 1 || v.Size > blueprint.MaxBytes {
				return ErrInvalid
			}
			if len(s.Files) >= MaxFiles || int64(total)+v.Size > MaxSourceBytes {
				return ErrLimit
			}
			var blob struct {
				SHA      string `json:"sha"`
				Size     int64  `json:"size"`
				Encoding string `json:"encoding"`
				Content  string `json:"content"`
			}
			if e = get("blobs/"+v.SHA, &blob); e != nil {
				return e
			}
			if blob.SHA != v.SHA || blob.Size != v.Size || blob.Encoding != "base64" || len(blob.Content) > blueprint.MaxBytes*2 {
				return ErrProvider
			}
			raw, e := base64.StdEncoding.DecodeString(blob.Content)
			if e != nil || int64(len(raw)) != v.Size {
				return ErrProvider
			}
			f, e := NewFile(path, v.SHA, raw)
			if e != nil {
				return e
			}
			s.Files = append(s.Files, f)
			total += len(raw)
		}
		return nil
	}
	if e := walk(root, prefix, 0); e != nil {
		return Snapshot{}, e
	}
	if e := s.Seal(); e != nil {
		return Snapshot{}, e
	}
	return s, nil
}
