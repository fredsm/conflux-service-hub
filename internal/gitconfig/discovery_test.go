package gitconfig

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestDiscoverPinnedGitObjects(t *testing.T) {
	const commit = "1111111111111111111111111111111111111111"
	const root = "2222222222222222222222222222222222222222"
	const folder = "3333333333333333333333333333333333333333"
	const tag = "4444444444444444444444444444444444444444"
	body := []byte(`{"api_version":"conflux/blueprint/v1alpha1","id":"demo","name":"Demo","services":[{"definition":{"apiVersion":"conflux/v1alpha1","id":"hello","name":"Hello","type":"direct-handler","runtime":"embedded","enabled":true,"settings":{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}}}]}`)
	sha := BlobSHA(body)
	responses := map[string]any{
		"ref/heads/main":    map[string]any{"ref": "refs/heads/main", "object": object{Type: "commit", SHA: commit}},
		"ref/tags/v1":       map[string]any{"ref": "refs/tags/v1", "object": object{Type: "tag", SHA: tag}},
		"tags/" + tag:       map[string]any{"sha": tag, "object": object{Type: "commit", SHA: commit}},
		"commits/" + commit: map[string]any{"sha": commit, "tree": object{SHA: root}},
		"trees/" + root:     tree{SHA: root, Entries: []entry{{Path: "blueprints", Mode: "040000", Type: "tree", SHA: folder}}},
		"trees/" + folder:   tree{SHA: folder, Entries: []entry{{Path: "demo.json", Mode: "100644", Type: "blob", SHA: sha, Size: int64(len(body))}}},
		"blobs/" + sha:      map[string]any{"sha": sha, "size": len(body), "encoding": "base64", "content": base64.StdEncoding.EncodeToString(body)},
	}
	fetch := func(_ context.Context, path string) ([]byte, error) {
		v, ok := responses[path]
		if !ok {
			t.Fatalf("unexpected request %s", path)
		}
		return json.Marshal(v)
	}
	r := Repository{ID: "source", Name: "Source", Provider: "github", Repository: "owner/repo", RefKind: "branch", Ref: "main", Path: "blueprints", Enabled: true}
	p, e := Discover(context.Background(), r, 1, fetch)
	if e != nil || len(p.Files) != 1 || p.Commit != commit || p.Files[0].Path != "blueprints/demo.json" {
		t.Fatal(p, e)
	}
	q, e := Discover(context.Background(), r, 1, fetch)
	if e != nil || q.ID != p.ID {
		t.Fatal("unstable snapshot", e)
	}
	r.RefKind = "tag"
	r.Ref = "v1"
	if q, e = Discover(context.Background(), r, 2, fetch); e != nil || q.Commit != commit {
		t.Fatal(q, e)
	}
	r.RefKind = "commit"
	r.Ref = commit
	if q, e = Discover(context.Background(), r, 3, fetch); e != nil || q.Commit != commit {
		t.Fatal(q, e)
	}
	responses["trees/"+folder] = tree{SHA: folder, Truncated: true, Entries: []entry{}}
	if _, e = Discover(context.Background(), r, 3, fetch); e == nil {
		t.Fatal("truncated tree accepted")
	}
	responses["trees/"+folder] = tree{SHA: folder, Entries: []entry{{Path: "demo.json", Mode: "120000", Type: "blob", SHA: sha, Size: int64(len(body))}}}
	if _, e = Discover(context.Background(), r, 3, fetch); e == nil {
		t.Fatal("symlink accepted")
	}
	responses["trees/"+folder] = tree{SHA: folder, Entries: []entry{{Path: "demo.json", Mode: "100644", Type: "blob", SHA: sha, Size: int64(len(body))}}}
	responses["blobs/"+sha] = map[string]any{"sha": sha, "size": len(body), "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", len(body))))}
	if _, e = Discover(context.Background(), r, 3, fetch); e == nil {
		t.Fatal("tampered object accepted")
	}
	for _, ref := range []string{"../main", "main//extra", "main?x", "https://elsewhere", "main.lock"} {
		r.RefKind = "branch"
		r.Ref = ref
		if r.Validate() == nil {
			t.Fatal("invalid ref", ref)
		}
	}
}
