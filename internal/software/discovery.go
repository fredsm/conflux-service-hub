package software

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrProvider  = errors.New("software release provider failed")
	ErrLimit     = errors.New("software discovery limit")
	ErrNoRelease = errors.New("no matching software release")
	ErrBusy      = errors.New("software discovery busy or rate limited")
)

const MaxMetadataBytes = 2 << 20
const MaxAssets = 64
const MaxCandidates = 90
const MaxObservations = 256
const MaxBatchAssets = 512
const MaxAssetSize int64 = 1 << 40

var assetIdentifier = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$")
var nameToken = regexp.MustCompile("[^a-z0-9]+")

// AssetCandidate is an untrusted descriptor. ClaimedSHA256 is never evidence
// that bytes have been downloaded or verified. GitHub identities are numeric;
// the future acquisition adapter derives its request from that identity.
type AssetCandidate struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Platform      Platform `json:"platform"`
	Size          int64    `json:"size"`
	URL           string   `json:"url,omitempty"`
	ClaimedSHA256 string   `json:"claimed_sha256,omitempty"`
}
type Candidate struct {
	SourceID    string           `json:"source_id"`
	Version     string           `json:"version"`
	PublishedAt int64            `json:"published_at"`
	Prerelease  bool             `json:"prerelease"`
	Assets      []AssetCandidate `json:"assets"`
}
type Discovery struct {
	Candidates []Candidate `json:"candidates"`
	Truncated  bool        `json:"truncated"`
}
type Observation struct {
	Release  Release   `json:"release"`
	Metadata Candidate `json:"metadata"`
}
type Result struct {
	Items     []Observation `json:"items"`
	Selected  string        `json:"selected_release_id,omitempty"`
	Truncated bool          `json:"truncated"`
}

func validVersion(v string) bool {
	return validText(v, 128) && v != "." && v != ".." && !strings.ContainsAny(v, "/\\?#%")
}
func sameOrigin(a, b string) bool {
	x, e := url.Parse(a)
	if e != nil {
		return false
	}
	y, e := url.Parse(b)
	return e == nil && x.Scheme == "https" && y.Scheme == "https" && strings.EqualFold(x.Hostname(), y.Hostname()) && port443(x) && port443(y)
}
func port443(u *url.URL) bool { return u.Port() == "" || u.Port() == "443" }
func ValidSource(r Registry, c Candidate) bool {
	if !assetIdentifier.MatchString(c.SourceID) || !validVersion(c.Version) || c.PublishedAt < 0 || c.PublishedAt > 253402300799 || len(c.Assets) == 0 || len(c.Assets) > MaxAssets {
		return false
	}
	ids, names := map[string]bool{}, map[string]bool{}
	if r.Provider == GitHub {
		if n, e := strconv.ParseInt(c.SourceID, 10, 64); e != nil || n <= 0 {
			return false
		}
	}
	for _, a := range c.Assets {
		if !assetIdentifier.MatchString(a.ID) || !assetIdentifier.MatchString(a.Name) || a.Size < 0 || a.Size > MaxAssetSize || (!a.Platform.Valid() && (a.Platform.OS != "" || a.Platform.Arch != "")) || (a.ClaimedSHA256 != "" && !ValidDigest(a.ClaimedSHA256)) || ids[a.ID] || names[a.Name] {
			return false
		}
		ids[a.ID] = true
		names[a.Name] = true
		switch r.Provider {
		case GitHub:
			n, e := strconv.ParseInt(a.ID, 10, 64)
			if e != nil || n <= 0 || a.URL != "" || a.Size <= 0 {
				return false
			}
		case Manifest:
			if !validEndpoint(a.URL) || !sameOrigin(r.Endpoint, a.URL) {
				return false
			}
		case HTTPS:
			if a.URL != r.Endpoint || !validEndpoint(a.URL) || len(c.Assets) != 1 {
				return false
			}
		case Manual:
			if a.URL != "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// CompatibleAssets returns only explicitly matched platform descriptors.
// An ambiguous or unknown platform never becomes an automatic candidate.
func CompatibleAssets(c Candidate, p Platform) []AssetCandidate {
	out := []AssetCandidate{}
	if !p.Valid() {
		return out
	}
	for _, a := range c.Assets {
		if a.Platform == p {
			out = append(out, a)
		}
	}
	return out
}
func Matches(d Definition, c Candidate) bool {
	switch d.Channel {
	case Stable:
		return !c.Prerelease
	case Prerelease:
		return c.Prerelease
	case Exact:
		return d.Version == c.Version
	}
	return false
}

// Normalize validates all candidates, rejects repeated source identities,
// filters the requested channel, and orders by publication time (not tag text).
func Normalize(r Registry, d Definition, in Discovery) (Discovery, error) {
	if r.Validate() != nil || d.Validate() != nil || r.ID != d.RegistryID || len(in.Candidates) > MaxCandidates {
		return Discovery{}, ErrInvalid
	}
	out := Discovery{Candidates: []Candidate{}, Truncated: in.Truncated}
	seen := map[string]bool{}
	assets := 0
	for _, c := range in.Candidates {
		if !ValidSource(r, c) || seen[c.SourceID] {
			return Discovery{}, ErrInvalid
		}
		seen[c.SourceID] = true
		if !Matches(d, c) {
			continue
		}
		assets += len(c.Assets)
		if assets > MaxBatchAssets {
			return Discovery{}, ErrLimit
		}
		c.Assets = append([]AssetCandidate(nil), c.Assets...)
		sort.Slice(c.Assets, func(i, j int) bool { return c.Assets[i].ID < c.Assets[j].ID })
		out.Candidates = append(out.Candidates, c)
	}
	if len(out.Candidates) == 0 {
		return Discovery{}, ErrNoRelease
	}
	sort.Slice(out.Candidates, func(i, j int) bool {
		a, b := out.Candidates[i], out.Candidates[j]
		if a.PublishedAt != b.PublishedAt {
			return a.PublishedAt > b.PublishedAt
		}
		return a.SourceID < b.SourceID
	})
	if d.Channel == Exact && len(out.Candidates) != 1 {
		return Discovery{}, ErrInvalid
	}
	return out, nil
}
func Observe(d Definition, rev uint64, c Candidate) (Observation, error) {
	if !validRevision(rev) || !ValidID(d.ID) {
		return Observation{}, ErrInvalid
	}
	// Canonical observation identity includes normalized metadata and exact
	// software revision. Mutated upstream observations never replace old rows.
	raw, e := json.Marshal(struct {
		SoftwareID string
		Revision   uint64
		Metadata   Candidate
	}{d.ID, rev, c})
	if e != nil {
		return Observation{}, ErrInvalid
	}
	hash := sha256.Sum256(raw)
	return Observation{Release: Release{ID: hex.EncodeToString(hash[:]), SoftwareID: d.ID, SoftwareRevision: rev, Version: c.Version, Prerelease: c.Prerelease}, Metadata: c}, nil
}
func inferPlatform(name string) Platform {
	// Conservative: require explicit Linux and a single recognized architecture.
	tokens := nameToken.Split(strings.ToLower(strings.ReplaceAll(name, "x86_64", "amd64")), -1)
	linux, other, amd, arm := false, false, false, false
	for _, t := range tokens {
		switch t {
		case "linux":
			linux = true
		case "windows", "win32", "win64", "darwin", "macos", "freebsd", "android":
			other = true
		case "amd64", "x64":
			amd = true
		case "arm64", "aarch64":
			arm = true
		}
	}
	if linux && !other && amd != arm {
		if amd {
			return Platform{"linux", "amd64"}
		}
		return Platform{"linux", "arm64"}
	}
	return Platform{}
}

// MetadataFetcher must only fetch provider metadata, not asset bytes.
type MetadataFetcher func(context.Context, string) ([]byte, error)

func Discover(ctx context.Context, r Registry, d Definition, fetch MetadataFetcher) (Discovery, error) {
	if r.Validate() != nil || d.Validate() != nil || r.ID != d.RegistryID {
		return Discovery{}, ErrInvalid
	}
	var in Discovery
	var e error
	switch r.Provider {
	case GitHub:
		if fetch == nil {
			return Discovery{}, ErrProvider
		}
		in, e = githubDiscover(ctx, r, d, fetch)
	case Manifest:
		if fetch == nil {
			return Discovery{}, ErrProvider
		}
		raw, err := fetch(ctx, r.Endpoint)
		if err != nil {
			return Discovery{}, err
		}
		var doc struct {
			Format   int         `json:"format"`
			Releases []Candidate `json:"releases"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if len(raw) > MaxMetadataBytes || dec.Decode(&doc) != nil || dec.Decode(new(any)) != io.EOF || doc.Format != 1 {
			return Discovery{}, ErrProvider
		}
		in = Discovery{Candidates: doc.Releases}
	case HTTPS:
		// An explicit URL is a version-pinned descriptor, not a release feed.
		// Do not HEAD or GET a package in discovery; size may be unknown.
		if d.Channel != Exact {
			return Discovery{}, ErrInvalid
		}
		u, err := url.Parse(r.Endpoint)
		if err != nil {
			return Discovery{}, ErrInvalid
		}
		name := path.Base(u.Path)
		in = Discovery{Candidates: []Candidate{{SourceID: "explicit", Version: d.Version, Assets: []AssetCandidate{{ID: "artifact", Name: name, Platform: inferPlatform(name), URL: r.Endpoint}}}}}
	default:
		return Discovery{}, ErrInvalid
	}
	if e != nil {
		return Discovery{}, e
	}
	return Normalize(r, d, in)
}

type githubAsset struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
	State  string `json:"state"`
}
type githubRelease struct {
	ID          int64         `json:"id"`
	Tag         string        `json:"tag_name"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	PublishedAt time.Time     `json:"published_at"`
	Assets      []githubAsset `json:"assets"`
}

func githubDiscover(ctx context.Context, r Registry, d Definition, fetch MetadataFetcher) (Discovery, error) {
	root := "https://api.github.com/repos/" + r.Repository + "/releases"
	out := Discovery{Candidates: []Candidate{}}
	add := func(x githubRelease) error {
		if x.Draft {
			return nil
		}
		if !Matches(d, Candidate{Version: x.Tag, Prerelease: x.Prerelease}) {
			return nil
		}
		c := Candidate{SourceID: strconv.FormatInt(x.ID, 10), Version: x.Tag, Prerelease: x.Prerelease, Assets: []AssetCandidate{}}
		if !x.PublishedAt.IsZero() {
			c.PublishedAt = x.PublishedAt.Unix()
		}
		if len(x.Assets) > MaxAssets {
			return ErrLimit
		}
		for _, a := range x.Assets {
			if a.State != "uploaded" {
				continue
			}
			sha := ""
			if strings.HasPrefix(a.Digest, "sha256:") {
				sha = strings.TrimPrefix(a.Digest, "sha256:")
				if !ValidDigest(sha) {
					return ErrProvider
				}
			}
			c.Assets = append(c.Assets, AssetCandidate{ID: strconv.FormatInt(a.ID, 10), Name: a.Name, Size: a.Size, Platform: inferPlatform(a.Name), ClaimedSHA256: sha})
		}
		if len(c.Assets) > 0 {
			out.Candidates = append(out.Candidates, c)
		}
		return nil
	}
	if d.Channel == Exact {
		raw, e := fetch(ctx, root+"/tags/"+url.PathEscape(d.Version))
		if e != nil {
			return Discovery{}, e
		}
		var x githubRelease
		if len(raw) > MaxMetadataBytes || json.Unmarshal(raw, &x) != nil {
			return Discovery{}, ErrProvider
		}
		if e = add(x); e != nil {
			return Discovery{}, e
		}
		return out, nil
	}
	for page := 1; page <= 3; page++ {
		raw, e := fetch(ctx, fmt.Sprintf("%s?per_page=30&page=%d", root, page))
		if e != nil {
			return Discovery{}, e
		}
		var list []githubRelease
		if len(raw) > MaxMetadataBytes || json.Unmarshal(raw, &list) != nil || len(list) > 30 {
			return Discovery{}, ErrProvider
		}
		for _, x := range list {
			if e = add(x); e != nil {
				return Discovery{}, e
			}
		}
		if len(list) < 30 {
			return out, nil
		}
		if page == 3 {
			out.Truncated = true
		}
	}
	return out, nil
}
