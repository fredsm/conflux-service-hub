// Package software defines metadata-only software management contracts.
// Nothing in this package downloads, publishes, launches or installs software.
package software

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid software configuration")

const MaxRegistries = 128
const MaxDefinitions = 1024
const MaxRevisions = 1024

type ProviderKind string

const (
	GitHub   ProviderKind = "github"
	Manifest ProviderKind = "manifest"
	HTTPS    ProviderKind = "https"
	Manual   ProviderKind = "manual"
)

var identifier = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
var repository = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
var digest = regexp.MustCompile("^[0-9a-f]{64}$")

func ValidID(v string) bool     { return identifier.MatchString(v) }
func ValidDigest(v string) bool { return digest.MatchString(v) }
func validText(v string, max int) bool {
	return utf8.ValidString(v) && len(v) <= max && strings.TrimSpace(v) != "" && strings.IndexFunc(v, unicode.IsControl) < 0
}
func validRevision(v uint64) bool { return v > 0 && v < 1<<63 }

// CredentialPin is metadata, never a token or a general Vault principal.
type CredentialPin struct {
	RecordID string `json:"record_id"`
	Version  uint64 `json:"version"`
}

func (p CredentialPin) Valid() bool { return ValidID(p.RecordID) && validRevision(p.Version) }

// Registry is configuration only. Enabled denotes desired availability for a
// future provider; it does not start any job.
type Registry struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Provider   ProviderKind   `json:"provider"`
	Repository string         `json:"repository,omitempty"`
	Endpoint   string         `json:"endpoint,omitempty"`
	Enabled    bool           `json:"enabled"`
	Credential *CredentialPin `json:"credential,omitempty"`
}

func (r Registry) Validate() error {
	if !ValidID(r.ID) || !validText(r.Name, 128) || (r.Credential != nil && !r.Credential.Valid()) {
		return ErrInvalid
	}
	switch r.Provider {
	case GitHub:
		if !repository.MatchString(r.Repository) || r.Endpoint != "" {
			return ErrInvalid
		}
	case Manifest, HTTPS:
		if r.Repository != "" || !validEndpoint(r.Endpoint) {
			return ErrInvalid
		}
	case Manual:
		if r.Repository != "" || r.Endpoint != "" || r.Credential != nil {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// No embedded authentication or query parameters. This is syntactic validation
// only; the provider must separately enforce DNS/egress/redirect policy.
func validEndpoint(raw string) bool {
	if len(raw) > 2048 || strings.ContainsAny(raw, "\\?#") || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return false
	}
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

type Channel string

const (
	Stable     Channel = "stable"
	Prerelease Channel = "prerelease"
	Exact      Channel = "exact"
)

type TrustMode string

const (
	RetainOnly     TrustMode = "retain-only"
	PinnedDigest   TrustMode = "pinned-digest"
	SignedManifest TrustMode = "signed-manifest"
)

// TrustPolicy is desired policy, not verification evidence or execution approval.
type TrustPolicy struct {
	Mode   TrustMode      `json:"mode"`
	SHA256 string         `json:"sha256,omitempty"`
	Key    *CredentialPin `json:"key,omitempty"`
}

func (p TrustPolicy) Valid() bool {
	switch p.Mode {
	case RetainOnly:
		return p.SHA256 == "" && p.Key == nil
	case PinnedDigest:
		return ValidDigest(p.SHA256) && p.Key == nil
	case SignedManifest:
		return p.SHA256 == "" && p.Key != nil && p.Key.Valid()
	default:
		return false
	}
}

type Definition struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	RegistryID       string      `json:"registry_id"`
	RegistryRevision uint64      `json:"registry_revision"`
	Enabled          bool        `json:"enabled"`
	Channel          Channel     `json:"channel"`
	Version          string      `json:"version,omitempty"`
	Trust            TrustPolicy `json:"trust"`
}

func (d Definition) Validate() error {
	if !ValidID(d.ID) || !validText(d.Name, 128) || !ValidID(d.RegistryID) || !validRevision(d.RegistryRevision) || !d.Trust.Valid() {
		return ErrInvalid
	}
	switch d.Channel {
	case Stable, Prerelease:
		if d.Version != "" {
			return ErrInvalid
		}
	case Exact:
		if !validText(d.Version, 128) || strings.ContainsAny(d.Version, "/\\?#") {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

type Platform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

func (p Platform) Valid() bool { return p.OS == "linux" && (p.Arch == "amd64" || p.Arch == "arm64") }

type ArtifactState string

const (
	Discovered  ArtifactState = "discovered"
	Acquiring   ArtifactState = "acquiring"
	Acquired    ArtifactState = "acquired"
	Verified    ArtifactState = "verified"
	Quarantined ArtifactState = "quarantined"
	Revoked     ArtifactState = "revoked"
)

type Release struct {
	ID               string `json:"id"`
	SoftwareID       string `json:"software_id"`
	SoftwareRevision uint64 `json:"software_revision"`
	Version          string `json:"version"`
	Prerelease       bool   `json:"prerelease"`
}
type Artifact struct {
	SHA256 string        `json:"sha256"`
	Size   int64         `json:"size"`
	State  ArtifactState `json:"state"`
}
type Deployment struct {
	ID               string `json:"id"`
	SoftwareID       string `json:"software_id"`
	SoftwareRevision uint64 `json:"software_revision"`
	TargetID         string `json:"target_id"`
	Digest           string `json:"digest"`
}

// TargetID is an opaque host-provisioned identifier, never a path or unit name.
type JobState string

const (
	Pending          JobState = "pending"
	Running          JobState = "running"
	Succeeded        JobState = "succeeded"
	Failed           JobState = "failed"
	Cancelled        JobState = "cancelled"
	RecoveryRequired JobState = "recovery-required"
)
