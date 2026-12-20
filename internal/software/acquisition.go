package software

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
)

const MaxAcquisitionBytes int64 = 1 << 30
const MaxRepositoryBytes int64 = 8 << 30
const MaxManualChunk = 1 << 20
const MaxAcquisitionJobs = 4096

// Proof is independent publisher evidence supplied before acquisition. The
// signed bytes are a strict JSON manifest; the key is never supplied here.
type Proof struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AcquisitionRequest struct {
	SoftwareID string `json:"software_id"`
	Revision   uint64 `json:"revision"`
	ReleaseID  string `json:"release_id"`
	AssetID    string `json:"asset_id"`
	Proof      *Proof `json:"proof,omitempty"`
}

func (r AcquisitionRequest) Valid() bool {
	return ValidID(r.SoftwareID) && validRevision(r.Revision) && ValidDigest(r.ReleaseID) && assetIdentifier.MatchString(r.AssetID) && (r.Proof == nil || (len(r.Proof.Manifest) > 0 && len(r.Proof.Manifest) <= 16<<10 && len(r.Proof.Signature) == ed25519.SignatureSize))
}

type Job struct {
	ID           string             `json:"id"`
	Request      AcquisitionRequest `json:"request"`
	Owner        string             `json:"owner"`
	State        JobState           `json:"state"`
	Manual       bool               `json:"manual"`
	ExpectedSize int64              `json:"expected_size"`
	Received     int64              `json:"received"`
	Digest       string             `json:"digest,omitempty"`
	Outcome      string             `json:"outcome,omitempty"`
	CreatedAt    int64              `json:"created_at"`
	UpdatedAt    int64              `json:"updated_at"`
}
type SignedArtifactManifest struct {
	Format     int      `json:"format"`
	SoftwareID string   `json:"software_id"`
	Version    string   `json:"version"`
	AssetID    string   `json:"asset_id"`
	Platform   Platform `json:"platform"`
	Size       int64    `json:"size"`
	SHA256     string   `json:"sha256"`
}
type Evidence struct {
	Outcome   string      `json:"outcome"`
	ReleaseID string      `json:"release_id"`
	AssetID   string      `json:"asset_id"`
	Policy    TrustPolicy `json:"policy"`
	Digest    string      `json:"digest"`
	Size      int64       `json:"size"`
	Proof     *Proof      `json:"proof,omitempty"`
}

const (
	OutcomeRetained    = "retained-unverified"
	OutcomeIntegrity   = "integrity-verified"
	OutcomeSigned      = "signature-verified"
	OutcomeQuarantined = "quarantined"
)

func DecodePublicKey(raw []byte) ([]byte, error) {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return nil, ErrInvalid
	}
	key, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != s {
		return nil, ErrInvalid
	}
	return key, nil
}
func VerifyAcquisition(d Definition, c Candidate, a AssetCandidate, req AcquisitionRequest, digest string, size int64, key []byte) Evidence {
	e := Evidence{Outcome: OutcomeQuarantined, ReleaseID: req.ReleaseID, AssetID: a.ID, Policy: d.Trust, Digest: digest, Size: size, Proof: req.Proof}
	if !ValidDigest(digest) || size <= 0 || size > MaxAcquisitionBytes || (a.Size > 0 && size != a.Size) || (a.ClaimedSHA256 != "" && a.ClaimedSHA256 != digest) {
		return e
	}
	switch d.Trust.Mode {
	case RetainOnly:
		if req.Proof == nil {
			e.Outcome = OutcomeRetained
		}
	case PinnedDigest:
		if req.Proof == nil && d.Trust.SHA256 == digest {
			e.Outcome = OutcomeIntegrity
		}
	case SignedManifest:
		if req.Proof == nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(key), req.Proof.Manifest, req.Proof.Signature) {
			return e
		}
		var m SignedArtifactManifest
		dec := json.NewDecoder(bytes.NewReader(req.Proof.Manifest))
		dec.DisallowUnknownFields()
		if dec.Decode(&m) != nil || dec.Decode(new(any)) != io.EOF || m != (SignedArtifactManifest{1, d.ID, c.Version, a.ID, a.Platform, size, digest}) {
			return e
		}
		canonical, err := json.Marshal(m)
		if err != nil || !bytes.Equal(canonical, req.Proof.Manifest) {
			return e
		}
		e.Outcome = OutcomeSigned
	}
	return e
}
func ArtifactDigest(r io.Reader, limit int64) (string, int64, error) {
	if limit < 1 || limit > MaxAcquisitionBytes {
		return "", 0, ErrInvalid
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(r, limit+1))
	if e != nil {
		return "", n, e
	}
	if n == 0 || n > limit {
		return "", n, ErrLimit
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ContextReader bounds file hashing by cancellation as well as byte count.
type ContextReader struct {
	Context context.Context
	Reader  io.Reader
}

func (r ContextReader) Read(p []byte) (int, error) {
	if e := r.Context.Err(); e != nil {
		return 0, e
	}
	return r.Reader.Read(p)
}
