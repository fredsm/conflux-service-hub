package software

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

const ActiveRoot = "/var/lib/conflux-app-active"
const LifecycleKeyDir = "/etc/conflux-app-lifecycle-keys"

type LifecycleTarget struct {
	ReceiptKey     string        `json:"receipt_key"`
	RollbackSHA256 string        `json:"rollback_sha256,omitempty"`
	HealthPort     uint16        `json:"health_port,omitempty"`
	HealthSeconds  int           `json:"health_seconds"`
	Online         *OnlineTarget `json:"online,omitempty"`
}

func (l LifecycleTarget) Valid(t InstallTarget) bool {
	if l.Online != nil && !l.Online.Valid() {
		return false
	}
	key, e := base64.StdEncoding.Strict().DecodeString(l.ReceiptKey)
	return e == nil && len(key) == ed25519.PublicKeySize && base64.StdEncoding.EncodeToString(key) == l.ReceiptKey && l.HealthSeconds >= 5 && l.HealthSeconds <= 60 && (l.HealthPort == 0 || l.HealthPort >= 1024) && (l.RollbackSHA256 == "" || (t.SHA256 != "" && ValidDigest(l.RollbackSHA256) && l.RollbackSHA256 != t.SHA256))
}

type PlanRef struct {
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
}

func (p PlanRef) Valid() bool      { return validRevision(p.Revision) && ValidDigest(p.Digest) }
func (p InstallPlan) Ref() PlanRef { return PlanRef{p.Revision, p.Digest} }

// Historical trust is independent host authorization, never old trust alone.
func (p InstallPlan) CheckHistoricalTarget(t InstallTarget) error {
	if t.Lifecycle == nil || p.TargetID != t.ID || p.SoftwareID != t.SoftwareID || p.Platform != t.Platform {
		return ErrInvalid
	}
	if t.SHA256 != "" && p.Digest != t.SHA256 {
		if p.Digest != t.Lifecycle.RollbackSHA256 {
			return ErrInvalid
		}
		t.SHA256 = p.Digest
		clone := *t.Lifecycle
		clone.RollbackSHA256 = ""
		t.Lifecycle = &clone
	}
	p.TargetFingerprint = t.Fingerprint()
	return p.CheckTarget(t)
}

type LifecycleRequest struct {
	ID                string       `json:"id"`
	Sequence          uint64       `json:"sequence"`
	Kind              string       `json:"kind"`
	TargetFingerprint string       `json:"target_fingerprint"`
	Plan              InstallPlan  `json:"plan"`
	Previous          *InstallPlan `json:"previous,omitempty"`
}

func (r LifecycleRequest) Valid() bool {
	if !ValidDigest(r.ID) || !validRevision(r.Sequence) || (r.Kind != "activate" && r.Kind != "rollback") || !ValidDigest(r.TargetFingerprint) || !r.Plan.Valid() {
		return false
	}
	if r.Previous != nil && (!r.Previous.Valid() || r.Previous.DeploymentID != r.Plan.DeploymentID || r.Previous.TargetID != r.Plan.TargetID || r.Previous.SoftwareID != r.Plan.SoftwareID || r.Previous.Ref() == r.Plan.Ref()) {
		return false
	}
	return r.Kind != "rollback" || r.Previous != nil
}
func (r LifecycleRequest) CheckTarget(t InstallTarget) error {
	if !r.Valid() || t.Lifecycle == nil || !t.Valid() || r.TargetFingerprint != t.Fingerprint() {
		return ErrInvalid
	}
	if r.Previous != nil && r.Previous.CheckHistoricalTarget(t) != nil {
		return ErrInvalid
	}
	if r.Kind == "rollback" {
		return r.Plan.CheckHistoricalTarget(t)
	}
	return r.Plan.CheckTarget(t)
}
func (r LifecycleRequest) Hash() string {
	raw, _ := json.Marshal(r)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

type LifecycleReceipt struct {
	OperationID string   `json:"operation_id"`
	RequestHash string   `json:"request_hash"`
	Sequence    uint64   `json:"sequence"`
	Status      string   `json:"status"`
	Active      *PlanRef `json:"active,omitempty"`
	Signature   []byte   `json:"signature,omitempty"`
}

func (r LifecycleReceipt) payload() []byte { r.Signature = nil; b, _ := json.Marshal(r); return b }
func (r LifecycleReceipt) matches(req LifecycleRequest) bool {
	if !req.Valid() || r.OperationID != req.ID || r.RequestHash != req.Hash() || r.Sequence != req.Sequence {
		return false
	}
	switch r.Status {
	case "healthy":
		return r.Active != nil && *r.Active == req.Plan.Ref()
	case "rolled-back":
		return req.Previous != nil && r.Active != nil && *r.Active == req.Previous.Ref()
	case "failed":
		return req.Previous == nil && r.Active == nil
	case "cancelled":
		return r.Active == nil
	case "recovery-required":
		return r.Active == nil
	}
	return false
}
func (r LifecycleReceipt) Verify(req LifecycleRequest, t InstallTarget) error {
	if !r.matches(req) || t.Lifecycle == nil || req.TargetFingerprint != t.Fingerprint() {
		return ErrInvalid
	}
	key, e := base64.StdEncoding.Strict().DecodeString(t.Lifecycle.ReceiptKey)
	if e != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(key), r.payload(), r.Signature) {
		return ErrInvalid
	}
	return nil
}
func SignLifecycleReceipt(req LifecycleRequest, status string, active *PlanRef, key ed25519.PrivateKey) (LifecycleReceipt, error) {
	r := LifecycleReceipt{OperationID: req.ID, RequestHash: req.Hash(), Sequence: req.Sequence, Status: status, Active: active}
	if len(key) != ed25519.PrivateKeySize || !r.matches(req) {
		return LifecycleReceipt{}, ErrInvalid
	}
	r.Signature = ed25519.Sign(key, r.payload())
	return r, nil
}
