package software

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
)

const TargetConfigDir = "/etc/conflux-app-targets"
const InstallRoot = "/var/lib/conflux-apps"
const MaxTargets = 64
const RawBinaryAdapter = "raw-elf"

// Targets are provisioned outside Core by the host administrator. No request
// may supply a path, command, service name or user to the installer.
type InstallTarget struct {
	ID           string           `json:"id"`
	SoftwareID   string           `json:"software_id"`
	Platform     Platform         `json:"platform"`
	Adapter      string           `json:"adapter"`
	InstallerUID uint32           `json:"installer_uid"`
	AppUID       uint32           `json:"app_uid"`
	SHA256       string           `json:"sha256,omitempty"`
	PublicKey    string           `json:"public_key,omitempty"`
	Lifecycle    *LifecycleTarget `json:"lifecycle,omitempty"`
}

func (t InstallTarget) Valid() bool {
	if !ValidID(t.ID) || !ValidID(t.SoftwareID) || !t.Platform.Valid() || t.Adapter != RawBinaryAdapter || t.InstallerUID < 100 || t.AppUID < 100 || t.InstallerUID == t.AppUID {
		return false
	}
	if t.Lifecycle != nil && !t.Lifecycle.Valid(t) {
		return false
	}
	if t.PublicKey == "" {
		return ValidDigest(t.SHA256)
	}
	key, e := base64.StdEncoding.Strict().DecodeString(t.PublicKey)
	return t.SHA256 == "" && e == nil && len(key) == ed25519.PublicKeySize && base64.StdEncoding.EncodeToString(key) == t.PublicKey
}
func (t InstallTarget) Fingerprint() string {
	raw, _ := json.Marshal(t)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func ValidateTargets(targets []InstallTarget) error {
	if len(targets) > MaxTargets {
		return ErrLimit
	}
	seen := map[string]bool{}
	uids := map[uint32]bool{}
	clients := map[string]bool{}
	for _, t := range targets {
		if !t.Valid() || seen[t.ID] || uids[t.InstallerUID] || uids[t.AppUID] {
			return ErrInvalid
		}
		if t.Lifecycle != nil && t.Lifecycle.Online != nil {
			client := t.Lifecycle.Online.ClientID
			if clients[client] {
				return ErrInvalid
			}
			clients[client] = true
		}
		seen[t.ID] = true
		uids[t.InstallerUID] = true
		uids[t.AppUID] = true
	}
	return nil
}
func ReadInstallJSON(r io.Reader, out any) error {
	b, e := io.ReadAll(io.LimitReader(r, 64<<10+1))
	if e != nil || len(b) > 64<<10 {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

// InstallPlan is a portable, non-secret handoff. Core evidence is necessary
// but not sufficient: the agent separately validates against host trust.
type InstallPlan struct {
	DeploymentID        string   `json:"deployment_id"`
	Revision            uint64   `json:"revision"`
	TargetID            string   `json:"target_id"`
	TargetFingerprint   string   `json:"target_fingerprint"`
	PublicationID       string   `json:"publication_id"`
	PublicationRevision uint64   `json:"publication_revision"`
	SoftwareID          string   `json:"software_id"`
	SoftwareRevision    uint64   `json:"software_revision"`
	ReleaseID           string   `json:"release_id"`
	VerificationID      string   `json:"verification_id"`
	AssetID             string   `json:"asset_id"`
	Version             string   `json:"version"`
	Platform            Platform `json:"platform"`
	Digest              string   `json:"digest"`
	Size                int64    `json:"size"`
	Proof               *Proof   `json:"proof,omitempty"`
}

func (p InstallPlan) Valid() bool {
	return ValidID(p.DeploymentID) && validRevision(p.Revision) && ValidID(p.TargetID) && ValidDigest(p.TargetFingerprint) && ValidID(p.PublicationID) && validRevision(p.PublicationRevision) && ValidID(p.SoftwareID) && validRevision(p.SoftwareRevision) && ValidDigest(p.ReleaseID) && ValidDigest(p.VerificationID) && assetIdentifier.MatchString(p.AssetID) && validVersion(p.Version) && p.Platform.Valid() && ValidDigest(p.Digest) && p.Size > 0 && p.Size <= MaxAcquisitionBytes && (p.Proof == nil || (len(p.Proof.Manifest) > 0 && len(p.Proof.Manifest) <= 16<<10 && len(p.Proof.Signature) == ed25519.SignatureSize))
}
func (p InstallPlan) CheckTarget(t InstallTarget) error {
	if !p.Valid() || !t.Valid() || p.TargetID != t.ID || p.TargetFingerprint != t.Fingerprint() || p.SoftwareID != t.SoftwareID || p.Platform != t.Platform {
		return ErrInvalid
	}
	if t.SHA256 != "" {
		if p.Digest != t.SHA256 {
			return ErrInvalid
		}
		return nil
	}
	if p.Proof == nil {
		return ErrInvalid
	}
	key, e := base64.StdEncoding.Strict().DecodeString(t.PublicKey)
	if e != nil {
		return ErrInvalid
	}
	manifest, e := json.Marshal(SignedArtifactManifest{Format: 1, SoftwareID: p.SoftwareID, Version: p.Version, AssetID: p.AssetID, Platform: p.Platform, Size: p.Size, SHA256: p.Digest})
	if e != nil || !bytes.Equal(manifest, p.Proof.Manifest) || !ed25519.Verify(ed25519.PublicKey(key), manifest, p.Proof.Signature) {
		return ErrInvalid
	}
	return nil
}

type InstallResult struct {
	TargetID string `json:"target_id"`
	Digest   string `json:"digest"`
	Size     int64  `json:"size"`
	Status   string `json:"status"`
}

// ValidateExecutable checks a bounded ELF64 header and program table rather
// than interpreting arbitrary archives, scripts or package-manager hooks.
func ValidateExecutable(r io.ReaderAt, size int64, platform Platform) error {
	if !platform.Valid() || size < 64 || size > MaxAcquisitionBytes {
		return ErrInvalid
	}
	var h [64]byte
	if _, e := r.ReadAt(h[:], 0); e != nil {
		return ErrInvalid
	}
	b := binary.LittleEndian
	if string(h[:4]) != "\x7fELF" || h[4] != 2 || h[5] != 1 || h[6] != 1 || (h[7] != 0 && h[7] != 3) || b.Uint32(h[20:24]) != 1 || b.Uint16(h[52:54]) != 64 {
		return ErrInvalid
	}
	kind, machine := b.Uint16(h[16:18]), b.Uint16(h[18:20])
	if (kind != 2 && kind != 3) || (platform.Arch == "amd64" && machine != 62) || (platform.Arch == "arm64" && machine != 183) {
		return ErrInvalid
	}
	entry, off := b.Uint64(h[24:32]), b.Uint64(h[32:40])
	es, count := b.Uint16(h[54:56]), b.Uint16(h[56:58])
	if entry == 0 || es != 56 || count == 0 || count > 128 || off < 64 || off > uint64(size) || uint64(count)*56 > uint64(size)-off {
		return ErrInvalid
	}
	for i := uint16(0); i < count; i++ {
		var ph [56]byte
		if _, e := r.ReadAt(ph[:], int64(off)+int64(i)*56); e != nil {
			return ErrInvalid
		}
		if b.Uint32(ph[:4]) != 1 {
			continue
		}
		flags := b.Uint32(ph[4:8])
		fo, va, fs, ms := b.Uint64(ph[8:16]), b.Uint64(ph[16:24]), b.Uint64(ph[32:40]), b.Uint64(ph[40:48])
		if fo > uint64(size) || fs > uint64(size)-fo || fs > ms {
			return ErrInvalid
		}
		if flags&1 != 0 && entry >= va && entry-va < fs {
			return nil
		}
	}
	return ErrInvalid
}
func FindInstallTarget(targets []InstallTarget, id string) (InstallTarget, error) {
	for _, t := range targets {
		if t.ID == id {
			return t, nil
		}
	}
	return InstallTarget{}, ErrInvalid
}
func targetFilename(name string) bool {
	return strings.HasSuffix(name, ".json") && ValidID(strings.TrimSuffix(name, ".json"))
}
