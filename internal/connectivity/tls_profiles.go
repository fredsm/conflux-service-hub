package connectivity

import (
	"strings"
)

// VaultVersionRef pins a secret value version, not its metadata revision.
// A new Vault version cannot change an already admitted profile.
type VaultVersionRef struct {
	Ref string `json:"ref"`
	Version int64 `json:"version"`
}

func (r VaultVersionRef) ID() (string, bool) {
	id, ok := strings.CutPrefix(r.Ref, "vault://")
	return id, ok && ValidID(id) && r.Version > 0
}

type CertificateProfile struct {
	Material VaultVersionRef `json:"material"`
	TrustProfileID string `json:"trust_profile_id"`
	Usage string `json:"usage"`
	Names []string `json:"names,omitempty"`
}

func (p CertificateProfile) Valid() bool {
	if _, ok := p.Material.ID(); !ok || !ValidID(p.TrustProfileID) { return false }
	switch p.Usage {
	case "server":
		if len(p.Names) < 1 || len(p.Names) > 16 { return false }
	case "client":
		// Client identity matching is a separate mTLS admission decision.
		if len(p.Names) != 0 { return false }
	default:
		return false
	}
	seen := make(map[string]bool)
	for _, name := range p.Names {
		if !validHost(name) || seen[name] { return false }
		seen[name] = true
	}
	return true
}

type TrustProfile struct {
	Mode string `json:"mode"`
	Authorities []VaultVersionRef `json:"authorities,omitempty"`
}

func (p TrustProfile) Valid() bool {
	switch p.Mode {
	case "system":
		return len(p.Authorities) == 0
	case "custom", "system-and-custom":
		if len(p.Authorities) < 1 || len(p.Authorities) > 8 { return false }
	default:
		return false
	}
	seen := make(map[string]bool)
	for _, authority := range p.Authorities {
		id, ok := authority.ID()
		if !ok || seen[id] { return false }
		seen[id] = true
	}
	return true
}

func optionalID(id string) bool { return id == "" || ValidID(id) }

type ProfileReference struct {
	ID string
	Kind string
	Usage string
}

func (d Definition) ProfileReferences() []ProfileReference {
	var refs []ProfileReference
	trust := func(id string) {
		if id != "" { refs = append(refs, ProfileReference{ID:id,Kind:TrustKind}) }
	}
	certificate := func(id, usage string) {
		if id != "" { refs = append(refs, ProfileReference{ID:id,Kind:CertificateKind,Usage:usage}) }
	}
	if d.Certificate != nil {
		trust(d.Certificate.TrustProfileID)
	}
	if d.Listener != nil {
		certificate(d.Listener.CertificateProfileID,"server")
		trust(d.Listener.ClientTrustProfileID)
	}
	if d.NetworkEndpoint!=nil{
 trust(d.NetworkEndpoint.TrustProfileID)
 certificate(d.NetworkEndpoint.ClientCertificateProfileID,"client")
 }
 if d.Upstream != nil {
		trust(d.Upstream.TrustProfileID)
		certificate(d.Upstream.ClientCertificateProfileID,"client")
	}
	return refs
}

func (d Definition) VaultReferences() []VaultVersionRef {
	if d.Certificate != nil { return []VaultVersionRef{d.Certificate.Material} }
	if d.Trust != nil { return append([]VaultVersionRef(nil),d.Trust.Authorities...) }
	return nil
}

func (d Definition) NeedsTLSValidation() bool {
	return d.Certificate != nil || d.Trust != nil || len(d.ProfileReferences()) > 0
}
