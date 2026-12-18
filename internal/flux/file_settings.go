package flux

import (
	"encoding/json"
	"errors"
	"net/netip"
	"github.com/fredsm/conflux-service-hub/internal/vault"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

const (
	FileServiceType = "file-service"
	SFTPType = "sftp"
	WebDAVType = "webdav"
)

var ErrFileSettings = errors.New("invalid file service settings")

func IsFileServiceType(kind string) bool {
	return kind == FileServiceType || kind == SFTPType || kind == WebDAVType
}

// Empty legacy catalog entries are readable and may still be saved as drafts.
// They are never valid typed configurations or activatable.
func EmptyFileSettings(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	return len(raw) == 0 || (json.Unmarshal(raw, &fields) == nil && fields != nil && len(fields) == 0)
}

// FileSettings is the protocol-independent part of the future adapter
// configuration. No listener, secrets, pipeline or filesystem is opened.
type FileSettings struct {
	ShareID string `json:"share_id"`
	Operations []string `json:"operations"`
	MaxFileBytes int64 `json:"max_file_bytes"`
	MaxConcurrentTransfers int `json:"max_concurrent_transfers"`
	MaxDurationSeconds int `json:"max_duration_seconds"`
	IdleSeconds int `json:"idle_seconds"`
	ResumeRetentionSeconds int `json:"resume_retention_seconds"`
	Bind string `json:"bind,omitempty"`
	HostKeyRef string `json:"host_key_ref,omitempty"`
	HostKeyVersion int64 `json:"host_key_version,omitempty"`
}

func FileSettingsFor(d Definition) (FileSettings, error) {
	s := FileSettings{MaxFileBytes: 64 << 20, MaxConcurrentTransfers: 4, MaxDurationSeconds: 3600, IdleSeconds: 60}
	if !IsFileServiceType(d.Type) || d.Validate() != nil || d.Runtime != Embedded ||
		d.PolicyRef != "" || d.RequestPipeline != "" || d.ResponsePipeline != "" ||
		d.RequestPipelineRevision != 0 || d.ResponsePipelineRevision != 0 ||
		len(d.Settings) == 0 || len(d.Settings) > 16<<10 {
		return s, ErrFileSettings
	}
	if decodeCDNFields(d.Settings, map[string]any{
		"share_id": &s.ShareID, "operations": &s.Operations,
		"max_file_bytes": &s.MaxFileBytes, "max_concurrent_transfers": &s.MaxConcurrentTransfers,
		"max_duration_seconds": &s.MaxDurationSeconds, "idle_seconds": &s.IdleSeconds,
		"resume_retention_seconds": &s.ResumeRetentionSeconds,
		"bind": &s.Bind,"host_key_ref": &s.HostKeyRef,"host_key_version": &s.HostKeyVersion,
	}) != nil {
		return s, ErrFileSettings
	}
	if !connectivity.ValidID(s.ShareID) || !exactCDNRefs(d.ResourceRefs, map[string]bool{s.ShareID:true}) ||
		!connectivity.ValidFileOperations(s.Operations, true) ||
		s.MaxFileBytes < 1 || s.MaxFileBytes > 1<<40 ||
		s.MaxConcurrentTransfers < 1 || s.MaxConcurrentTransfers > 64 ||
		s.MaxDurationSeconds < 1 || s.MaxDurationSeconds > 86400 ||
		s.IdleSeconds < 1 || s.IdleSeconds > 600 || s.IdleSeconds > s.MaxDurationSeconds ||
		s.ResumeRetentionSeconds < 0 || s.ResumeRetentionSeconds > 7*86400 {
		return s, ErrFileSettings
	}
	if d.Type==SFTPType {
		addr,e:=netip.ParseAddrPort(s.Bind)
		_,refOK:=vault.ReferenceID(s.HostKeyRef)
		if e!=nil||addr.String()!=s.Bind||addr.Port()<1024||addr.Addr().IsUnspecified()||addr.Addr().IsMulticast()||addr.Addr().Is4In6()||addr.Addr().Zone()!=""||!refOK||s.HostKeyVersion<1||len(d.SecretRefs)!=1||d.SecretRefs[0]!=s.HostKeyRef{return s,ErrFileSettings}
	}else if len(d.SecretRefs)!=0||s.Bind!=""||s.HostKeyRef!=""||s.HostKeyVersion!=0{return s,ErrFileSettings}
	canUpload := false
	for _, op := range s.Operations {
		if op == connectivity.FileCreate || op == connectivity.FileOverwrite { canUpload = true }
	}
	if s.ResumeRetentionSeconds != 0 && (d.Type != FileServiceType || !canUpload) {
		return s, ErrFileSettings
	}
	return s, nil
}
