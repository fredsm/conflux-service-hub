package store

import (
	"context"
	"database/sql"
	"errors"
	"encoding/json"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// FileConfiguration is a configuration-only snapshot. Future runtime leases
// must recheck both revisions (and the actual client and operation) on use.
type FileConfiguration struct {
	ShareID string
	ShareRevision int64
	StorageID string
	StorageRevision int64
}

func validateFileDraft(ctx context.Context, tx *sql.Tx, d flux.Definition) (FileConfiguration, error) {
	var p FileConfiguration
	if !flux.IsFileServiceType(d.Type) || flux.EmptyFileSettings(d.Settings) {
		return p, nil
	}
	s, err := flux.FileSettingsFor(d)
	if err != nil { return p, err }
	share, err := getConnectivity(ctx, tx, s.ShareID)
	if errors.Is(err, ErrNotFound) { return p, connectivity.ErrReference }
	if err != nil { return p, err }
	f := share.Definition.FileShare
	if f == nil { return p, connectivity.ErrReference }
	root, err := getConnectivity(ctx, tx, f.StorageID)
	if errors.Is(err, ErrNotFound) { return p, connectivity.ErrReference }
	if err != nil { return p, err }
	if root.Definition.Storage == nil || (f.Writable && !root.Definition.Storage.Writable) ||
		!connectivity.ValidFileOperations(s.Operations, f.Writable) {
		return p, connectivity.ErrReference
	}
	for _, op := range s.Operations {
		if op == connectivity.FileCreate || op == connectivity.FileOverwrite || op == connectivity.FileCopy {
			if s.MaxFileBytes > f.Quota.MaxBytes || s.MaxFileBytes > f.Quota.MaxPendingBytes ||
				(f.Quota.MaxClientBytes != 0 && s.MaxFileBytes > f.Quota.MaxClientBytes) {
				return p, flux.ErrFileSettings
			}
		}
	}
	if d.Type==flux.SFTPType&&d.Enabled{
		r,e:=validateVaultReference(ctx,tx,d.ID,s.HostKeyRef,time.Now())
		if e!=nil||r.Type!="ssh-host-key"||r.Version!=s.HostKeyVersion{return p,flux.ErrFileSettings}
		rows,e:=tx.QueryContext(ctx,"SELECT definition FROM fluxes WHERE id<>?",d.ID);if e!=nil{return p,e};defer rows.Close()
		for rows.Next(){var raw []byte;var other flux.Definition;if e=rows.Scan(&raw);e!=nil{return p,e};if json.Unmarshal(raw,&other)!=nil{return p,flux.ErrFileSettings};if other.Type==flux.SFTPType&&other.Enabled{settings,e:=flux.FileSettingsFor(other);if e!=nil||settings.Bind==s.Bind{return p,connectivity.ErrConflict}}};if e=rows.Err();e!=nil{return p,e}
	}
	return FileConfiguration{ShareID: share.Definition.ID, ShareRevision: share.Revision, StorageID: root.Definition.ID, StorageRevision: root.Revision}, nil
}

// ValidateFileConfiguration checks typed metadata in a consistent snapshot.
// It performs no filesystem probe, grants no access and enables no protocol.
func (s *Store) ValidateFileConfiguration(ctx context.Context, d flux.Definition) (FileConfiguration, error) {
	if _, err := flux.FileSettingsFor(d); err != nil { return FileConfiguration{}, err }
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return FileConfiguration{}, err }
	defer tx.Rollback()
	p, err := validateFileDraft(ctx, tx, d)
	if err != nil { return FileConfiguration{}, err }
	return p, tx.Commit()
}

// EnableHTTPSFileServices is called by core only after installing the shared
// transfer manager and typed runtime factory. No management endpoint can set it.
func(s *Store) EnableHTTPSFileServices(){s.httpsFiles.Store(true)}

func(s *Store) EnableSFTPFileServices(){s.sftpFiles.Store(true)}

func(s *Store) EnableWebDAVFileServices(){s.davFiles.Store(true)}
