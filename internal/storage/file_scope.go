package storage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

const (
	GlobalDirectoryLimit = 64
	ResourceDirectoryLimit = 16
	GlobalWriterLimit = 32
	ResourceWriterLimit = 8
	MaxDirectoryPage = 128
	MaxDirectoryEntries = 4096
	MaxAtomicFileBytes = 1 << 40
)

// ShareResource pins managed configuration metadata. The authorization
// callback must independently fence live Flux, share and storage revisions.
type ShareResource struct {
	ID string
	Revision int64
	Definition connectivity.FileShare
}

type fileScope struct {
	service *Service
	resource Resource
	shareID string
	shareRevision int64
	prefix string
	writable bool
	maxBytes int64
	expectedIdentity string
	authorize FileAuthorizer
	reserve FileReservation
	cursor cipher.AEAD
}

// PrepareFiles performs no filesystem I/O. The writable policy is separate
// from operator root approval and the registry writable flag; neither grants
// writes alone. Stage 8D–8F intentionally does not wire any client adapter.
func (s *Service) PrepareFiles(resource Resource, share ShareResource, authorize FileAuthorizer, reserve FileReservation) (FileScope, error) {
	return s.prepareFiles(resource,share,authorize,reserve,"",nil)
}

// PrepareFilesPinned additionally requires the measured physical share identity
// for a durable transfer. Every acquisition checks that same identity.
func (s *Service) PrepareFilesPinned(resource Resource,share ShareResource,authorize FileAuthorizer,reserve FileReservation,expectedIdentity string)(FileScope,error) {
	if expectedIdentity=="" {return nil,ErrDenied}
	return s.prepareFiles(resource,share,authorize,reserve,expectedIdentity,nil)
}

func (s *Service) prepareFiles(resource Resource, share ShareResource, authorize FileAuthorizer, reserve FileReservation, expectedIdentity string, stableKey []byte) (FileScope, error) {
	d := share.Definition
	if s == nil || authorize == nil || !connectivity.ValidID(resource.ID) || resource.Revision < 1 ||
		!connectivity.ValidID(share.ID) || share.Revision < 1 || !d.Valid() || d.StorageID != resource.ID {
		return nil, ErrDenied
	}
	if _, err := New(resource.Definition, s.approved, s.protected); err != nil { return nil, err }
	if d.Writable && (!resource.Definition.Writable || !s.writable[resource.Definition.Root] || reserve == nil) {
		return nil, ErrDenied
	}
	var key [32]byte
	if stableKey!=nil {if len(stableKey)!=len(key){return nil,ErrDenied};copy(key[:],stableKey)} else if _, err := rand.Read(key[:]); err != nil { return nil, ErrUnavailable }
	block, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil { return nil, ErrUnavailable }
	cursor, err := cipher.NewGCM(block)
	if err != nil { return nil, ErrUnavailable }
	f := &fileScope{service:s,resource:resource,shareID:share.ID,shareRevision:share.Revision,prefix:d.Prefix,
		writable:d.Writable,maxBytes:min(d.Quota.MaxPendingBytes,d.Quota.MaxBytes,int64(MaxAtomicFileBytes)),authorize:authorize,reserve:reserve,cursor:cursor,expectedIdentity:expectedIdentity}
	if d.Quota.MaxClientBytes > 0 { f.maxBytes = min(f.maxBytes, d.Quota.MaxClientBytes) }
	return preparedFileScope(f)
}

func (s *fileScope) check(ctx context.Context, op FileOperation) error {
	if !op.Valid(true) { return ErrInvalidPath }
	if !op.Valid(s.writable) { return ErrDenied }
	if err := ctx.Err(); err != nil { return err }
	if err := s.authorize(ctx, op); err != nil { return err }
	return ctx.Err()
}

func (s *Service) acquireFile(id string, writer bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	active, counts, global, perResource := &s.activeDirectories, s.directories, GlobalDirectoryLimit, ResourceDirectoryLimit
	if writer { active, counts, global, perResource = &s.activeWriters, s.writers, GlobalWriterLimit, ResourceWriterLimit }
	if *active >= global || counts[id] >= perResource { return false }
	(*active)++
	counts[id]++
	return true
}

func (s *Service) releaseFile(id string, writer bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	active, counts := &s.activeDirectories, s.directories
	if writer { active, counts = &s.activeWriters, s.writers }
	(*active)--
	counts[id]--
	if counts[id] == 0 { delete(counts,id) }
}

// PrepareFilesWithCursor allows the trusted manager to derive a stable cursor
// key for one exact principal and revision tuple across requests.
func(s *Service) PrepareFilesWithCursor(r Resource,sh ShareResource,authorize FileAuthorizer,reserve FileReservation,key []byte)(FileScope,error){
	if len(key)!=32{return nil,ErrDenied}
	return s.prepareFiles(r,sh,authorize,reserve,"",key)
}
