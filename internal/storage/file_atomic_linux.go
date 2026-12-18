//go:build linux

package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"golang.org/x/sys/unix"
)

type atomicStage struct {
	mu sync.Mutex
	scope *fileScope
	ctx context.Context
	op FileOperation
	extra *FileOperation
	sourceVersion *Metadata
	options AtomicWriteOptions
	root,parent int
	base string
	file *os.File
	finish func(MutationOutcome) error
	written int64
	failed error
	closed bool
}

func (s *fileScope) BeginWrite(ctx context.Context,name string,options AtomicWriteOptions) (AtomicWriter,error) {
	return s.beginWrite(ctx,name,options,nil,nil)
}

func writeOperation(name string,options AtomicWriteOptions) FileOperation {
	op := connectivity.FileCreate
	if options.Overwrite { op = connectivity.FileOverwrite }
	return FileOperation{Operation:op,Name:name}
}

func validateWriteOptions(options AtomicWriteOptions,maxBytes int64) error {
	if options.ExpectedBytes < 0 || options.ExpectedBytes > maxBytes { return ErrLimit }
	if options.Overwrite {
		if len(options.ExpectedVersion) != 64 { return ErrInvalidPath }
		if _,err := hex.DecodeString(options.ExpectedVersion); err != nil { return ErrInvalidPath }
	} else if options.ExpectedVersion != "" { return ErrInvalidPath }
	return nil
}

func destinationState(parent int,base string,options AtomicWriteOptions) (Metadata,error) {
	entry,err := entryAt(parent,base)
	if errors.Is(err,ErrNotFound) {
		if options.Overwrite { return Metadata{},ErrConflict }
		return Metadata{},nil
	}
	if err != nil { return Metadata{},err }
	if !options.Overwrite || entry.Directory || entry.Metadata.Version != options.ExpectedVersion {
		return Metadata{},ErrConflict
	}
	return entry.Metadata,nil
}

func (s *fileScope) beginWrite(ctx context.Context,name string,options AtomicWriteOptions,extra *FileOperation,sourceVersion *Metadata) (AtomicWriter,error) {
	op := writeOperation(name,options)
	if err := s.check(ctx,op); err != nil { return nil,err }
	if extra != nil {
		if sourceVersion == nil { return nil,ErrDenied }
		if err := s.check(ctx,*extra); err != nil { return nil,err }
		if err := s.check(ctx,FileOperation{Operation:connectivity.FileRead,Name:extra.Name}); err != nil { return nil,err }
	}
	if err := validateWriteOptions(options,s.maxBytes); err != nil { return nil,err }
	if !s.service.acquireFile(s.resource.ID,true) { return nil,ErrBusy }
	owned := false
	defer func(){ if !owned { s.service.releaseFile(s.resource.ID,true) } }()
	s.service.fileMu.Lock()
	defer s.service.fileMu.Unlock()
	root,err := s.openShare()
	if err != nil { return nil,err }
	defer func(){ if !owned { unix.Close(root) } }()
	parent,base,err := parentAt(root,name)
	if err != nil { return nil,err }
	defer func(){ if !owned { unix.Close(parent) } }()
	existing,err := destinationState(parent,base,options)
	if err != nil { return nil,err }
	// A backend without directory sync cannot provide the promised
	// durability; fail before allocating or publishing data.
	if err = syncDirectory(parent); err != nil { return nil,err }
	reservationOp := op
	if extra != nil { reservationOp = *extra }
	finish,err := s.reserve(ctx,ReservationRequest{Operation:reservationOp,ExpectedBytes:options.ExpectedBytes,Existing:existing})
	if err != nil { return nil,err }
	if finish == nil { return nil,ErrDenied }
	abort := func(e error)(AtomicWriter,error) { return nil,finalizeReservation(finish,MutationOutcome{},e) }
	if err = s.check(ctx,op); err != nil { return abort(err) }
	if extra != nil {
		if err = s.check(ctx,*extra); err != nil { return abort(err) }
	}
	if err = s.recheckShare(root); err != nil { return abort(err) }
	if err = recheckParent(root,parent,name); err != nil { return abort(err) }
	if _,err = destinationState(parent,base,options); err != nil { return abort(err) }
	// Never make partial content visible by name, even to an alias or CDN.
	// There is deliberately no named-file fallback on unsupported mounts.
	fd,err := unix.Openat(root,".",unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW,0600)
	if err != nil { return abort(mutationError(err)) }
	var st unix.Stat_t
	if unix.Fstat(fd,&st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 0 {
		unix.Close(fd)
		return abort(ErrDenied)
	}
	f := os.NewFile(uintptr(fd),"storage-stage")
	if f == nil { unix.Close(fd); return abort(ErrUnavailable) }
	w := &atomicStage{scope:s,ctx:ctx,op:op,extra:extra,sourceVersion:sourceVersion,options:options,root:root,parent:parent,base:base,file:f,finish:finish}
	owned = true
	return w,nil
}

func (w *atomicStage) Write(p []byte) (int,error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed { return 0,os.ErrClosed }
	if w.failed != nil { return 0,w.failed }
	if err := w.ctx.Err(); err != nil { w.failed = err; return 0,err }
	if int64(len(p)) > w.options.ExpectedBytes-w.written { w.failed = ErrLimit; return 0,w.failed }
	n,err := w.file.Write(p)
	w.written += int64(n)
	if err == nil && n != len(p) { err = io.ErrShortWrite }
	if err != nil {
		w.failed = mutationError(err)
		return n,w.failed
	}
	return n,nil
}

// closeLocked owns finalization and releases the writer slot exactly once.
func (w *atomicStage) closeLocked(outcome MutationOutcome,err error) error {
	w.closed = true
	if e := w.file.Close(); e != nil && err == nil {
		if outcome.Published { outcome.Uncertain = true; err = ErrPublicationUncertain } else { err = ErrUnavailable }
	}
	unix.Close(w.parent)
	unix.Close(w.root)
	defer w.scope.service.releaseFile(w.scope.resource.ID,true)
	return finalizeReservation(w.finish,outcome,err)
}

func (w *atomicStage) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed { return nil }
	return w.closeLocked(MutationOutcome{},nil)
}

// Open/create the reserved private directory only for replacement publication.
// Incomplete data always remains anonymous. A crash can leave a completed
// internal link here; it is never exposed by a client-facing path.
func publicationDir(root int) (int,error) {
	err := unix.Mkdirat(root,connectivity.FileStagingName,0700)
	if err != nil && !errors.Is(err,unix.EEXIST) { return -1,mutationError(err) }
	fd,err := dirAt(root,connectivity.FileStagingName)
	if err != nil { return -1,err }
	var st unix.Stat_t
	if unix.Fstat(fd,&st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return -1,ErrDenied
	}
	if err = syncDirectory(root); err != nil { unix.Close(fd); return -1,err }
	return fd,nil
}

func linkAnonymous(fd,target int,name string) error {
	// Resolve only our own already pinned anonymous descriptor. The proc
	// variant works for an unprivileged service without CAP_DAC_READ_SEARCH.
	return unix.Linkat(unix.AT_FDCWD,fmt.Sprintf("/proc/self/fd/%d",fd),target,name,unix.AT_SYMLINK_FOLLOW)
}

func (w *atomicStage) guard(ctx context.Context) error {
	if err := w.ctx.Err(); err != nil { return err }
	if err := w.scope.check(ctx,w.op); err != nil { return err }
	if w.extra != nil {
		if err := w.scope.check(ctx,*w.extra); err != nil { return err }
		if err := w.scope.check(ctx,FileOperation{Operation:connectivity.FileRead,Name:w.extra.Name}); err != nil { return err }
	}
	if err := w.scope.recheckShare(w.root); err != nil { return err }
	if w.extra != nil {
		source,e := entryAt(w.root,w.extra.Name)
		if e != nil { return e }
		if source.Directory || w.sourceVersion == nil || source.Metadata != *w.sourceVersion { return ErrConflict }
	}
	if err := recheckParent(w.root,w.parent,w.op.Name); err != nil { return err }
	_,err := destinationState(w.parent,w.base,w.options)
	return err
}

func (w *atomicStage) Commit(ctx context.Context) (result Metadata,err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed { return Metadata{},os.ErrClosed }
	var outcome MutationOutcome
	defer func(){ err = w.closeLocked(outcome,err) }()
	if w.failed != nil { return Metadata{},w.failed }
	if w.written != w.options.ExpectedBytes { return Metadata{},ErrConflict }
	if err = w.guard(ctx); err != nil { return Metadata{},err }
	if err = w.file.Sync(); err != nil { return Metadata{},mutationError(err) }
	var st unix.Stat_t
	fd := int(w.file.Fd())
	if unix.Fstat(fd,&st) != nil || st.Size != w.written || st.Nlink != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return Metadata{},ErrDenied
	}
	w.scope.service.fileMu.Lock()
	defer w.scope.service.fileMu.Unlock()
	if err = w.guard(ctx); err != nil { return Metadata{},err }
	if w.options.Overwrite {
		stage,e := publicationDir(w.root)
		if e != nil { return Metadata{},e }
		defer unix.Close(stage)
		var nonce [16]byte
		if _,e = rand.Read(nonce[:]); e != nil { return Metadata{},ErrUnavailable }
		name := hex.EncodeToString(nonce[:])
		if e = linkAnonymous(fd,stage,name); e != nil {
			if uncertainMutation(e) { outcome.Uncertain = true; return Metadata{},ErrPublicationUncertain }
			return Metadata{},mutationError(e)
		}
		// This link is complete, private and fenced by all reader APIs.
		linked := true
		defer func(){
			if linked {
				if e := unix.Unlinkat(stage,name,0); e != nil && !errors.Is(e,unix.ENOENT) {
					outcome.Uncertain = true; err = ErrPublicationUncertain
				}
			}
		}()
		if err = syncDirectory(stage); err != nil { return Metadata{},err }
		if err = w.guard(ctx); err != nil { return Metadata{},err }
		e = unix.Renameat2(stage,name,w.parent,w.base,0)
		if e != nil {
			if uncertainMutation(e) { outcome.Uncertain = true; return Metadata{},ErrPublicationUncertain }
			return Metadata{},mutationError(e)
		}
		linked = false
		outcome.Published = true
		if err = syncDirectory(stage); err != nil { outcome.Uncertain = true; return Metadata{},ErrPublicationUncertain }
	} else {
		// linkat is atomic and refuses an existing destination.
		if e := linkAnonymous(fd,w.parent,w.base); e != nil {
			if uncertainMutation(e) { outcome.Uncertain = true; return Metadata{},ErrPublicationUncertain }
			return Metadata{},mutationError(e)
		}
		outcome.Published = true
	}
	if unix.Fstat(fd,&st) != nil || st.Nlink != 1 || st.Size != w.written {
		outcome.Uncertain = true
		return Metadata{},ErrPublicationUncertain
	}
	outcome.Metadata = metadataForStat(st)
	if err = syncDirectory(w.parent); err != nil { outcome.Uncertain = true; return Metadata{},ErrPublicationUncertain }
	return outcome.Metadata,nil
}
