//go:build linux

package storage

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"golang.org/x/sys/unix"
)

func absentAt(parent int,name string) error {
	_,err := entryAt(parent,name)
	if errors.Is(err,ErrNotFound) { return nil }
	if err != nil { return err }
	return ErrConflict
}

func emptyDirectoryAt(parent int,name string) error {
	fd,err := dirAt(parent,name)
	if err != nil { return err }
	dir := os.NewFile(uintptr(fd),"storage-directory")
	defer dir.Close()
	names,err := dir.Readdirnames(1)
	if len(names) != 0 { return ErrConflict }
	if err != nil && !errors.Is(err,io.EOF) { return ErrUnavailable }
	return nil
}

func (s *fileScope) Mutate(ctx context.Context,op FileOperation) error {
	if !connectivity.FileMutation(op.Operation) || op.Operation == connectivity.FileCreate || op.Operation == connectivity.FileOverwrite {
		return ErrInvalidPath
	}
	if err := s.check(ctx,op); err != nil { return err }
	if op.Operation == connectivity.FileCopy { return s.copy(ctx,op) }
	if !s.service.acquireFile(s.resource.ID,true) { return ErrBusy }
	defer s.service.releaseFile(s.resource.ID,true)
	return s.mutateOne(ctx,op)
}

func (s *fileScope) copy(ctx context.Context,op FileOperation) error {
	// The composite operation additionally requires read and create
	// permission. The atomic writer rechecks both copy endpoints at commit.
	source,err := s.Open(ctx,op.Name)
	if err != nil { return err }
	defer source.Close()
	meta := source.Metadata()
	stage,err := s.beginWrite(ctx,op.Destination,AtomicWriteOptions{ExpectedBytes:meta.Size},&op,&meta)
	if err != nil { return err }
	defer stage.Close()
	n,err := io.CopyBuffer(stage,io.LimitReader(source,meta.Size),make([]byte,64<<10))
	if err != nil { return err }
	if n != meta.Size { return ErrConflict }
	// A fresh secure open detects source replacement before publication.
	current,err := s.Open(ctx,op.Name)
	if err != nil { return err }
	changed := current.Metadata() != meta
	if err = current.Close(); err != nil { return ErrUnavailable }
	if changed { return ErrConflict }
	_,err = stage.Commit(ctx)
	return err
}

func (s *fileScope) mutateOne(ctx context.Context,op FileOperation) (err error) {
	s.service.fileMu.Lock()
	defer s.service.fileMu.Unlock()
	root,err := s.openShare()
	if err != nil { return err }
	defer unix.Close(root)
	parent,base,err := parentAt(root,op.Name)
	if err != nil { return err }
	defer unix.Close(parent)
	var existing DirectoryEntry
	if op.Operation == connectivity.FileMkdir {
		if err = absentAt(parent,base); err != nil { return err }
	} else {
		existing,err = entryAt(parent,base)
		if err != nil { return err }
	}
	var dest = -1
	var dstBase string
	var destinationGuard FileOperation
	switch op.Operation {
	case connectivity.FileMkdir:
	case connectivity.FileDelete:
		if existing.Directory { return ErrDenied }
	case connectivity.FileRmdir:
		if !existing.Directory { return ErrDenied }
	case connectivity.FileRename:
		dest,dstBase,err = parentAt(root,op.Destination)
		if err != nil { return err }
		defer unix.Close(dest)
		if err = absentAt(dest,dstBase); err != nil { return err }
		guard := connectivity.FileCreate
		if existing.Directory {
			// Moving a populated subtree can change the visibility of
			// descendants with independent grants. Only empty directories
			// can be renamed until subtree authorization exists.
			if err = emptyDirectoryAt(parent,base); err != nil { return err }
			guard = connectivity.FileMkdir
		}
		destinationGuard = FileOperation{Operation:guard,Name:op.Destination}
		if err = s.check(ctx,destinationGuard); err != nil { return err }
	default:
		return ErrInvalidPath
	}
	if err = syncDirectory(parent); err != nil { return err }
	if dest >= 0 {
		if err = syncDirectory(dest); err != nil { return err }
	}
	finish,err := s.reserve(ctx,ReservationRequest{Operation:op,Existing:existing.Metadata,ExistingDirectory:existing.Directory})
	if err != nil { return err }
	if finish == nil { return ErrDenied }
	var outcome MutationOutcome
	defer func(){ err = finalizeReservation(finish,outcome,err) }()
	// Recheck permission, root identity and the observed objects after
	// the reservation and immediately before the descriptor-relative change.
	if err = s.check(ctx,op); err != nil { return err }
	if err = s.recheckShare(root); err != nil { return err }
	if err = recheckParent(root,parent,op.Name); err != nil { return err }
	if op.Operation == connectivity.FileMkdir {
		if err = absentAt(parent,base); err != nil { return err }
	} else {
		current,e := entryAt(parent,base)
		if e != nil { return e }
		if current != existing { return ErrConflict }
	}
	if dest >= 0 {
		if err = s.check(ctx,destinationGuard); err != nil { return err }
		if err = recheckParent(root,dest,op.Destination); err != nil { return err }
		if err = absentAt(dest,dstBase); err != nil { return err }
		if existing.Directory {
			if err = emptyDirectoryAt(parent,base); err != nil { return err }
		}
	}
	switch op.Operation {
	case connectivity.FileMkdir:
		err = unix.Mkdirat(parent,base,0700)
	case connectivity.FileDelete:
		err = unix.Unlinkat(parent,base,0)
	case connectivity.FileRmdir:
		err = unix.Unlinkat(parent,base,unix.AT_REMOVEDIR)
	case connectivity.FileRename:
		err = unix.Renameat2(parent,base,dest,dstBase,unix.RENAME_NOREPLACE)
	}
	if err != nil {
		if uncertainMutation(err) { outcome.Uncertain = true; return ErrPublicationUncertain }
		return mutationError(err)
	}
	outcome.Published = true
	if op.Operation == connectivity.FileMkdir || op.Operation == connectivity.FileRename {
		fd,name := parent,base
		if dest >= 0 { fd,name = dest,dstBase }
		entry,e := entryAt(fd,name)
		if e != nil { outcome.Uncertain = true; return ErrPublicationUncertain }
		outcome.Metadata = entry.Metadata
	}
	if err = syncDirectory(parent); err != nil { outcome.Uncertain = true; return ErrPublicationUncertain }
	if dest >= 0 {
		if err = syncDirectory(dest); err != nil { outcome.Uncertain = true; return ErrPublicationUncertain }
	}
	return nil
}
