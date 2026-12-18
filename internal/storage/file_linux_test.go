//go:build linux

package storage

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"golang.org/x/sys/unix"
)

func fileScopeFixture(t *testing.T, auth FileAuthorizer, outcomes *[]MutationOutcome) (*Service,FileScope,string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root,"share"),0700); err != nil { t.Fatal(err) }
	s,err := NewServiceWithWritableRoots([]string{root},[]string{root},nil)
	if err != nil { t.Fatal(err) }
	resource := Resource{ID:"root",Revision:1,Definition:connectivity.Storage{Root:root,Writable:true}}
	share := ShareResource{ID:"share",Revision:1,Definition:connectivity.FileShare{StorageID:"root",Prefix:"share",Writable:true,
		Quota:connectivity.FileQuota{MaxBytes:1<<30,MaxPendingBytes:1<<28,MaxFiles:1000}}}
	f,err := s.PrepareFiles(resource,share,auth,func(context.Context,ReservationRequest)(func(MutationOutcome)error,error) {
		return func(o MutationOutcome)error { *outcomes = append(*outcomes,o); return nil },nil
	})
	if err != nil { t.Fatal(err) }
	return s,f,root
}

func TestFileScopeDirectoryAndPermissions(t *testing.T) {
	ctx := context.Background()
	var outcomes []MutationOutcome
	s,f,root := fileScopeFixture(t,func(_ context.Context,op FileOperation)error {
		if strings.HasPrefix(op.Name,"private") { return ErrDenied }
		return nil
	},&outcomes)
	dir := filepath.Join(root,"share")
	for _,name := range []string{"a.txt","b space.txt","café.txt","private.txt"} {
		if err := os.WriteFile(filepath.Join(dir,name),[]byte(name),0600); err != nil { t.Fatal(err) }
	}
	if err := os.Symlink(filepath.Join(dir,"a.txt"),filepath.Join(dir,"link")); err != nil { t.Fatal(err) }
	if err := os.Mkdir(filepath.Join(dir,connectivity.FileStagingName),0700); err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(dir,connectivity.FileStagingName,"secret"),[]byte("hidden"),0600); err != nil { t.Fatal(err) }
	p,err := f.List(ctx,"","",2)
	if err != nil || len(p.Entries) != 2 || p.Entries[0].Name != "a.txt" || p.Entries[1].Name != "b space.txt" || p.NextCursor == "" { t.Fatalf("first page: %+v %v",p,err) }
	q,err := f.List(ctx,"",p.NextCursor,2)
	if err != nil || len(q.Entries) != 1 || q.Entries[0].Name != "café.txt" || q.NextCursor != "" { t.Fatalf("second page: %+v %v",q,err) }
	if _,err = f.List(ctx,"","tampered",2); err == nil { t.Fatal("invalid cursor") }
	if _,err = f.List(ctx,"","",MaxDirectoryPage+1); !errors.Is(err,ErrLimit) { t.Fatal(err) }
	for _,name := range []string{"../outside","link","private.txt",".conflux-staging/secret",".CONFLUX-STAGING/secret","a%2ftxt"} {
		if o,e := f.Open(ctx,name); e == nil { o.Close(); t.Fatalf("opened %q",name) }
	}
	obj,err := f.Open(ctx,"café.txt")
	if err != nil { t.Fatal(err) }
	b,err := io.ReadAll(obj)
	obj.Close()
	if err != nil || string(b) != "café.txt" { t.Fatalf("%q %v",b,err) }
	r,err := New(connectivity.Storage{Root:root},[]string{root},nil)
	if err != nil { t.Fatal(err) }
	if obj,err = r.Open(ctx,"share/.conflux-staging/secret"); err == nil { obj.Close(); t.Fatal("CDN stage read") }
	if _,err = New(connectivity.Storage{Root:filepath.Join(dir,connectivity.FileStagingName)},[]string{filepath.Join(dir,connectivity.FileStagingName)},nil); !errors.Is(err,ErrDenied) { t.Fatalf("staging root: %v",err) }
	if err = os.WriteFile(filepath.Join(dir,"new"),[]byte("new"),0600); err != nil { t.Fatal(err) }
	if _,err = f.List(ctx,"",p.NextCursor,2); !errors.Is(err,ErrConflict) { t.Fatalf("stale cursor: %v",err) }
	if s.active != 0 || s.activeDirectories != 0 { t.Fatal("reader leak") }
}

func TestFileScopeMutationAndBoundaries(t *testing.T) {
	ctx := context.Background()
	var outcomes []MutationOutcome
	_,f,root := fileScopeFixture(t,func(_ context.Context,op FileOperation)error{
		if op.Name == "blocked" || op.Destination == "blocked" { return ErrDenied }
		return nil
	},&outcomes)
	dir := filepath.Join(root,"share")
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileMkdir,Name:"folder"}); err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(dir,"folder","file"),[]byte("source"),0600); err != nil { t.Fatal(err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileRename,Name:"folder",Destination:"other"}); !errors.Is(err,ErrConflict) { t.Fatalf("populated rename: %v",err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileRmdir,Name:"folder"}); !errors.Is(err,ErrConflict) { t.Fatalf("populated remove: %v",err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileRename,Name:"folder/file",Destination:"blocked"}); !errors.Is(err,ErrDenied) { t.Fatal(err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileRename,Name:"folder/file",Destination:"file"}); err != nil { t.Fatal(err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileRename,Name:"folder",Destination:"empty"}); err != nil { t.Fatal(err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileRmdir,Name:"empty"}); err != nil { t.Fatal(err) }
	if err := os.Link(filepath.Join(dir,"file"),filepath.Join(dir,"hard")); err != nil { t.Fatal(err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileDelete,Name:"hard"}); !errors.Is(err,ErrDenied) { t.Fatalf("hard link: %v",err) }
	if err := os.Remove(filepath.Join(dir,"hard")); err != nil { t.Fatal(err) }
	if err := unix.Mkfifo(filepath.Join(dir,"fifo"),0600); err != nil { t.Fatal(err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileDelete,Name:"fifo"}); !errors.Is(err,ErrDenied) { t.Fatalf("special file: %v",err) }
	if err := f.Mutate(ctx,FileOperation{Operation:connectivity.FileDelete,Name:"file"}); err != nil { t.Fatal(err) }
	if _,err := os.Stat(filepath.Join(dir,"file")); !os.IsNotExist(err) { t.Fatal("not removed") }
	if len(outcomes) < 5 { t.Fatal("mutations not accounted") }
}

func TestAtomicStagePublicationAndCDNVersion(t *testing.T) {
	ctx := context.Background()
	var outcomes []MutationOutcome
	allowed := true
	s,f,root := fileScopeFixture(t,func(context.Context,FileOperation)error{ if !allowed { return ErrDenied }; return nil },&outcomes)
	dir := filepath.Join(root,"share")
	if err := os.WriteFile(filepath.Join(dir,"map"),[]byte("old"),0600); err != nil { t.Fatal(err) }
	// The established CDN read scope remains pinned to the old inode.
	r,err := s.PrepareRead(Resource{ID:"root",Revision:1,Definition:connectivity.Storage{Root:root}},"share",func(context.Context,string)error{return nil})
	if err != nil { t.Fatal(err) }
	old,err := r.Open(ctx,"share/map")
	if err != nil { t.Fatal(err) }
	defer old.Close()
	w,err := f.BeginWrite(ctx,"map",AtomicWriteOptions{ExpectedBytes:3,Overwrite:true,ExpectedVersion:old.Metadata().Version})
	if errors.Is(err,ErrUnsupported) { t.Skip("filesystem lacks anonymous staging support") }
	if err != nil { t.Fatal(err) }
	defer w.Close()
	if _,err = w.Write([]byte("new")); err != nil { t.Fatal(err) }
	if b,err := os.ReadFile(filepath.Join(dir,"map")); err != nil || string(b) != "old" { t.Fatalf("partial publication: %q %v",b,err) }
	meta,err := w.Commit(ctx)
	if err != nil { t.Fatal(err) }
	if meta.Version == old.Metadata().Version || meta.Size != 3 { t.Fatal("version unchanged") }
	newObj,err := r.Open(ctx,"share/map")
	if err != nil { t.Fatal(err) }
	b,err := io.ReadAll(newObj)
	newObj.Close()
	if err != nil || string(b) != "new" { t.Fatalf("new file: %q %v",b,err) }
	b,err = io.ReadAll(old)
	if err != nil || string(b) != "old" { t.Fatalf("old descriptor: %q %v",b,err) }
	if _,err = f.BeginWrite(ctx,"map",AtomicWriteOptions{ExpectedBytes:3,Overwrite:true,ExpectedVersion:old.Metadata().Version}); !errors.Is(err,ErrConflict) { t.Fatal("stale overwrite accepted") }
	if _,err = f.BeginWrite(ctx,"map",AtomicWriteOptions{ExpectedBytes:3}); !errors.Is(err,ErrConflict) { t.Fatal("implicit overwrite") }

	w,err = f.BeginWrite(ctx,"partial",AtomicWriteOptions{ExpectedBytes:5})
	if err != nil { t.Fatal(err) }
	if _,err = w.Write([]byte("abc")); err != nil { t.Fatal(err) }
	if _,err = w.Commit(ctx); !errors.Is(err,ErrConflict) { t.Fatalf("partial commit: %v",err) }
	if _,err = os.Stat(filepath.Join(dir,"partial")); !os.IsNotExist(err) { t.Fatal("partial path exists") }

	w,err = f.BeginWrite(ctx,"revoked",AtomicWriteOptions{ExpectedBytes:3})
	if err != nil { t.Fatal(err) }
	if _,err = w.Write([]byte("abc")); err != nil { t.Fatal(err) }
	allowed = false
	if _,err = w.Commit(ctx); !errors.Is(err,ErrDenied) { t.Fatalf("revoked commit: %v",err) }
	allowed = true
	if _,err = os.Stat(filepath.Join(dir,"revoked")); !os.IsNotExist(err) { t.Fatal("revoked path exists") }

	w,err = f.BeginWrite(ctx,"canceled",AtomicWriteOptions{ExpectedBytes:3})
	if err != nil { t.Fatal(err) }
	if _,err = w.Write([]byte("abc")); err != nil { t.Fatal(err) }
	if err = w.Close(); err != nil { t.Fatal(err) }
	if err = w.Close(); err != nil { t.Fatal(err) }
	if _,err = os.Stat(filepath.Join(dir,"canceled")); !os.IsNotExist(err) { t.Fatal("canceled path exists") }

	if err = f.Mutate(ctx,FileOperation{Operation:connectivity.FileCopy,Name:"map",Destination:"copy"}); err != nil { t.Fatal(err) }
	if b,err = os.ReadFile(filepath.Join(dir,"copy")); err != nil || string(b) != "new" { t.Fatalf("copy: %q %v",b,err) }
	if len(outcomes) != 5 || !outcomes[0].Published || outcomes[1].Published || outcomes[2].Published || outcomes[3].Published || !outcomes[4].Published {
		t.Fatalf("reservation outcomes %+v",outcomes)
	}
	if s.activeWriters != 0 { t.Fatal("writer slot leak") }
}

func TestAtomicStageParentReplacement(t *testing.T) {
	ctx := context.Background()
	var outcomes []MutationOutcome
	s,f,root := fileScopeFixture(t,func(context.Context,FileOperation)error{return nil},&outcomes)
	dir := filepath.Join(root,"share")
	if err := os.Mkdir(filepath.Join(dir,"folder"),0700); err != nil { t.Fatal(err) }
	w,err := f.BeginWrite(ctx,"folder/file",AtomicWriteOptions{ExpectedBytes:1})
	if errors.Is(err,ErrUnsupported) { t.Skip("filesystem lacks anonymous staging support") }
	if err != nil { t.Fatal(err) }
	defer w.Close()
	if _,err = w.Write([]byte("x")); err != nil { t.Fatal(err) }
	if err = os.Rename(filepath.Join(dir,"folder"),filepath.Join(dir,"old")); err != nil { t.Fatal(err) }
	if err = os.Mkdir(filepath.Join(dir,"folder"),0700); err != nil { t.Fatal(err) }
	if _,err = w.Commit(ctx); !errors.Is(err,ErrConflict) { t.Fatalf("parent replacement: %v",err) }
	for _,name := range []string{"folder/file","old/file"} {
		if _,err = os.Stat(filepath.Join(dir,name)); !os.IsNotExist(err) { t.Fatal("unexpected publication",name) }
	}
	if s.activeWriters != 0 || len(outcomes) != 1 || outcomes[0].Published { t.Fatalf("leaked reservation: %+v",outcomes) }
}

func TestAtomicStageSizeAndDestinationRace(t *testing.T) {
	ctx := context.Background()
	var outcomes []MutationOutcome
	s,f,root := fileScopeFixture(t,func(context.Context,FileOperation)error{return nil},&outcomes)
	dir := filepath.Join(root,"share")
	w,err := f.BeginWrite(ctx,"oversized",AtomicWriteOptions{ExpectedBytes:1})
	if errors.Is(err,ErrUnsupported) { t.Skip("filesystem lacks anonymous staging support") }
	if err != nil { t.Fatal(err) }
	if n,err := w.Write([]byte("too big")); n != 0 || !errors.Is(err,ErrLimit) { t.Fatalf("oversized write: %d %v",n,err) }
	if _,err = w.Commit(ctx); !errors.Is(err,ErrLimit) { t.Fatalf("failed stage committed: %v",err) }
	if _,err = os.Stat(filepath.Join(dir,"oversized")); !os.IsNotExist(err) { t.Fatal("oversized target visible") }

	w,err = f.BeginWrite(ctx,"race",AtomicWriteOptions{ExpectedBytes:1})
	if err != nil { t.Fatal(err) }
	if _,err = w.Write([]byte("x")); err != nil { t.Fatal(err) }
	if err = os.WriteFile(filepath.Join(dir,"race"),[]byte("winner"),0600); err != nil { t.Fatal(err) }
	if _,err = w.Commit(ctx); !errors.Is(err,ErrConflict) { t.Fatalf("concurrent target: %v",err) }
	if b,err := os.ReadFile(filepath.Join(dir,"race")); err != nil || string(b) != "winner" { t.Fatalf("target changed: %q %v",b,err) }

	w,err = f.BeginWrite(ctx,"empty",AtomicWriteOptions{ExpectedBytes:0})
	if err != nil { t.Fatal(err) }
	if meta,err := w.Commit(ctx); err != nil || meta.Size != 0 { t.Fatalf("empty publication: %+v %v",meta,err) }
	if s.activeWriters != 0 || len(outcomes) != 3 || outcomes[0].Published || outcomes[1].Published || !outcomes[2].Published {
		t.Fatalf("unexpected reservations %+v",outcomes)
	}
}
