package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

func TestWriteRootAndReservationGate(t *testing.T) {
	root := "/srv/files"
	resource := Resource{ID:"root",Revision:1,Definition:connectivity.Storage{Root:root,Writable:true}}
	share := ShareResource{ID:"share",Revision:1,Definition:connectivity.FileShare{StorageID:"root",Writable:true,
		Quota:connectivity.FileQuota{MaxBytes:1024,MaxFiles:10,MaxPendingBytes:512}}}
	auth := func(context.Context,FileOperation)error{return nil}
	reserve := func(context.Context,ReservationRequest)(func(MutationOutcome)error,error){return func(MutationOutcome)error{return nil},nil}
	s,err := NewService([]string{root},nil)
	if err != nil { t.Fatal(err) }
	if _,err = s.PrepareFiles(resource,share,auth,reserve); !errors.Is(err,ErrDenied) { t.Fatalf("metadata write grant: %v",err) }
	if _,err = NewServiceWithWritableRoots([]string{root},[]string{"/srv/other"},nil); !errors.Is(err,ErrDenied) { t.Fatal("unapproved write root") }
	s,err = NewServiceWithWritableRoots([]string{root},[]string{root},nil)
	if err != nil { t.Fatal(err) }
	if _,err = s.PrepareFiles(resource,share,auth,nil); !errors.Is(err,ErrDenied) { t.Fatal("nil reservation") }
	if _,err = s.PrepareFiles(resource,share,nil,reserve); !errors.Is(err,ErrDenied) { t.Fatal("nil authorizer") }
	for i:=0;i<ResourceWriterLimit;i++ {
		if !s.acquireFile(resource.ID,true) { t.Fatal("writer limit early") }
	}
	if s.acquireFile(resource.ID,true) { t.Fatal("writer limit exceeded") }
	if !s.acquireFile(resource.ID,false) || !s.acquire(resource.ID) { t.Fatal("writer starved independent readers") }
	s.releaseFile(resource.ID,false);s.release(resource.ID)
	for i:=0;i<ResourceWriterLimit;i++ { s.releaseFile(resource.ID,true) }
	if s.activeWriters != 0 || len(s.writers) != 0 { t.Fatal("writer leak") }
}
