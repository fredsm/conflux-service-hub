//go:build linux

package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

func TestSharedReadScopes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("map"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewService([]string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resource := Resource{ID: "maps", Revision: 1, Definition: connectivity.Storage{Root: dir}}
	allowed := true
	auth := func(context.Context, string) error {
		if !allowed {
			return ErrDenied
		}
		return nil
	}
	a, err := s.PrepareRead(resource, "", auth)
	if err != nil {
		t.Fatal(err)
	}
	resource.Revision++
	b, err := s.PrepareRead(resource, "", auth)
	if err != nil {
		t.Fatal(err)
	}
	var objects []Object
	defer func() {
		for _, obj := range objects {
			obj.Close()
		}
	}()
	for i := 0; i < ResourceReaderLimit; i++ {
		obj, err := a.Open(ctx, "file")
		if err != nil {
			t.Fatal(err)
		}
		objects = append(objects, obj)
	}
	if _, err = b.Open(ctx, "file"); !errors.Is(err, ErrBusy) {
		t.Fatalf("revision bypass: %v", err)
	}
	if status := s.Probe(ctx, resource); !status.Available || status.ActiveReaders != ResourceReaderLimit || status.Capabilities.Write {
		t.Fatalf("%+v", status)
	}
	objects[0].Close()
	objects[0].Close()
	if meta, err := b.Stat(ctx, "file"); err != nil || meta.Size != 3 {
		t.Fatalf("%+v %v", meta, err)
	}
	if status := s.Probe(ctx, resource); status.ActiveReaders != ResourceReaderLimit-1 {
		t.Fatalf("stat leaked or duplicate close: %+v", status)
	}
	allowed = false
	if _, err = b.Open(ctx, "file"); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
}
