package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

func TestStorageScopePolicy(t *testing.T) {
	ctx := context.Background()
	s, err := NewService([]string{"/srv/maps"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resource := Resource{ID: "maps", Revision: 1, Definition: connectivity.Storage{Root: "/srv/maps"}}
	calls := 0
	scope, err := s.PrepareRead(resource, "regional", func(context.Context, string) error { calls++; return ErrDenied })
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"regional-other/a", "other/a", "regional"} {
		if _, err := scope.Open(ctx, name); !errors.Is(err, ErrDenied) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if calls != 0 {
		t.Fatal("out-of-scope operation reached authorizer")
	}
	if _, err := scope.Stat(ctx, "regional/a"); !errors.Is(err, ErrDenied) || calls != 1 {
		t.Fatalf("live stat authorization: %v %d", err, calls)
	}
	if _, err := scope.Open(ctx, "regional/../a"); !errors.Is(err, ErrInvalidPath) {
		t.Fatal(err)
	}
	for _, root := range []string{"/var/lib/conflux-updater/releases", "/var/lib/private", "/var/cache/conflux", "/var/lib"} {
		if _, err := NewService([]string{root}, nil); !errors.Is(err, ErrDenied) {
			t.Fatalf("protected root %s: %v", root, err)
		}
	}
	if _, err := NewService([]string{"/srv/maps", "/srv/maps"}, nil); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
}

func TestStorageReaderBudgets(t *testing.T) {
	s, err := NewService(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c", "d"} {
		for i := 0; i < ResourceReaderLimit; i++ {
			if !s.acquire(id) {
				t.Fatal("early resource limit")
			}
		}
		if s.acquire(id) {
			t.Fatal("resource budget exceeded")
		}
	}
	if s.acquire("e") {
		t.Fatal("global budget exceeded")
	}
	s.release("a")
	if !s.acquire("e") {
		t.Fatal("released slot not reusable")
	}
	s.release("e")
	for _, id := range []string{"a", "b", "c", "d"} {
		for s.readers[id] > 0 {
			s.release(id)
		}
	}
	if s.active != 0 || len(s.readers) != 0 {
		t.Fatal("reader accounting leaked")
	}
}
