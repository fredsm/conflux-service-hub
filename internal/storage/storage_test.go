package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

func TestRootPolicy(t *testing.T) {
	for _, root := range []string{"/", "/etc", "/etc/conflux", "/var/lib", "/var/lib/conflux/cache", "/opt/conflux", "/home/user"} {
		if _, err := New(connectivity.Storage{Root: root}, []string{root}, nil); !errors.Is(err, ErrDenied) {
			t.Fatalf("approved protected path %q: %v", root, err)
		}
	}
	def := connectivity.Storage{Root: "/srv/content", Writable: true}
	if _, err := New(def, []string{"/srv"}, nil); !errors.Is(err, ErrDenied) {
		t.Fatal("ancestor approved arbitrary child")
	}
	if _, err := New(def, []string{def.Root}, []string{"/srv/content/private"}); !errors.Is(err, ErrDenied) {
		t.Fatal("protected descendant accepted")
	}
	r, err := New(def, []string{def.Root}, nil)
	if err != nil || !r.Capabilities().Read || !r.Capabilities().Seek || r.Capabilities().Write {
		t.Fatalf("capabilities %v", err)
	}
	if _, err = r.Open(context.Background(), "../secret"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("traversal %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = r.Open(ctx, "file"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel %v", err)
	}
}
