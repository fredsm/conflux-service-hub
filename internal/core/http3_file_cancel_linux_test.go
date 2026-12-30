//go:build linux

package core

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Partial upload must never become a visible object. Cancel after the
// transport consumes a prefix, then check that subsequent requests still work.
func cancelH3FileUpload(t *testing.T, client *http.Client, url, token string, dav bool, root string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rd, wr := io.Pipe()
	defer rd.Close()
	defer wr.Close()
	req, err := http.NewRequestWithContext(ctx, "PUT", url, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 512 << 10
	if dav {
		req.SetBasicAuth("watch", token)
	} else {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	done := make(chan error, 1)
	go func() {
		res, e := client.Do(req)
		if res != nil {
			res.Body.Close()
		}
		done <- e
	}()
	wrote := make(chan error, 1)
	go func() { _, e := io.WriteString(wr, strings.Repeat("x", 64<<10)); wrote <- e }()
	select {
	case e := <-wrote:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("upload did not start")
	}
	cancel()
	_ = wr.CloseWithError(context.Canceled)
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("canceled upload succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upload did not cancel")
	}
	if _, e := os.Stat(filepath.Join(root, "interrupted")); !os.IsNotExist(e) {
		t.Fatalf("partial file visible: %v", e)
	}
}
