package netstream

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestRelayActivityExtendsIdleDeadline(t *testing.T) {
	client, in := pair(t)
	out, server := pair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := Relay(ctx, in, out, 500*time.Millisecond, 64); done <- err }()
	_ = server.SetReadDeadline(time.Now().Add(4 * time.Second))
	_ = client.SetWriteDeadline(time.Now().Add(4 * time.Second))
	for i := 0; i < 4; i++ {
		if _, err := client.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(server, b[:]); err != nil || b[0] != byte(i) {
			t.Fatal(b, err)
		}
		if i < 3 {
			time.Sleep(200 * time.Millisecond)
		}
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrIdle) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("relay did not expire after traffic stopped")
	}
}
