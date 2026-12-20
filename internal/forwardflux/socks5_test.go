package forwardflux

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

func TestSOCKS5ConnectedRelay(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	dest := l.Addr().(*net.TCPAddr).AddrPort()
	go func() {
		c, e := l.Accept()
		if e == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			b := make([]byte, 4)
			if _, e = io.ReadFull(c, b); e == nil {
				c.Write(b)
			}
		}
	}()
	client, proxy := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a := runtime.ForwardAdmission{Dial: func(ctx context.Context, target runtime.ForwardTarget, method string) (net.Conn, error) {
		if target.Host != "127.0.0.1" || target.Port != dest.Port() || method != security.SOCKS5ConnectMethod {
			return nil, errors.New("wrong authority or method")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dest.String())
	}, Check: func(context.Context, runtime.ForwardTarget, string, netip.AddrPort) error { return nil }}
	done := make(chan error, 1)
	go func() {
		done <- serveSOCKS5(ctx, proxy, flux.NetworkSettings{AllowSOCKS5: true, IdleSeconds: 3, MaxBytesPerSession: 16}, a)
	}()
	if _, e = client.Write([]byte{5, 1, 0}); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 2)
	if _, e = io.ReadFull(client, b); e != nil || b[0] != 5 || b[1] != 0 {
		t.Fatal(b, e)
	}
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:], dest.Port())
	if _, e = client.Write(req); e != nil {
		t.Fatal(e)
	}
	b = make([]byte, 10)
	if _, e = io.ReadFull(client, b); e != nil || b[1] != 0 {
		t.Fatal(b, e)
	}
	if _, e = io.WriteString(client, "echo"); e != nil {
		t.Fatal(e)
	}
	b = make([]byte, 4)
	if _, e = io.ReadFull(client, b); e != nil || string(b) != "echo" {
		t.Fatal(string(b), e)
	}
	client.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("session not reclaimed")
	}
}
func TestSOCKS5UnsupportedCommand(t *testing.T) {
	client, proxy := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveSOCKS5(ctx, proxy, flux.NetworkSettings{AllowSOCKS5: true, IdleSeconds: 2}, runtime.ForwardAdmission{})
	}()
	if _, e := client.Write([]byte{5, 1, 0}); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 2)
	if _, e := io.ReadFull(client, b); e != nil {
		t.Fatal(e)
	}
	if _, e := client.Write([]byte{5, 3, 0, 1}); e != nil {
		t.Fatal(e)
	}
	b = make([]byte, 10)
	if _, e := io.ReadFull(client, b); e != nil || b[1] != 7 {
		t.Fatal(b, e)
	}
	<-done
}
