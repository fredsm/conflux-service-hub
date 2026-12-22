package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type agentListener struct {
	listener net.Listener
	pair     tls.Certificate
	roots    *x509.CertPool
}

func openAgentListener(addr, cert, key, ca string) (*agentListener, error) {
	if addr == "" {
		if cert != "" || key != "" || ca != "" {
			return nil, remoteagent.ErrInvalid
		}
		return nil, nil
	}
	a, e := netip.ParseAddrPort(addr)
	if e != nil || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || a.Addr().Zone() != "" || a.Port() == 0 || cert == "" || key == "" || ca == "" {
		return nil, remoteagent.ErrInvalid
	}
	pair, e := remoteagent.LoadPair(cert, key)
	if e != nil {
		return nil, e
	}
	now := time.Now()
	if pair.Leaf == nil || now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) || !slices.Contains(pair.Leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || pair.Leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, remoteagent.ErrInvalid
	}
	roots, e := remoteagent.LoadTrust(ca, time.Now())
	if e != nil {
		return nil, e
	}
	l, e := net.Listen("tcp", a.String())
	if e != nil {
		return nil, e
	}
	return &agentListener{listener: l, pair: pair, roots: roots}, nil
}
func (a *agentListener) server(db *store.Store) *http.Server {
	handler := remoteagent.Handler(a.roots, func(ctx context.Context, state *tls.ConnectionState, h remoteagent.Heartbeat, now time.Time) (remoteagent.Ack, error) {
		return db.RecordAgentHeartbeat(ctx, state, h, a.roots, now)
	})
	return &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: remoteagent.ServerTLS(a.pair, a.roots), TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
}
