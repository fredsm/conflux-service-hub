package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
)

func TestHTTP3TLSSnapshot(t *testing.T) {
	base := baseTLS()
	base.RootCAs = x509.NewCertPool()
	base.ServerName = "origin.example"
	base.ClientAuth = tls.RequireAndVerifyClientCert
	base.ClientCAs = x509.NewCertPool()
	base.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	base.SessionTicketsDisabled = false
	base.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if h.ServerName != "origin.example" {
			return nil, ErrTLS
		}
		return nil, nil
	}
	base.VerifyConnection = func(tls.ConnectionState) error { return ErrTLS }
	h3, err := HTTP3TLS(base)
	if err != nil {
		t.Fatal(err)
	}
	if h3.MinVersion != tls.VersionTLS13 || h3.MaxVersion != tls.VersionTLS13 || len(h3.NextProtos) != 1 || h3.NextProtos[0] != "h3" || !h3.SessionTicketsDisabled || h3.ClientSessionCache != nil {
		t.Fatal("unsafe H3 TLS")
	}
	if h3.RootCAs != base.RootCAs || h3.ClientCAs != base.ClientCAs || h3.ClientAuth != base.ClientAuth || h3.ServerName != base.ServerName {
		t.Fatal("TLS identity changed")
	}
	if !errors.Is(h3.VerifyConnection(tls.ConnectionState{}), ErrTLS) {
		t.Fatal("verification callback lost")
	}
	if _, err := h3.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "wrong.example"}); !errors.Is(err, ErrTLS) {
		t.Fatal("SNI gate lost")
	}
	if cfg, err := h3.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "origin.example"}); cfg != nil || err != nil {
		t.Fatal("valid SNI rejected")
	}
	if base.MinVersion != tls.VersionTLS12 || base.NextProtos[0] != "http/1.1" || base.SessionTicketsDisabled || base.ClientSessionCache == nil {
		t.Fatal("TCP snapshot changed")
	}
}

func TestHTTP3TLSRejectsUnsafeConfig(t *testing.T) {
	for _, base := range []*tls.Config{nil, {InsecureSkipVerify: true}, {MaxVersion: tls.VersionTLS12}} {
		if _, err := HTTP3TLS(base); !errors.Is(err, ErrTLS) {
			t.Fatalf("accepted %+v", base)
		}
	}
	base := baseTLS()
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return &tls.Config{}, nil }
	h3, err := HTTP3TLS(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h3.GetConfigForClient(&tls.ClientHelloInfo{}); !errors.Is(err, ErrTLS) {
		t.Fatal("alternate TLS config permitted")
	}
}

func TestHTTP3InboundAuthenticationPolicy(t *testing.T) {
	base := baseTLS()
	base.Certificates = []tls.Certificate{{Leaf: &x509.Certificate{Raw: []byte{1}}, PrivateKey: struct{}{}, Certificate: [][]byte{{1}}}}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }
	if _, err := HTTP3InboundTLS(base, false); err != nil {
		t.Fatal(err)
	}
	if _, err := HTTP3InboundTLS(base, true); !errors.Is(err, ErrTLS) {
		t.Fatal("accepted absent mTLS policy")
	}
	base.ClientAuth = tls.RequireAndVerifyClientCert
	base.ClientCAs = x509.NewCertPool()
	base.VerifyConnection = func(tls.ConnectionState) error { return nil }
	if _, err := HTTP3InboundTLS(base, true); err != nil {
		t.Fatal(err)
	}
	if _, err := HTTP3InboundTLS(base, false); !errors.Is(err, ErrTLS) {
		t.Fatal("accepted mismatched policy")
	}
	base.ClientAuth = tls.VerifyClientCertIfGiven
	if _, err := HTTP3InboundTLS(base, true); !errors.Is(err, ErrTLS) {
		t.Fatal("accepted optional mTLS")
	}
}

func TestValidHTTP3Peer(t *testing.T) {
	state := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, NegotiatedProtocol: "h3"}
	if !ValidHTTP3Peer(&state, false) || ValidHTTP3Peer(&state, true) {
		t.Fatal("token mode mismatch")
	}
	cert := &x509.Certificate{Raw: []byte{1}}
	state.PeerCertificates = []*x509.Certificate{cert}
	state.VerifiedChains = [][]*x509.Certificate{{cert}}
	if !ValidHTTP3Peer(&state, true) || ValidHTTP3Peer(&state, false) {
		t.Fatal("mTLS mode mismatch")
	}
	for name, mutate := range map[string]func(*tls.ConnectionState){
		"resumed":    func(s *tls.ConnectionState) { s.DidResume = true },
		"protocol":   func(s *tls.ConnectionState) { s.NegotiatedProtocol = "h2" },
		"version":    func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"incomplete": func(s *tls.ConnectionState) { s.HandshakeComplete = false },
		"chain":      func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		"wrong leaf": func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{{Raw: []byte{2}}}} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := state
			mutate(&bad)
			if ValidHTTP3Peer(&bad, true) {
				t.Fatal("unsafe connection accepted")
			}
		})
	}
}
