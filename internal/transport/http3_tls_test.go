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
