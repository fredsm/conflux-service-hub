package transport

import "crypto/tls"

// HTTP3TLS derives a separate TLS snapshot from an already validated service
// TLS configuration. It is not a certificate/trust validator. The original
// TCP configuration, SNI gate, client identity verification and root trust
// must remain unchanged. A dynamic replacement configuration is not allowed.
func HTTP3TLS(base *tls.Config) (*tls.Config, error) {
	if base == nil || base.InsecureSkipVerify ||
		(base.MinVersion != 0 && base.MinVersion > tls.VersionTLS13) ||
		(base.MaxVersion != 0 && base.MaxVersion < tls.VersionTLS13) {
		return nil, ErrTLS
	}
	cfg := base.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"h3"}
	cfg.SessionTicketsDisabled = true
	cfg.ClientSessionCache = nil
	if gate := base.GetConfigForClient; gate != nil {
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			alternative, err := gate(hello)
			if err != nil {
				return nil, err
			}
			if alternative != nil {
				return nil, ErrTLS
			}
			return nil, nil
		}
	}
	return cfg, nil
}

// HTTP3InboundTLS is the inbound-only adapter. The caller must supply the
// Vault-derived certificate and already-fenced SNI callback. Do not allow
// the QUIC listener to weaken the registered client authentication policy.
func HTTP3InboundTLS(base *tls.Config, requireMTLS bool) (*tls.Config, error) {
	if base == nil || base.GetConfigForClient == nil || len(base.Certificates) == 0 {
		return nil, ErrTLS
	}
	for _, cert := range base.Certificates {
		if cert.Leaf == nil || cert.PrivateKey == nil || len(cert.Certificate) == 0 {
			return nil, ErrTLS
		}
	}
	if requireMTLS {
		if base.ClientAuth != tls.RequireAndVerifyClientCert || base.ClientCAs == nil || base.VerifyConnection == nil {
			return nil, ErrTLS
		}
	} else if base.ClientAuth != tls.NoClientCert || base.ClientCAs != nil {
		return nil, ErrTLS
	}
	cfg, err := HTTP3TLS(base)
	if err != nil {
		return nil, err
	}
	cfg.WrapSession = nil
	cfg.UnwrapSession = nil
	return cfg, nil
}

// ValidHTTP3Peer is a defensive check of actual post-handshake TLS state.
// Enrollment, revocation, certificate freshness, host and route scopes
// still belong to the existing Vault-backed request admission.
func ValidHTTP3Peer(state *tls.ConnectionState, requireMTLS bool) bool {
	if state == nil || !state.HandshakeComplete || state.DidResume ||
		state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h3" {
		return false
	}
	if !requireMTLS {
		return len(state.PeerCertificates) == 0 && len(state.VerifiedChains) == 0
	}
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return false
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) != 0 && chain[0] != nil && chain[0].Equal(state.PeerCertificates[0]) {
			return true
		}
	}
	return false
}
