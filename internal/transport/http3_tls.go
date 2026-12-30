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
