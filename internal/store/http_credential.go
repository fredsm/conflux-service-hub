package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

var bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// credentialHeader parses only the typed Vault value. Errors never include
// the value or an HTTP header. No credential is stored in Flux configuration.
func credentialHeader(s flux.HTTPSettings, value []byte) (string, []byte, error) {
	switch s.AuthMode {
	case "basic":
		var pair map[string]string
		if json.Unmarshal(value, &pair) != nil || len(pair) != 2 || !validCredentialText(pair["username"]) || !validCredentialText(pair["password"]) || strings.Contains(pair["username"], ":") {
			return "", nil, ErrVaultInvalid
		}
		raw := []byte(pair["username"] + ":" + pair["password"])
		defer clear(raw)
		out := make([]byte, 6+base64.StdEncoding.EncodedLen(len(raw)))
		copy(out, "Basic ")
		base64.StdEncoding.Encode(out[6:], raw)
		return "Authorization", out, nil
	case "bearer", "api-key":
		var token string
		if json.Unmarshal(value, &token) != nil || !validCredentialText(token) || strings.TrimSpace(token) != token {
			return "", nil, ErrVaultInvalid
		}
		if s.AuthMode == "bearer" {
			if !bearerToken.MatchString(token) {
				return "", nil, ErrVaultInvalid
			}
			return "Authorization", []byte("Bearer " + token), nil
		}
		return http.CanonicalHeaderKey(s.AuthHeader), []byte(token), nil
	}
	return "", nil, ErrVaultInvalid
}
func validCredentialText(s string) bool {
	if len(s) == 0 || len(s) > 8192 {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

func (v *Vault) attachUpstreamCredential(ctx context.Context, tx *sql.Tx, client *http.Client, origin *url.URL, fluxID, method string, s flux.HTTPSettings, now time.Time) error {
	if origin.Scheme != "https" {
		return ErrDenied
	}
	r, e := validateVaultReference(ctx, tx, fluxID, s.AuthRef, now)
	if e != nil {
		return e
	}
	var kv int64
	var nonce, ct, fp []byte
	if e = tx.QueryRowContext(ctx, "SELECT r.key_version,r.nonce,r.ciphertext,k.fingerprint FROM vault_records r JOIN vault_keys k ON k.version=r.key_version WHERE r.id=? AND r.version=?", r.ID, r.Version).Scan(&kv, &nonce, &ct, &fp); e != nil {
		return vault.ErrKey
	}
	key, e := v.keys.Load(kv, fp)
	if e != nil {
		return e
	}
	defer clear(key)
	secret, e := vault.Open(key, r.ID, r.Type, r.Version, kv, nonce, ct)
	if e != nil {
		return e
	}
	defer clear(secret)
	name, value, e := credentialHeader(s, secret)
	if e != nil {
		return e
	}
	if e = audit(ctx, tx, now, "flux", fluxID, "vault.resolve", r.ID, "success"); e != nil {
		clear(value)
		return e
	}
	client.Transport = &credentialTransport{inner: client.Transport, origin: *origin, method: method, name: name, value: value}
	return nil
}

// Every request gets a new transactional snapshot. A credential-bearing
// transport is consumed once, cannot redirect or select another origin,
// and never returns the injected header in Response.Request.
type credentialTransport struct {
	mu           sync.Mutex
	inner        http.RoundTripper
	origin       url.URL
	method, name string
	value        []byte
}

func (t *credentialTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.mu.Lock()
	value := t.value
	t.value = nil
	t.mu.Unlock()
	defer clear(value)
	if len(value) == 0 || r == nil || r.URL == nil || r.URL.Scheme != t.origin.Scheme || r.URL.Host != t.origin.Host || r.Method != t.method || (r.Host != "" && r.Host != t.origin.Host) || r.URL.User != nil {
		if r != nil && r.Body != nil {
			r.Body.Close()
		}
		return nil, ErrDenied
	}
	for k := range r.Header {
		if strings.EqualFold(k, t.name) || strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
			if r.Body != nil {
				r.Body.Close()
			}
			return nil, ErrDenied
		}
	}
	outgoing := r.Clone(r.Context())
	if outgoing.Header == nil {
		outgoing.Header = make(http.Header)
	}
	outgoing.Header.Set(t.name, string(value))
	resp, e := t.inner.RoundTrip(outgoing)
	if resp != nil {
		resp.Request = r
	}
	return resp, e
}
func (t *credentialTransport) CloseIdleConnections() {
	t.mu.Lock()
	clear(t.value)
	t.value = nil
	t.mu.Unlock()
	if c, ok := t.inner.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
