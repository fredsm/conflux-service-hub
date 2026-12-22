package remoteagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
)

func readMaterial(path string, private bool) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > tlsmaterial.MaxMaterial || (private && info.Mode().Perm()&0077 != 0) {
		return nil, ErrInvalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, ErrInvalid
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(info, opened) || (private && opened.Mode().Perm()&0077 != 0) {
		return nil, ErrInvalid
	}
	raw, e := io.ReadAll(io.LimitReader(f, tlsmaterial.MaxMaterial+1))
	if e != nil || len(raw) > tlsmaterial.MaxMaterial || len(raw) == 0 {
		return nil, ErrInvalid
	}
	return raw, nil
}
func LoadTrust(file string, now time.Time) (*x509.CertPool, error) {
	b, e := readMaterial(file, false)
	if e != nil {
		return nil, e
	}
	roots, _, e := tlsmaterial.BuildTrust("custom", [][]byte{b}, now)
	if e != nil {
		return nil, ErrInvalid
	}
	return roots, nil
}
func LoadPair(cert, key string) (tls.Certificate, error) {
	c, e := readMaterial(cert, false)
	if e != nil {
		return tls.Certificate{}, e
	}
	k, e := readMaterial(key, true)
	if e != nil {
		return tls.Certificate{}, e
	}
	defer clear(k)
	// Reuse the platform TLS material rules, including modern leaf keys.
	raw, e := json.Marshal(tlsmaterial.KeypairValue{CertificatePEM: string(c), PrivateKeyPEM: string(k)})
	if e != nil {
		return tls.Certificate{}, ErrInvalid
	}
	defer clear(raw)
	p, _, e := tlsmaterial.ParseKeypair(raw)
	if e != nil {
		return tls.Certificate{}, ErrInvalid
	}
	return p, nil
}
func ServerTLS(pair tls.Certificate, roots *x509.CertPool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}}
}
func Origin(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || strings.Contains(u.Host, "%") {
		return "", ErrInvalid
	}
	return "https://" + u.Host, nil
}
func NewClient(pair tls.Certificate, roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}},
			TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
			MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1, IdleConnTimeout: 30 * time.Second,
			DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
		},
	}
}
func Send(ctx context.Context, c *http.Client, origin string, h Heartbeat) (Ack, error) {
	var a Ack
	base, e := Origin(origin)
	if e != nil || h.Validate() != nil {
		return a, ErrInvalid
	}
	raw, e := json.Marshal(h)
	if e != nil {
		return a, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, base+HeartbeatPath, bytes.NewReader(raw))
	if e != nil {
		return a, ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.Do(req)
	if e != nil {
		return a, ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 403:
		return a, ErrUnauthorized
	case 429:
		return a, ErrRate
	case 200:
	default:
		return a, ErrUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, MaxBody+1))
	if e != nil || Decode(b, &a) != nil || a.Validate(h) != nil {
		return Ack{}, ErrInvalid
	}
	return a, nil
}
