// Package remoteagent defines the isolated Core/agent heartbeat protocol.
// It exposes only scoped leased static execution, not shell, file transfer, Vault or a management client.
package remoteagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

const (
	Protocol      = "conflux-agent/v1"
	HeartbeatPath = "/agent/v1/heartbeat"
	Interval      = 15 * time.Second
	OfflineAfter  = 60 * time.Second
	MaxBody       = 64 << 10
)

var (
	ErrInvalid      = errors.New("invalid remote agent configuration")
	ErrUnauthorized = errors.New("remote agent not authorized")
	ErrRate         = errors.New("remote agent heartbeat rate limited")
	ErrUnavailable  = errors.New("remote agent unavailable")
)
var versionPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")

func CoreIDValid(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == s
}
func NodeIDValid(s string) bool { return topology.ValidID(s) && s != topology.LocalID }

type Heartbeat struct {
	Protocol     string   `json:"protocol"`
	NodeID       string   `json:"node_id"`
	CoreIdentity string   `json:"core_identity"`
	Version      string   `json:"version"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Features     []string `json:"features"`
	// Static-only capabilities are explicitly negotiated.
	Capabilities []topology.Capability `json:"capabilities"`
	Observed     []Observation         `json:"observed,omitempty"`
	Result       *Result               `json:"result,omitempty"`
}

func (h Heartbeat) Validate() error {
	if h.Protocol != Protocol || !NodeIDValid(h.NodeID) || !CoreIDValid(h.CoreIdentity) || !versionPattern.MatchString(h.Version) || h.OS != "linux" || (h.Arch != "amd64" && h.Arch != "arm64") {
		return ErrInvalid
	}
	return h.validateWork()
}

type Ack struct {
	Protocol        string        `json:"protocol"`
	CoreIdentity    string        `json:"core_identity"`
	NodeID          string        `json:"node_id"`
	NodeRevision    uint64        `json:"node_revision"`
	IntervalSeconds int           `json:"interval_seconds"`
	LeaseSeconds    int           `json:"lease_seconds,omitempty"`
	Assignments     []StaticGrant `json:"assignments,omitempty"`
	Task            *Task         `json:"task,omitempty"`
}

func (a Ack) Validate(h Heartbeat) error {
	if a.Protocol != Protocol || a.CoreIdentity != h.CoreIdentity || a.NodeID != h.NodeID || a.NodeRevision == 0 || a.NodeRevision > topology.MaxRevisions || a.IntervalSeconds != int(Interval/time.Second) {
		return ErrInvalid
	}
	return a.validateWork(h)
}
func Decode(raw []byte, dst any) error {
	if len(raw) == 0 || len(raw) > MaxBody {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

// Verify live TLS state on EVERY request, including keep-alive connections.
func PeerInfo(state *tls.ConnectionState, roots *x509.CertPool, now time.Time) (tlsmaterial.CertificateInfo, error) {
	if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.DidResume || len(state.VerifiedChains) == 0 {
		return tlsmaterial.CertificateInfo{}, ErrUnauthorized
	}
	if len(state.PeerCertificates) == 0 || !ClientOnly(state.PeerCertificates[0]) {
		return tlsmaterial.CertificateInfo{}, ErrUnauthorized
	}
	info, e := tlsmaterial.VerifyPeerCertificates(state.PeerCertificates, roots, "client", nil, now)
	if e != nil {
		return tlsmaterial.CertificateInfo{}, ErrUnauthorized
	}
	return info, nil
}

// Only dedicated client-auth leaf certificates may enroll as agents.
func ClientOnly(cert *x509.Certificate) bool {
	return cert != nil && len(cert.ExtKeyUsage) == 1 && cert.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth && len(cert.UnknownExtKeyUsage) == 0
}

type HandlerFunc func(context.Context, *tls.ConnectionState, Heartbeat, time.Time) (Ack, error)

func Handler(roots *x509.CertPool, accept HandlerFunc) http.Handler {
	// Only the dedicated direct TLS listener uses this handler.
	active := make(chan struct{}, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != HeartbeatPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			w.WriteHeader(503)
			return
		}
		now := time.Now()
		if _, e := PeerInfo(r.TLS, roots, now); e != nil {
			w.WriteHeader(403)
			return
		}
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" {
			w.WriteHeader(415)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		raw, e := io.ReadAll(r.Body)
		var h Heartbeat
		if e != nil || Decode(raw, &h) != nil || h.Validate() != nil {
			w.WriteHeader(400)
			return
		}
		// The callback rechecks the live peer and registry transactionally.
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		ack, e := accept(ctx, r.TLS, h, time.Now())
		switch {
		case errors.Is(e, ErrUnauthorized):
			w.WriteHeader(403)
		case errors.Is(e, ErrRate):
			w.Header().Set("Retry-After", "15")
			w.WriteHeader(429)
		case e != nil:
			w.WriteHeader(503)
		default:
			if ack.Validate(h) != nil {
				w.WriteHeader(503)
				return
			}
			_ = json.NewEncoder(w).Encode(ack)
		}
	})
}
