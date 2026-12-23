// Package updatecontrol contains the unprivileged client and bounded protocol.
package updatecontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

const Socket = "/run/conflux-updater-control/control.sock"

type Request struct {
	Action    string `json:"action"`
	Version   string `json:"version,omitempty"`
	Channel   string `json:"channel,omitempty"`
	Automatic string `json:"automatic,omitempty"`
 PlanID string `json:"plan_id,omitempty"`
}

type Candidate struct {
	Version string `json:"version"`
	Schema  int    `json:"schema"`
	Channel string `json:"channel"`
	Digest  string `json:"digest"`
	MigrationProtocol int `json:"migration_protocol,omitempty"`
	MinimumSourceSchema int `json:"minimum_source_schema,omitempty"`
	Compatibility string `json:"compatibility,omitempty"`
	Notes   string `json:"notes,omitempty"`
}

type UpdaterCandidate struct {
 Version string `json:"version"`
 Release string `json:"release"`
 Digest string `json:"digest"`
}
type UpdaterReplacement struct {
 Previous string `json:"previous"`
 Next string `json:"next"`
 Phase string `json:"phase"`
 Started int64 `json:"started"`
 Finished int64 `json:"finished,omitempty"`
 Error string `json:"error,omitempty"`
}

type Job struct {
	Action   string `json:"action"`
	Phase    string `json:"phase"`
	Started  int64  `json:"started"`
	Finished int64  `json:"finished,omitempty"`
	Error    string `json:"error,omitempty"`
}

type Transaction struct {
	Previous       string `json:"previous"`
	Next           string `json:"next"`
	Phase          string `json:"phase"`
	PreviousSchema int    `json:"previous_schema,omitempty"`
	NextSchema     int    `json:"next_schema,omitempty"`
}

// ComponentPlan is a signed-manifest-bound, read-only recommendation. The
// ID also binds the installed versions and source schema observed at check.
type ComponentPlan struct {
 ID string `json:"id"`
 Release string `json:"release"`
 ManifestDigest string `json:"manifest_digest"`
 CoreFrom string `json:"core_from"`
 CoreVersion string `json:"core_version"`
 SourceSchema int `json:"source_schema"`
 TargetSchema int `json:"target_schema"`
 CoreStatus string `json:"core_status"`
 UpdaterFrom string `json:"updater_from"`
 UpdaterVersion string `json:"updater_version,omitempty"`
 UpdaterSHA string `json:"updater_sha256,omitempty"`
 SupervisorFrom string `json:"supervisor_from,omitempty"`
 SupervisorVersion string `json:"supervisor_version,omitempty"`
 SupervisorManual bool `json:"supervisor_manual"`
 UpgradeCore bool `json:"upgrade_core"`
 UpgradeUpdater bool `json:"upgrade_updater"`
}
type CombinedOperation struct {
 Plan ComponentPlan `json:"plan"`
 Phase string `json:"phase"`
 Started int64 `json:"started"`
 ReplacementStarted int64 `json:"replacement_started,omitempty"`
 Finished int64 `json:"finished,omitempty"`
 Error string `json:"error,omitempty"`
}

// ComponentPlanProtocol is advertised by the running broker, not inferred
// from the installed Core version. Old brokers omit it.
const ComponentPlanProtocol = 1

type Status struct {
 ComponentPlanProtocol int `json:"component_plan_protocol,omitempty"`
 PlanInstallable bool `json:"plan_installable,omitempty"`
 SupervisorVersion string `json:"supervisor_version,omitempty"`
 Plan *ComponentPlan `json:"plan,omitempty"`
 Combined *CombinedOperation `json:"combined,omitempty"`
	UpdaterVersion string `json:"updater_version,omitempty"`
 ReplacementProtocol int `json:"replacement_protocol,omitempty"`
 UpdaterCandidate *UpdaterCandidate `json:"updater_candidate,omitempty"`
 UpdaterReplacement *UpdaterReplacement `json:"updater_replacement,omitempty"`
 Current         string        `json:"current"`
	SupportedSchema int           `json:"supported_schema,omitempty"` // legacy brokers
	UpdateProtocol int `json:"update_protocol,omitempty"`
	MigrationProtocol int `json:"migration_protocol,omitempty"`
	KeyReady        bool          `json:"key_ready"`
	Channel         string        `json:"channel"`
	Automatic       string        `json:"automatic"`
	NextCheck       int64         `json:"next_check,omitempty"`
	LastCheck       int64         `json:"last_check,omitempty"`
	Candidate       *Candidate    `json:"candidate,omitempty"`
	Staged          string        `json:"staged,omitempty"`
	Job             Job           `json:"job"`
	Transaction     *Transaction  `json:"transaction,omitempty"`
	History         []Transaction `json:"history"`
}

var ErrUnavailable = errors.New("update_control_unavailable")
var ErrConflict = errors.New("update_conflict")
var ErrInvalid = errors.New("invalid_update_request")

type Client struct{}

func (Client) Call(ctx context.Context, req Request) (Status, error) {
	var result Status
	b, err := json.Marshal(req)
	if err != nil {
		return result, err
	}
	transport := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16 << 10, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialTrustedUnix(ctx, Socket, 0)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := http.NewRequestWithContext(ctx, "POST", "http://update-control/v1/control", bytes.NewReader(b))
	if err != nil {
		return result, err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(r)
	if err != nil {
		return result, ErrUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200, 202:
	case 409:
		return result, ErrConflict
	case 400:
		return result, ErrInvalid
	default:
		return result, ErrUnavailable
	}
	return decodeStatus(resp.Body)
}

func decodeStatus(body io.Reader) (Status, error) {
	var result Status
	const limit = 1 << 20
	raw, e := io.ReadAll(io.LimitReader(body, limit+1))
	if e != nil || len(raw) > limit {
		return result, ErrUnavailable
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return result, ErrUnavailable
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if d.Decode(&result) != nil || d.Decode(new(any)) != io.EOF {
		return Status{}, ErrUnavailable
	}
	return result, nil
}
