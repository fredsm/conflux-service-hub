package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

const maxAgentCredentialsPerNode = 32
const maxAgentTTL = 30 * 24 * time.Hour

type AgentEnrollment struct {
	NodeRevision     uint64 `json:"node_revision"`
	CertificatePEM   string `json:"certificate_pem"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
}
type AgentCredential struct {
	Fingerprint  string                 `json:"fingerprint"`
	NodeID       string                 `json:"node_id"`
	NodeRevision uint64                 `json:"node_revision"`
	CreatedAt    int64                  `json:"created_at"`
	ExpiresAt    int64                  `json:"expires_at"`
	RevokedAt    *int64                 `json:"revoked_at,omitempty"`
	LastSeen     *int64                 `json:"last_seen,omitempty"`
	Report       *remoteagent.Heartbeat `json:"report,omitempty"`
}

const agentCredentialColumns = "fingerprint,node_id,node_revision,created_at,expires_at,revoked_at,last_seen,report"

func scanAgentCredential(row interface{ Scan(...any) error }) (AgentCredential, error) {
	var out AgentCredential
	var raw []byte
	e := row.Scan(&out.Fingerprint, &out.NodeID, &out.NodeRevision, &out.CreatedAt, &out.ExpiresAt, &out.RevokedAt, &out.LastSeen, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	if e != nil {
		return out, e
	}
	if !validFingerprint(out.Fingerprint) || !remoteagent.NodeIDValid(out.NodeID) || out.NodeRevision == 0 || out.NodeRevision > topology.MaxRevisions || out.ExpiresAt <= out.CreatedAt {
		return AgentCredential{}, remoteagent.ErrInvalid
	}
	if len(raw) > 0 {
		var h remoteagent.Heartbeat
		if remoteagent.Decode(raw, &h) != nil || h.Validate() != nil || h.NodeID != out.NodeID || out.LastSeen == nil {
			return AgentCredential{}, remoteagent.ErrInvalid
		}
		out.Report = &h
	} else if out.LastSeen != nil {
		return AgentCredential{}, remoteagent.ErrInvalid
	}
	return out, nil
}

// Enroll a pre-issued, scoped leaf certificate. The CA signing key and the
// agent private key never enter the Core store. Enrollment alone is not
// proof of possession; only the live mutually authenticated request is.
func (s *Store) EnrollRemoteAgent(ctx context.Context, a SessionActor, id string, in AgentEnrollment, roots *x509.CertPool, now time.Time) (AgentCredential, error) {
	var out AgentCredential
	if !remoteagent.NodeIDValid(id) || in.NodeRevision == 0 || in.NodeRevision > topology.MaxRevisions || in.ExpiresInSeconds < 60 || in.ExpiresInSeconds > int64(maxAgentTTL/time.Second) || roots == nil {
		return out, remoteagent.ErrInvalid
	}
	certs, e := tlsmaterial.ParseCertificates([]byte(in.CertificatePEM))
	if e != nil || len(certs) == 0 || !remoteagent.ClientOnly(certs[0]) {
		return out, remoteagent.ErrInvalid
	}
	info, e := tlsmaterial.VerifyPeerCertificates(certs, roots, "client", nil, now)
	if e != nil {
		return out, remoteagent.ErrInvalid
	}
	exp := min(info.NotAfter, now.Unix()+in.ExpiresInSeconds)
	if exp-now.Unix() < 60 {
		return out, remoteagent.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.RemoteAgentWrite, true, now); e != nil {
		return out, e
	}
	n, e := scanTopologyNode(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM topology_nodes WHERE id=?", id))
	if e != nil {
		return out, e
	}
	if n.Revision != in.NodeRevision || !n.Definition.Enabled || n.Definition.Kind != "remote" {
		return out, ErrConflict
	}
	var count int
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM remote_agent_credentials WHERE node_id=?", id).Scan(&count); e != nil {
		return out, e
	}
	if count >= maxAgentCredentialsPerNode {
		return out, ErrConflict
	}
	var exists bool
	if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM remote_agent_credentials WHERE fingerprint=? OR (node_id=? AND node_revision=? AND revoked_at IS NULL AND expires_at>?))", info.SHA256, id, n.Revision, now.Unix()).Scan(&exists); e != nil {
		return out, e
	}
	if exists {
		return out, ErrConflict
	}
	out = AgentCredential{Fingerprint: info.SHA256, NodeID: id, NodeRevision: n.Revision, CreatedAt: now.Unix(), ExpiresAt: exp}
	if _, e = tx.ExecContext(ctx, "INSERT INTO remote_agent_credentials(fingerprint,node_id,node_revision,created_at,expires_at) VALUES(?,?,?,?,?)", out.Fingerprint, id, n.Revision, out.CreatedAt, out.ExpiresAt); e != nil {
		return AgentCredential{}, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "remote_agent.enroll", id, "success"); e != nil {
		return AgentCredential{}, e
	}
	if e = tx.Commit(); e != nil {
		return AgentCredential{}, e
	}
	return out, nil
}
func (s *Store) RevokeRemoteAgent(ctx context.Context, a SessionActor, id, fingerprint string, now time.Time) error {
	if !remoteagent.NodeIDValid(id) || !validFingerprint(fingerprint) {
		return remoteagent.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.RemoteAgentWrite, true, now); e != nil {
		return e
	}
	if _, e = scanAgentCredential(tx.QueryRowContext(ctx, "SELECT "+agentCredentialColumns+" FROM remote_agent_credentials WHERE node_id=? AND fingerprint=?", id, fingerprint)); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE remote_agent_credentials SET revoked_at=COALESCE(revoked_at,?) WHERE node_id=? AND fingerprint=?", now.Unix(), id, fingerprint); e != nil {
		return e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "remote_agent.revoke", id, "success"); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) RecordAgentHeartbeat(ctx context.Context, state *tls.ConnectionState, h remoteagent.Heartbeat, roots *x509.CertPool, now time.Time) (remoteagent.Ack, error) {
	var ack remoteagent.Ack
	if h.Validate() != nil {
		return ack, remoteagent.ErrUnauthorized
	}
	info, e := remoteagent.PeerInfo(state, roots, now)
	if e != nil {
		return ack, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return ack, e
	}
	defer tx.Rollback()
	var core string
	if e = tx.QueryRowContext(ctx, "SELECT identity FROM topology_core_identity WHERE singleton=1").Scan(&core); e != nil {
		return ack, e
	}
	if core != h.CoreIdentity {
		return ack, remoteagent.ErrUnauthorized
	}
	cred, e := scanAgentCredential(tx.QueryRowContext(ctx, "SELECT "+agentCredentialColumns+" FROM remote_agent_credentials WHERE fingerprint=?", info.SHA256))
	if errors.Is(e, ErrNotFound) {
		return ack, remoteagent.ErrUnauthorized
	}
	if e != nil {
		return ack, e
	}
	if cred.NodeID != h.NodeID || cred.RevokedAt != nil || cred.ExpiresAt <= now.Unix() || cred.CreatedAt > now.Unix() {
		return ack, remoteagent.ErrUnauthorized
	}
	n, e := scanTopologyNode(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM topology_nodes WHERE id=?", h.NodeID))
	if errors.Is(e, ErrNotFound) {
		return ack, remoteagent.ErrUnauthorized
	}
	if e != nil {
		return ack, e
	}
	if !n.Definition.Enabled || n.Definition.Kind != "remote" || n.Revision != cred.NodeRevision {
		return ack, remoteagent.ErrUnauthorized
	}
	if cred.LastSeen != nil && now.Unix()-*cred.LastSeen < 5 {
		return ack, remoteagent.ErrRate
	}
	ack = remoteagent.Ack{Protocol: remoteagent.Protocol, CoreIdentity: core, NodeID: h.NodeID, NodeRevision: n.Revision, IntervalSeconds: int(remoteagent.Interval / time.Second)}
	if e = remoteWorkTx(ctx, tx, h, cred, now, &ack, s.remoteReceiptRetention()); e != nil {
		return remoteagent.Ack{}, e
	}
	// Keep bounded observations only for grants still authorized, not job
	// result bodies (those live in separately scoped operation receipts).
	h.Result = nil
	observed := []remoteagent.Observation{}
	for _, o := range h.Observed {
		for _, g := range ack.Assignments {
			if o.ID == g.ID && o.Revision == g.Revision {
				observed = append(observed, o)
				break
			}
		}
	}
	h.Observed = observed
	raw, e := json.Marshal(h)
	if e != nil || len(raw) > remoteagent.MaxBody {
		return remoteagent.Ack{}, remoteagent.ErrInvalid
	}
	if _, e = tx.ExecContext(ctx, "UPDATE remote_agent_credentials SET last_seen=?,report=? WHERE fingerprint=?", now.Unix(), raw, cred.Fingerprint); e != nil {
		return ack, e
	}
	if e = tx.Commit(); e != nil {
		return ack, e
	}
	return ack, nil
}

type AgentStatus struct {
	NodeID       string           `json:"node_id"`
	NodeRevision uint64           `json:"node_revision"`
	State        string           `json:"state"`
	Credential   *AgentCredential `json:"credential,omitempty"`
}

// A heartbeat is a last observation, never proof of ongoing connectivity.
// A listener restart requires a fresh heartbeat before reporting online.
func (s *Store) RemoteAgentStatuses(ctx context.Context, listenerSince time.Time, now time.Time) ([]AgentStatus, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	nodes, _, e := listTopologyNodes(ctx, tx)
	if e != nil {
		return nil, e
	}
	out := []AgentStatus{}
	for _, n := range nodes {
		if n.Definition.ID == topology.LocalID {
			continue
		}
		v := AgentStatus{NodeID: n.Definition.ID, NodeRevision: n.Revision, State: "unenrolled"}
		cred, e := scanAgentCredential(tx.QueryRowContext(ctx, "SELECT "+agentCredentialColumns+" FROM remote_agent_credentials WHERE node_id=? ORDER BY node_revision DESC,rowid DESC LIMIT 1", n.Definition.ID))
		if e == nil {
			v.Credential = &cred
			switch {
			case cred.NodeRevision != n.Revision:
				v.State = "stale_revision"
			case cred.RevokedAt != nil:
				v.State = "revoked"
			case cred.ExpiresAt <= now.Unix():
				v.State = "expired"
			case listenerSince.IsZero():
				v.State = "listener_disabled"
			case cred.LastSeen == nil:
				v.State = "enrolled"
			case *cred.LastSeen < listenerSince.Add(time.Second-time.Nanosecond).Unix() || *cred.LastSeen > now.Unix() || now.Unix()-*cred.LastSeen >= int64(remoteagent.OfflineAfter/time.Second):
				v.State = "offline"
			default:
				v.State = "online"
			}
		} else if !errors.Is(e, ErrNotFound) {
			return nil, e
		}
		if !n.Definition.Enabled {
			v.State = "disabled"
		}
		out = append(out, v)
	}
	return out, nil
}
func (s *Store) RemoteAgentCredentials(ctx context.Context, id string) ([]AgentCredential, error) {
	if !remoteagent.NodeIDValid(id) {
		return nil, remoteagent.ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, "SELECT "+agentCredentialColumns+" FROM remote_agent_credentials WHERE node_id=? ORDER BY rowid DESC LIMIT ?", id, maxAgentCredentialsPerNode)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []AgentCredential{}
	for rows.Next() {
		v, e := scanAgentCredential(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
