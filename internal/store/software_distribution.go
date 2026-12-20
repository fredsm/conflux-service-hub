package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"reflect"
	"time"
)

const publicationSelect = "SELECT id,revision,digest,enabled,definition FROM software_publications"

func scanPublication(row interface{ Scan(...any) error }) (software.Publication, error) {
	var p software.Publication
	var id, digest string
	var rev uint64
	var enabled bool
	var raw []byte
	if e := row.Scan(&id, &rev, &digest, &enabled, &raw); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return p, ErrNotFound
		}
		return p, e
	}
	if len(raw) > 8192 || json.Unmarshal(raw, &p) != nil || !p.Valid() || p.ID != id || p.Revision != rev || p.Digest != digest || p.Enabled != enabled {
		return software.Publication{}, software.ErrInvalid
	}
	return p, nil
}
func publication(ctx context.Context, q queryer, id string) (software.Publication, error) {
	if !security.ValidPolicyID(id) {
		return software.Publication{}, software.ErrInvalid
	}
	return scanPublication(q.QueryRowContext(ctx, publicationSelect+" WHERE id=?", id))
}
func (s *Store) Publication(ctx context.Context, id string) (software.Publication, error) {
	return publication(ctx, s.db, id)
}
func (s *Store) ListPublications(ctx context.Context, after string, limit int) ([]software.Publication, error) {
	if limit < 1 || limit > 100 {
		return nil, software.ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, publicationSelect+" WHERE id>? ORDER BY id LIMIT ?", after, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []software.Publication{}
	for rows.Next() {
		p, e := scanPublication(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Trust is rechecked on every admission. Provider credentials are not used for
// distribution; a verification-key pin must still refer to an active key.
func publicationEvidence(ctx context.Context, tx *sql.Tx, p software.Publication, now time.Time) (software.ArtifactRecord, error) {
	var obj software.ArtifactRecord
	d, e := softwareGet[software.Definition](ctx, tx, definitionTable, p.SoftwareID, 0)
	if e != nil {
		return obj, e
	}
	if !d.Definition.Enabled || d.Revision != p.SoftwareRevision {
		return obj, ErrConflict
	}
	reg, e := softwareGet[software.Registry](ctx, tx, registryTable, d.Definition.RegistryID, 0)
	if e != nil {
		return obj, e
	}
	if !reg.Definition.Enabled || reg.Revision != d.Definition.RegistryRevision {
		return obj, ErrConflict
	}
	if e = checkSoftwarePin(ctx, tx, d.Definition.Trust.Key, "verification-key", now); e != nil {
		return obj, e
	}
	var outcome string
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT a.digest,a.size,a.state,a.created_at,v.outcome,v.evidence
 FROM software_artifacts a JOIN software_release_artifacts l ON l.digest=a.digest
 JOIN software_releases r ON r.id=l.release_id
 JOIN software_verifications v ON v.digest=a.digest AND v.software_id=r.software_id AND v.software_revision=r.software_revision
 WHERE a.digest=? AND l.release_id=? AND l.asset_id=? AND r.software_id=? AND r.software_revision=? AND v.id=?`,
		p.Digest, p.ReleaseID, p.AssetID, p.SoftwareID, p.SoftwareRevision, p.VerificationID).Scan(&obj.Digest, &obj.Size, &obj.State, &obj.CreatedAt, &outcome, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return obj, ErrNotFound
	}
	if e != nil {
		return obj, e
	}
	var ev software.Evidence
	if obj.State != software.Verified || obj.Size < 1 || obj.Size > software.MaxAcquisitionBytes || len(raw) > software.MaxMetadataBytes || json.Unmarshal(raw, &ev) != nil || ev.ReleaseID != p.ReleaseID || ev.AssetID != p.AssetID || ev.Digest != p.Digest || ev.Size != obj.Size || ev.Outcome != outcome || !reflect.DeepEqual(ev.Policy, d.Definition.Trust) {
		return obj, ErrDenied
	}
	switch d.Definition.Trust.Mode {
	case software.PinnedDigest:
		if outcome != software.OutcomeIntegrity || d.Definition.Trust.SHA256 != p.Digest {
			return obj, ErrDenied
		}
	case software.SignedManifest:
		if outcome != software.OutcomeSigned || ev.Proof == nil {
			return obj, ErrDenied
		}
	default:
		return obj, ErrDenied
	}
	return obj, nil
}

func (s *Store) distributionArtifact(ctx context.Context, p software.Publication, now time.Time) (software.ArtifactRecord, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return software.ArtifactRecord{}, e
	}
	defer tx.Rollback()
	current, e := publication(ctx, tx, p.ID)
	if e != nil {
		return software.ArtifactRecord{}, e
	}
	if current != p || !current.Enabled {
		return software.ArtifactRecord{}, ErrDenied
	}
	a, e := publicationEvidence(ctx, tx, p, now)
	if e != nil {
		return a, e
	}
	return a, tx.Commit()
}
func (m *AcquisitionManager) PutPublication(ctx context.Context, actor SessionActor, p software.Publication, expected uint64) (software.Publication, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.dirty || m.active != "" {
		return p, software.ErrBusy
	}
	if expected >= 1<<63-1 || p.Revision != expected+1 || !p.Valid() || !security.ValidPolicyID(p.ID) {
		return p, software.ErrInvalid
	}
	tx, e := m.s.db.BeginTx(ctx, nil)
	if e != nil {
		return p, e
	}
	defer tx.Rollback()
	now := time.Now()
	if _, e = requireActor(ctx, tx, actor, security.SoftwarePublish, true, now); e != nil {
		return p, e
	}
	old, e := publication(ctx, tx, p.ID)
	if expected == 0 {
		if e == nil {
			return p, ErrConflict
		}
		if !errors.Is(e, ErrNotFound) {
			return p, e
		}
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM software_publications)+(SELECT count(*) FROM platform_settings WHERE key LIKE 'software.publication.retired.%')").Scan(&count); e != nil {
			return p, e
		}
		if count >= 4096 {
			return p, software.ErrLimit
		}
		var tomb int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM platform_settings WHERE key=?", "software.publication.retired."+p.ID).Scan(&tomb); e != nil {
			return p, e
		}
		if tomb != 0 {
			return p, ErrConflict
		}
	} else {
		if e != nil {
			return p, e
		}
		if old.Revision != expected {
			return p, ErrConflict
		}
		old.Revision = p.Revision
		old.Enabled = p.Enabled
		if old != p {
			return p, ErrConflict
		}
	}
	// New drafts must also bind verified content; disabling never needs usable trust.
	if expected == 0 || p.Enabled {
		obj, e := publicationEvidence(ctx, tx, p, now)
		if e != nil {
			return p, e
		}
		file, e := m.repo.OpenObject(ctx, p.Digest, obj.Size)
		if e != nil {
			return p, e
		}
		if e = file.Close(); e != nil {
			return p, e
		}
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return p, e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO software_publications(id,revision,digest,enabled,definition) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,enabled=excluded.enabled,definition=excluded.definition", p.ID, p.Revision, p.Digest, p.Enabled, raw)
	if e != nil {
		return p, e
	}
	if e = audit(ctx, tx, now, "human", actor.UserID, "software.publication.put", p.ID, "success"); e != nil {
		return p, e
	}
	return p, tx.Commit()
}
func (m *AcquisitionManager) RetirePublication(ctx context.Context, a SessionActor, id string, rev uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.dirty || m.active != "" {
		return software.ErrBusy
	}
	tx, e := m.s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	now := time.Now()
	if _, e = requireActor(ctx, tx, a, security.SoftwarePublish, true, now); e != nil {
		return e
	}
	p, e := publication(ctx, tx, id)
	if e != nil {
		return e
	}
	if p.Enabled || p.Revision != rev {
		return ErrConflict
	}
	// Never reuse an ID: existing machine scopes must not authorize a different artifact.
	if _, e = tx.ExecContext(ctx, "INSERT INTO platform_settings(key,value) VALUES(?,?)", "software.publication.retired."+id, p.Digest); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM software_publications WHERE id=?", id); e != nil {
		return e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.publication.retire", id, "success"); e != nil {
		return e
	}
	return tx.Commit()
}

func (s *Store) ListSoftwareArtifacts(ctx context.Context, after string, limit int) ([]software.ArtifactRecord, error) {
	if limit < 1 || limit > 100 || (after != "" && !software.ValidDigest(after)) {
		return nil, software.ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, "SELECT digest,size,state,created_at FROM software_artifacts WHERE digest>? ORDER BY digest LIMIT ?", after, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []software.ArtifactRecord{}
	for rows.Next() {
		var a software.ArtifactRecord
		if e = rows.Scan(&a.Digest, &a.Size, &a.State, &a.CreatedAt); e != nil {
			return nil, e
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

const unreferencedArtifact = `NOT EXISTS(SELECT 1 FROM software_release_artifacts WHERE digest=a.digest)
 AND NOT EXISTS(SELECT 1 FROM software_publications WHERE digest=a.digest)
 AND NOT EXISTS(SELECT 1 FROM software_deployment_revisions WHERE digest=a.digest)
 AND NOT EXISTS(SELECT 1 FROM software_deployment_observations WHERE digest=a.digest)
 AND NOT EXISTS(SELECT 1 FROM software_operations WHERE previous_digest=a.digest OR next_digest=a.digest)`

func retentionPolicy(ctx context.Context, q queryer) (software.RetentionPolicy, error) {
	var p software.RetentionPolicy
	var rev uint64
	var raw []byte
	e := q.QueryRowContext(ctx, "SELECT revision,definition FROM software_retention_policies WHERE id='repository'").Scan(&rev, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return software.RetentionPolicy{MinimumAgeSeconds: 7 * 24 * 3600}, nil
	}
	if e != nil {
		return p, e
	}
	if len(raw) > 1024 || json.Unmarshal(raw, &p) != nil || p.Revision != rev || !p.Valid() {
		return p, software.ErrInvalid
	}
	return p, nil
}
func (s *Store) RetentionPolicy(ctx context.Context) (software.RetentionPolicy, error) {
	return retentionPolicy(ctx, s.db)
}
func (m *AcquisitionManager) PutRetentionPolicy(ctx context.Context, a SessionActor, p software.RetentionPolicy, expected uint64) (software.RetentionPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.dirty {
		return p, software.ErrBusy
	}
	if !p.Valid() || p.Revision != expected+1 {
		return p, software.ErrInvalid
	}
	tx, e := m.s.db.BeginTx(ctx, nil)
	if e != nil {
		return p, e
	}
	defer tx.Rollback()
	now := time.Now()
	if _, e = requireActor(ctx, tx, a, security.SoftwarePublish, true, now); e != nil {
		return p, e
	}
	old, e := retentionPolicy(ctx, tx)
	if e != nil {
		return p, e
	}
	if old.Revision != expected {
		return p, ErrConflict
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return p, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO software_retention_policies(id,revision,definition) VALUES('repository',?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,definition=excluded.definition", p.Revision, raw); e != nil {
		return p, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.retention.policy", "repository", "success"); e != nil {
		return p, e
	}
	return p, tx.Commit()
}
func (s *Store) RetentionPreview(ctx context.Context, now time.Time) (software.RetentionPolicy, []software.ArtifactRecord, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return software.RetentionPolicy{}, nil, e
	}
	defer tx.Rollback()
	p, e := retentionPolicy(ctx, tx)
	if e != nil {
		return p, nil, e
	}
	rows, e := tx.QueryContext(ctx, "SELECT a.digest,a.size,a.state,a.created_at FROM software_artifacts a WHERE a.created_at<=? AND "+unreferencedArtifact+" ORDER BY a.created_at,a.digest LIMIT 32", now.Unix()-p.MinimumAgeSeconds)
	if e != nil {
		return p, nil, e
	}
	out := []software.ArtifactRecord{}
	for rows.Next() {
		var a software.ArtifactRecord
		if e = rows.Scan(&a.Digest, &a.Size, &a.State, &a.CreatedAt); e != nil {
			rows.Close()
			return p, nil, e
		}
		out = append(out, a)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return p, nil, e
	}
	return p, out, tx.Commit()
}

// Detach is explicit, never part of automatic retention. All publication and
// deployment references pin the bytes, even disabled publications or history.
func (m *AcquisitionManager) DetachArtifact(ctx context.Context, a SessionActor, release, asset, digest string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.dirty || m.active != "" || m.readers != 0 {
		return software.ErrBusy
	}
	if !software.ValidDigest(release) || !software.ValidDigest(digest) || asset == "" || len(asset) > 128 {
		return software.ErrInvalid
	}
	tx, e := m.s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	now := time.Now()
	if _, e = requireActor(ctx, tx, a, security.SoftwarePublish, true, now); e != nil {
		return e
	}
	var active int
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM software_jobs WHERE state IN ('pending','running','recovery-required')").Scan(&active); e != nil {
		return e
	}
	if active != 0 {
		return software.ErrBusy
	}
	res, e := tx.ExecContext(ctx, `UPDATE software_release_artifacts SET digest=NULL WHERE release_id=? AND asset_id=? AND digest=?
 AND NOT EXISTS(SELECT 1 FROM software_publications WHERE digest=?)
 AND NOT EXISTS(SELECT 1 FROM software_deployment_revisions WHERE digest=?)
 AND NOT EXISTS(SELECT 1 FROM software_deployment_observations WHERE digest=?)
 AND NOT EXISTS(SELECT 1 FROM software_operations WHERE previous_digest=? OR next_digest=?)`, release, asset, digest, digest, digest, digest, digest, digest)
	if e != nil {
		return e
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return ErrConflict
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.artifact.detach", release+":"+asset, "success"); e != nil {
		return e
	}
	return tx.Commit()
}
func (m *AcquisitionManager) PruneArtifacts(ctx context.Context, a SessionActor, revision uint64, digests []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.dirty || m.active != "" || m.readers != 0 {
		return software.ErrBusy
	}
	if len(digests) < 1 || len(digests) > 32 {
		return software.ErrInvalid
	}
	tx, e := m.s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	now := time.Now()
	if _, e = requireActor(ctx, tx, a, security.SoftwarePublish, true, now); e != nil {
		return e
	}
	p, e := retentionPolicy(ctx, tx)
	if e != nil {
		return e
	}
	if p.Revision != revision {
		return ErrConflict
	}
	var active int
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM software_jobs WHERE state IN ('pending','running','recovery-required')").Scan(&active); e != nil {
		return e
	}
	if active != 0 {
		return software.ErrBusy
	}
	seen := map[string]bool{}
	for _, digest := range digests {
		if !software.ValidDigest(digest) || seen[digest] {
			return software.ErrInvalid
		}
		seen[digest] = true
		var n int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM software_artifacts a WHERE a.digest=? AND a.created_at<=? AND "+unreferencedArtifact, digest, now.Unix()-p.MinimumAgeSeconds).Scan(&n); e != nil {
			return e
		}
		if n != 1 {
			return ErrConflict
		}
		if _, e = tx.ExecContext(ctx, "DELETE FROM software_verifications WHERE digest=?", digest); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "DELETE FROM software_artifacts WHERE digest=?", digest); e != nil {
			return e
		}
		if e = audit(ctx, tx, now, "human", a.UserID, "software.artifact.prune", digest, "success"); e != nil {
			return e
		}
	}
	// A crash after the commit leaves orphan bytes for repository startup recovery.
	// Never remove bytes if the durable transaction's result is uncertain.
	if e = tx.Commit(); e != nil {
		m.dirty = true
		return e
	}
	for _, digest := range digests {
		if e = m.repo.RemoveObject(digest); e != nil {
			m.dirty = true
			return e
		}
	}
	return nil
}
