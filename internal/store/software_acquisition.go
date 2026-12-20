package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

type acquisitionScopeRecord struct {
	snapshot  discoverySnapshot
	candidate software.Candidate
	asset     software.AssetCandidate
}

func acquisitionScope(ctx context.Context, tx *sql.Tx, a SessionActor, r software.AcquisitionRequest, now time.Time) (acquisitionScopeRecord, error) {
	var out acquisitionScopeRecord
	if !r.Valid() {
		return out, software.ErrInvalid
	}
	if _, e := requireActor(ctx, tx, a, security.SoftwareAcquire, true, now); e != nil {
		return out, e
	}
	snap, e := discoveryScope(ctx, tx, a, r.SoftwareID, r.Revision, now)
	if e != nil {
		return out, e
	}
	var raw []byte
	var ver string
	var pre bool
	e = tx.QueryRowContext(ctx, "SELECT version,prerelease,metadata FROM software_releases WHERE id=? AND software_id=? AND software_revision=?", r.ReleaseID, r.SoftwareID, r.Revision).Scan(&ver, &pre, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	if e != nil {
		return out, e
	}
	var c software.Candidate
	if len(raw) > software.MaxMetadataBytes || json.Unmarshal(raw, &c) != nil || !software.ValidSource(snap.registry.Definition, c) || !software.Matches(snap.definition.Definition, c) {
		return out, software.ErrInvalid
	}
	obs, e := software.Observe(snap.definition.Definition, r.Revision, c)
	if e != nil || obs.Release.ID != r.ReleaseID || ver != c.Version || pre != c.Prerelease {
		return out, software.ErrInvalid
	}
	var asset software.AssetCandidate
	found := false
	for _, item := range c.Assets {
		if item.ID == r.AssetID {
			asset = item
			found = true
			break
		}
	}
	if !found || asset.Size > software.MaxAcquisitionBytes {
		return out, software.ErrInvalid
	}
	var assetRaw []byte
	var os, arch string
	if e = tx.QueryRowContext(ctx, "SELECT os,arch,metadata FROM software_release_artifacts WHERE release_id=? AND asset_id=?", r.ReleaseID, r.AssetID).Scan(&os, &arch, &assetRaw); e != nil {
		return out, e
	}
	var actual software.AssetCandidate
	if json.Unmarshal(assetRaw, &actual) != nil || actual != asset || os != asset.Platform.OS || arch != asset.Platform.Arch {
		return out, software.ErrInvalid
	}
	d := snap.definition.Definition
	if (d.Trust.Mode == software.SignedManifest) != (r.Proof != nil) {
		return out, software.ErrInvalid
	}
	if e = checkSoftwarePin(ctx, tx, d.Trust.Key, "verification-key", now); e != nil {
		return out, e
	}
	return acquisitionScopeRecord{snap, c, asset}, nil
}
func (s *Store) checkAcquisition(ctx context.Context, a SessionActor, r software.AcquisitionRequest, now time.Time) (acquisitionScopeRecord, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return acquisitionScopeRecord{}, e
	}
	defer tx.Rollback()
	scope, e := acquisitionScope(ctx, tx, a, r, now)
	if e != nil {
		return acquisitionScopeRecord{}, e
	}
	return scope, tx.Commit()
}
func (s *Store) beginAcquisition(ctx context.Context, a SessionActor, r software.AcquisitionRequest, now time.Time) (software.Job, error) {
	var j software.Job
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return j, e
	}
	defer tx.Rollback()
	scope, e := acquisitionScope(ctx, tx, a, r, now)
	if e != nil {
		return j, e
	}
	var digest sql.NullString
	if e = tx.QueryRowContext(ctx, "SELECT digest FROM software_release_artifacts WHERE release_id=? AND asset_id=?", r.ReleaseID, r.AssetID).Scan(&digest); e != nil {
		return j, e
	}
	if digest.Valid {
		return j, ErrConflict
	}
	var active, count int
	var total int64
	if e = tx.QueryRowContext(ctx, "SELECT count(*),COALESCE(sum(CASE WHEN state IN ('pending','running','recovery-required') THEN 1 ELSE 0 END),0) FROM software_jobs WHERE kind='acquire'").Scan(&count, &active); e != nil {
		return j, e
	}
	if active > 0 {
		return j, software.ErrBusy
	}
	if count >= software.MaxAcquisitionJobs {
		return j, software.ErrLimit
	}
	if e = tx.QueryRowContext(ctx, "SELECT COALESCE(sum(size),0) FROM software_artifacts").Scan(&total); e != nil {
		return j, e
	}
	size := scope.asset.Size
	reserve := size
	if reserve == 0 {
		reserve = software.MaxAcquisitionBytes
	}
	if total < 0 || reserve > software.MaxRepositoryBytes-total {
		return j, software.ErrLimit
	}
	manual := scope.snapshot.registry.Definition.Provider == software.Manual
	if manual && size <= 0 {
		return j, software.ErrInvalid
	}
	rawID := make([]byte, 32)
	if _, e = rand.Read(rawID); e != nil {
		return j, e
	}
	j = software.Job{ID: hex.EncodeToString(rawID), Request: r, Owner: a.UserID, State: software.Pending, Manual: manual, ExpectedSize: size, CreatedAt: now.Unix(), UpdatedAt: now.Unix()}
	raw, e := json.Marshal(j)
	if e != nil {
		return software.Job{}, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO software_jobs(id,kind,state,definition,created_at,updated_at) VALUES(?,'acquire',?,?,?,?)", j.ID, j.State, raw, j.CreatedAt, j.UpdatedAt); e != nil {
		return software.Job{}, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.acquire.request", j.ID, "success"); e != nil {
		return software.Job{}, e
	}
	return j, tx.Commit()
}
func scanAcquisition(row interface{ Scan(...any) error }) (software.Job, error) {
	var j software.Job
	var id string
	var state software.JobState
	var raw []byte
	var created, updated int64
	if e := row.Scan(&id, &state, &raw, &created, &updated); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return j, ErrNotFound
		}
		return j, e
	}
	if len(raw) > software.MaxMetadataBytes || json.Unmarshal(raw, &j) != nil || j.ID != id || !software.ValidDigest(id) || !j.Request.Valid() || j.CreatedAt != created || j.ExpectedSize < 0 || j.ExpectedSize > software.MaxAcquisitionBytes || j.Received < 0 || j.Received > software.MaxAcquisitionBytes {
		return software.Job{}, software.ErrInvalid
	}
	j.State = state
	j.UpdatedAt = updated
	return j, nil
}

const acquisitionSelect = "SELECT id,state,definition,created_at,updated_at FROM software_jobs WHERE kind='acquire'"

func (s *Store) AcquisitionJob(ctx context.Context, id string) (software.Job, error) {
	if !software.ValidDigest(id) {
		return software.Job{}, software.ErrInvalid
	}
	return scanAcquisition(s.db.QueryRowContext(ctx, acquisitionSelect+" AND id=?", id))
}
func (s *Store) ListAcquisitions(ctx context.Context, after string, limit int) ([]software.Job, error) {
	if (after != "" && !software.ValidDigest(after)) || limit < 1 || limit > 100 {
		return nil, software.ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, acquisitionSelect+" AND id>? ORDER BY id LIMIT ?", after, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []software.Job{}
	for rows.Next() {
		j, e := scanAcquisition(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
func updateAcquisition(ctx context.Context, tx *sql.Tx, j software.Job, now time.Time) error {
	j.UpdatedAt = now.Unix()
	raw, e := json.Marshal(j)
	if e != nil {
		return e
	}
	res, e := tx.ExecContext(ctx, "UPDATE software_jobs SET state=?,definition=?,updated_at=? WHERE id=? AND kind='acquire' AND state IN ('pending','running')", j.State, raw, j.UpdatedAt, j.ID)
	if e != nil {
		return e
	}
	n, e := res.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}
func (s *Store) updateAcquisition(ctx context.Context, j software.Job, now time.Time) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = updateAcquisition(ctx, tx, j, now); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) authorizeJobControl(ctx context.Context, a SessionActor, j software.Job, now time.Time) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.SoftwareAcquire, true, now); e != nil {
		return e
	}
	if a.UserID != j.Owner {
		return ErrDenied
	}
	return tx.Commit()
}
func (s *Store) acquisitionKey(ctx context.Context, v *Vault, a SessionActor, j software.Job, now time.Time) (acquisitionScopeRecord, []byte, error) {
	var empty acquisitionScopeRecord
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, nil, e
	}
	defer tx.Rollback()
	scope, e := acquisitionScope(ctx, tx, a, j.Request, now)
	if e != nil {
		return empty, nil, e
	}
	p := scope.snapshot.definition.Definition.Trust.Key
	if p == nil {
		return scope, nil, tx.Commit()
	}
	if v == nil || v.s != s {
		return empty, nil, ErrDenied
	}
	r, e := getVault(ctx, tx, p.RecordID)
	if e != nil {
		return empty, nil, e
	}
	var kv int64
	var nonce, ct, fp []byte
	if e = tx.QueryRowContext(ctx, "SELECT r.key_version,r.nonce,r.ciphertext,k.fingerprint FROM vault_records r JOIN vault_keys k ON k.version=r.key_version WHERE r.id=? AND r.version=?", r.ID, r.Version).Scan(&kv, &nonce, &ct, &fp); e != nil {
		return empty, nil, vault.ErrKey
	}
	key, e := v.keys.Load(kv, fp)
	if e != nil {
		return empty, nil, e
	}
	defer clear(key)
	secret, e := vault.Open(key, r.ID, r.Type, r.Version, kv, nonce, ct)
	if e != nil {
		return empty, nil, e
	}
	defer clear(secret)
	pub, e := software.DecodePublicKey(secret)
	if e != nil {
		return empty, nil, e
	}
	if e = tx.Commit(); e != nil {
		return empty, nil, e
	}
	return scope, pub, nil
}

// Commit only after durable file publication. Evidence is scoped to the exact
// release and asset in its body and the immutable software revision.
func (s *Store) finalizeAcquisition(ctx context.Context, a SessionActor, j software.Job, evidence software.Evidence, now time.Time) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = acquisitionScope(ctx, tx, a, j.Request, now); e != nil {
		return e
	}
	state := software.Acquired
	switch evidence.Outcome {
	case software.OutcomeIntegrity, software.OutcomeSigned:
		state = software.Verified
	case software.OutcomeQuarantined:
		state = software.Quarantined
	case software.OutcomeRetained:
	default:
		return software.ErrInvalid
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO software_artifacts(digest,size,state,created_at) VALUES(?,?,?,?) ON CONFLICT(digest) DO NOTHING", evidence.Digest, evidence.Size, state, now.Unix()); e != nil {
		return e
	}
	var oldSize int64
	var oldState software.ArtifactState
	if e = tx.QueryRowContext(ctx, "SELECT size,state FROM software_artifacts WHERE digest=?", evidence.Digest).Scan(&oldSize, &oldState); e != nil {
		return e
	}
	if oldSize != evidence.Size {
		return ErrConflict
	}
	if oldState == software.Revoked || oldState == software.Quarantined {
		evidence.Outcome = software.OutcomeQuarantined
		state = software.Quarantined
	}
	if state == software.Verified && oldState == software.Acquired {
		if _, e = tx.ExecContext(ctx, "UPDATE software_artifacts SET state='verified' WHERE digest=? AND state='acquired'", evidence.Digest); e != nil {
			return e
		}
	}
	raw, e := json.Marshal(evidence)
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO software_verifications(id,digest,software_id,software_revision,outcome,evidence,created_at) VALUES(?,?,?,?,?,?,?)", j.ID, evidence.Digest, j.Request.SoftwareID, j.Request.Revision, evidence.Outcome, raw, now.Unix()); e != nil {
		return e
	}
	j.Digest = evidence.Digest
	j.Outcome = evidence.Outcome
	j.State = software.Failed
	if evidence.Outcome != software.OutcomeQuarantined {
		res, e := tx.ExecContext(ctx, "UPDATE software_release_artifacts SET digest=? WHERE release_id=? AND asset_id=? AND digest IS NULL", evidence.Digest, j.Request.ReleaseID, j.Request.AssetID)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if e != nil || n != 1 {
			return ErrConflict
		}
		j.State = software.Succeeded
	}
	if e = updateAcquisition(ctx, tx, j, now); e != nil {
		return e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.acquire.complete", j.ID, evidence.Outcome); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) recoverAcquisitions(ctx context.Context, repo *software.Repository, now time.Time) error {
	rows, e := s.db.QueryContext(ctx, "SELECT digest,size FROM software_artifacts")
	if e != nil {
		return e
	}
	objects := map[string]int64{}
	var total int64
	for rows.Next() {
		var id string
		var n int64
		if e = rows.Scan(&id, &n); e != nil {
			rows.Close()
			return e
		}
		if !software.ValidDigest(id) || n < 1 || n > software.MaxAcquisitionBytes || len(objects) >= software.MaxAcquisitionJobs || n > software.MaxRepositoryBytes-total {
			rows.Close()
			return software.ErrInvalid
		}
		objects[id] = n
		total += n
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		return e
	}
	if e = rows.Close(); e != nil {
		return e
	}
	if e = repo.Recover(objects); e != nil {
		return e
	}
	// No operation survives a restart with its original authenticated session.
	_, e = s.db.ExecContext(ctx, "UPDATE software_jobs SET state='failed',definition=json_set(CAST(definition AS TEXT),'$.state','failed','$.outcome','interrupted','$.updated_at',?),updated_at=? WHERE kind='acquire' AND state IN ('pending','running','recovery-required')", now.Unix(), now.Unix())
	return e
}
