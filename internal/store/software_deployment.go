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

type DeploymentChange struct {
	TargetID            string  `json:"target_id"`
	PublicationID       string  `json:"publication_id"`
	PublicationRevision uint64  `json:"publication_revision"`
	ExpectedRevision    *uint64 `json:"expected_revision"`
}

func (s *Store) EnableSoftwareDeployment(ctx context.Context) error {
	if _, e := software.CheckDeploymentHost(); e != nil {
		return e
	}
	_, e := s.db.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES('administrator','management.software.deployment.execute'),('administrator','management.software.deployment.rollback') ON CONFLICT DO NOTHING")
	return e
}

const deploymentHeadSelect = "SELECT id,revision,definition FROM software_deployments"

func scanDeployment(row interface{ Scan(...any) error }) (software.InstallPlan, error) {
	var p software.InstallPlan
	var id string
	var rev uint64
	var raw []byte
	if e := row.Scan(&id, &rev, &raw); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return p, ErrNotFound
		}
		return p, e
	}
	if len(raw) > software.MaxMetadataBytes || json.Unmarshal(raw, &p) != nil || !p.Valid() || p.DeploymentID != id || p.Revision != rev {
		return software.InstallPlan{}, software.ErrInvalid
	}
	return p, nil
}
func getDeployment(ctx context.Context, q queryer, id string, rev uint64) (software.InstallPlan, error) {
	if !software.ValidID(id) || rev >= 1<<63 {
		return software.InstallPlan{}, software.ErrInvalid
	}
	if rev == 0 {
		return scanDeployment(q.QueryRowContext(ctx, deploymentHeadSelect+" WHERE id=?", id))
	}
	return scanDeployment(q.QueryRowContext(ctx, "SELECT deployment_id,revision,definition FROM software_deployment_revisions WHERE deployment_id=? AND revision=?", id, rev))
}
func (s *Store) SoftwareDeployment(ctx context.Context, id string, rev uint64) (software.InstallPlan, error) {
	return getDeployment(ctx, s.db, id, rev)
}
func (s *Store) ListSoftwareDeployments(ctx context.Context, after string, limit int) ([]software.InstallPlan, error) {
	if limit < 1 || limit > 100 || (after != "" && !software.ValidID(after)) {
		return nil, software.ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, deploymentHeadSelect+" WHERE id>? ORDER BY id LIMIT ?", after, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []software.InstallPlan{}
	for rows.Next() {
		p, e := scanDeployment(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func deploymentPlan(ctx context.Context, tx *sql.Tx, id string, rev uint64, t software.InstallTarget, pubID string, pubRev uint64, now time.Time) (software.InstallPlan, error) {
	var p software.InstallPlan
	pub, e := publication(ctx, tx, pubID)
	if e != nil {
		return p, e
	}
	if !pub.Enabled || pub.Revision != pubRev || pub.SoftwareID != t.SoftwareID {
		return p, ErrConflict
	}
	obj, e := publicationEvidence(ctx, tx, pub, now)
	if e != nil {
		return p, e
	}
	var version string
	var assetRaw, evRaw []byte
	e = tx.QueryRowContext(ctx, `SELECT r.version,l.metadata,v.evidence FROM software_releases r
 JOIN software_release_artifacts l ON l.release_id=r.id JOIN software_verifications v ON v.id=?
 WHERE r.id=? AND l.asset_id=?`, pub.VerificationID, pub.ReleaseID, pub.AssetID).Scan(&version, &assetRaw, &evRaw)
	if e != nil {
		return p, e
	}
	var asset software.AssetCandidate
	var ev software.Evidence
	if len(assetRaw) > software.MaxMetadataBytes || len(evRaw) > software.MaxMetadataBytes || json.Unmarshal(assetRaw, &asset) != nil || json.Unmarshal(evRaw, &ev) != nil || asset.ID != pub.AssetID || asset.Platform != t.Platform {
		return p, ErrDenied
	}
	p = software.InstallPlan{DeploymentID: id, Revision: rev, TargetID: t.ID, TargetFingerprint: t.Fingerprint(), PublicationID: pub.ID, PublicationRevision: pub.Revision, SoftwareID: pub.SoftwareID, SoftwareRevision: pub.SoftwareRevision, ReleaseID: pub.ReleaseID, VerificationID: pub.VerificationID, AssetID: pub.AssetID, Version: version, Platform: asset.Platform, Digest: obj.Digest, Size: obj.Size, Proof: ev.Proof}
	if e = p.CheckTarget(t); e != nil {
		return software.InstallPlan{}, ErrDenied
	}
	return p, nil
}
func (s *Store) PutSoftwareDeployment(ctx context.Context, a SessionActor, id string, c DeploymentChange, now time.Time) (software.InstallPlan, error) {
	targets, e := software.CheckDeploymentHost()
	if e != nil {
		return software.InstallPlan{}, e
	}
	t, e := software.FindInstallTarget(targets, c.TargetID)
	if e != nil {
		return software.InstallPlan{}, e
	}
	return s.putSoftwareDeployment(ctx, a, id, c, t, now)
}
func (s *Store) putSoftwareDeployment(ctx context.Context, a SessionActor, id string, c DeploymentChange, t software.InstallTarget, now time.Time) (software.InstallPlan, error) {
	var p software.InstallPlan
	if !software.ValidID(id) || !t.Valid() || t.ID != c.TargetID || c.ExpectedRevision == nil || *c.ExpectedRevision >= 1<<63-1 || !software.ValidID(c.PublicationID) || c.PublicationRevision < 1 || c.PublicationRevision >= 1<<63 {
		return p, software.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return p, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.SoftwareDeploy, true, now); e != nil {
		return p, e
	}
	expected := *c.ExpectedRevision
	old, e := getDeployment(ctx, tx, id, 0)
	if expected == 0 {
		if e == nil {
			return p, ErrConflict
		}
		if !errors.Is(e, ErrNotFound) {
			return p, e
		}
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM software_deployments").Scan(&count); e != nil {
			return p, e
		}
		if count >= software.MaxTargets {
			return p, software.ErrLimit
		}
		// One durable deployment identity per target. Never retarget an existing deployment.
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM software_deployments WHERE json_extract(CAST(definition AS TEXT),'$.target_id')=?", t.ID).Scan(&count); e != nil {
			return p, e
		}
		if count != 0 {
			return p, ErrConflict
		}
	} else {
		if e != nil {
			return p, e
		}
		if old.Revision != expected || old.TargetID != t.ID || old.SoftwareID != t.SoftwareID {
			return p, ErrConflict
		}
		if expected >= 256 {
			return p, software.ErrLimit
		}
	}
	p, e = deploymentPlan(ctx, tx, id, expected+1, t, c.PublicationID, c.PublicationRevision, now)
	if e != nil {
		return p, e
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return p, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO software_deployments(id,revision,definition) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,definition=excluded.definition", id, p.Revision, raw); e != nil {
		return p, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO software_deployment_revisions(deployment_id,revision,software_id,software_revision,digest,definition) VALUES(?,?,?,?,?,?)", id, p.Revision, p.SoftwareID, p.SoftwareRevision, p.Digest, raw); e != nil {
		return p, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.deployment.put", id, "success"); e != nil {
		return p, e
	}
	return p, tx.Commit()
}

// Export is not execution or an observation. Only a current, authorized plan
// can be exported. The offline host adapter must independently trust bytes.
func (s *Store) ExportInstallPlan(ctx context.Context, a SessionActor, id string, rev uint64, now time.Time) (software.InstallPlan, error) {
	targets, e := software.CheckDeploymentHost()
	if e != nil {
		return software.InstallPlan{}, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return software.InstallPlan{}, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.SoftwareDeploy, true, now); e != nil {
		return software.InstallPlan{}, e
	}
	old, e := getDeployment(ctx, tx, id, 0)
	if e != nil {
		return old, e
	}
	if old.Revision != rev {
		return old, ErrConflict
	}
	t, e := software.FindInstallTarget(targets, old.TargetID)
	if e != nil {
		return old, e
	}
	p, e := deploymentPlan(ctx, tx, id, rev, t, old.PublicationID, old.PublicationRevision, now)
	if e != nil {
		return p, e
	}
	if !reflect.DeepEqual(old, p) {
		return software.InstallPlan{}, ErrConflict
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.deployment.export", id, "success"); e != nil {
		return software.InstallPlan{}, e
	}
	return p, tx.Commit()
}
