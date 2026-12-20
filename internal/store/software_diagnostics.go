package store

import (
	"context"
	"database/sql"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"sort"
	"time"
)

type AcquisitionRuntimeStatus struct {
	Available        bool `json:"available"`
	Busy             bool `json:"busy"`
	RecoveryRequired bool `json:"recovery_required"`
	ActiveRemoteJob  bool `json:"active_remote_job"`
	Readers          int  `json:"readers"`
}

func (m *AcquisitionManager) SoftwareRuntimeStatus() AcquisitionRuntimeStatus {
	if m == nil {
		return AcquisitionRuntimeStatus{}
	}
	if !m.mu.TryLock() {
		return AcquisitionRuntimeStatus{Available: true, Busy: true}
	}
	defer m.mu.Unlock()
	return AcquisitionRuntimeStatus{Available: !m.closed, Busy: m.active != "", RecoveryRequired: m.dirty, ActiveRemoteJob: m.active != "", Readers: m.readers}
}

type SoftwareTargetDiagnostic struct {
	TargetID              string            `json:"target_id"`
	Provisioned           bool              `json:"provisioned"`
	Online                bool              `json:"online"`
	DeploymentID          string            `json:"deployment_id,omitempty"`
	DesiredRevision       uint64            `json:"desired_revision,omitempty"`
	Active                *software.PlanRef `json:"last_reported_active,omitempty"`
	ObservationStatus     string            `json:"observation_status"`
	ObservationAt         int64             `json:"observation_at,omitempty"`
	ObservationStale      bool              `json:"observation_stale"`
	LastPollAt            int64             `json:"last_poll_at,omitempty"`
	AgentStale            bool              `json:"agent_stale"`
	OperationID           string            `json:"operation_id,omitempty"`
	OperationPhase        string            `json:"operation_phase,omitempty"`
	PendingSince          int64             `json:"pending_since,omitempty"`
	ClaimedAt             int64             `json:"claimed_at,omitempty"`
	LastAdmissionAt       int64             `json:"last_admission_at,omitempty"`
	AdmissionBlocked      bool              `json:"admission_blocked"`
	CancellationRequested bool              `json:"cancellation_requested"`
}
type SoftwareDiagnostics struct {
	ArtifactCount       int64                      `json:"artifact_count"`
	ArtifactBytes       int64                      `json:"artifact_bytes"`
	ArtifactStates      map[string]int64           `json:"artifact_states"`
	EnabledPublications int64                      `json:"enabled_publications"`
	AcquisitionJobs     map[string]int64           `json:"acquisition_jobs"`
	LifecycleJobs       map[string]int64           `json:"lifecycle_jobs"`
	OperationPhases     map[string]int64           `json:"operation_phases"`
	Targets             []SoftwareTargetDiagnostic `json:"targets"`
}

func (s *Store) SoftwareDiagnostics(ctx context.Context, targets []software.InstallTarget, now time.Time) (SoftwareDiagnostics, error) {
	d := SoftwareDiagnostics{ArtifactStates: map[string]int64{}, AcquisitionJobs: map[string]int64{}, LifecycleJobs: map[string]int64{}, OperationPhases: map[string]int64{}, Targets: []SoftwareTargetDiagnostic{}}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return d, e
	}
	defer tx.Rollback()
	if e = tx.QueryRowContext(ctx, "SELECT count(*),COALESCE(sum(size),0) FROM software_artifacts").Scan(&d.ArtifactCount, &d.ArtifactBytes); e != nil {
		return d, e
	}
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM software_publications WHERE enabled=1").Scan(&d.EnabledPublications); e != nil {
		return d, e
	}
	// Fixed queries only, with bounded state vocabularies.
	for _, item := range []struct {
		query string
		out   map[string]int64
	}{
		{"SELECT state,count(*) FROM software_artifacts GROUP BY state", d.ArtifactStates},
		{"SELECT state,count(*) FROM software_jobs WHERE kind='acquire' GROUP BY state", d.AcquisitionJobs},
		{"SELECT state,count(*) FROM software_jobs WHERE kind='lifecycle' GROUP BY state", d.LifecycleJobs},
		{"SELECT phase,count(*) FROM software_operations GROUP BY phase", d.OperationPhases},
	} {
		rows, e := tx.QueryContext(ctx, item.query)
		if e != nil {
			return d, e
		}
		for rows.Next() {
			var name string
			var n int64
			if e = rows.Scan(&name, &n); e != nil {
				rows.Close()
				return d, e
			}
			if len(item.out) >= 16 || len(name) > 32 {
				rows.Close()
				return d, software.ErrInvalid
			}
			item.out[name] = n
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return d, e
		}
	}
	byTarget := map[string]SoftwareTargetDiagnostic{}
	for _, t := range targets {
		x := SoftwareTargetDiagnostic{TargetID: t.ID, Provisioned: true, Online: t.Lifecycle != nil && t.Lifecycle.Online != nil, ObservationStatus: "unknown"}
		if x.Online {
			c, e := readAgentContact(ctx, tx, t.ID)
			if e != nil {
				return d, e
			}
			if c.ClientID == t.Lifecycle.Online.ClientID {
				x.LastPollAt = c.LastPollAt
			}
			x.AgentStale = x.LastPollAt == 0 || now.Unix()-x.LastPollAt > 300
		}
		byTarget[t.ID] = x
	}
	rows, e := tx.QueryContext(ctx, deploymentHeadSelect+" ORDER BY id LIMIT 65")
	if e != nil {
		return d, e
	}
	plans := []software.InstallPlan{}
	for rows.Next() {
		p, e := scanDeployment(rows)
		if e != nil {
			rows.Close()
			return d, e
		}
		plans = append(plans, p)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return d, e
	}
	if len(plans) > software.MaxTargets {
		return d, software.ErrLimit
	}
	for _, p := range plans {
		x := byTarget[p.TargetID]
		x.TargetID = p.TargetID
		x.DeploymentID = p.DeploymentID
		x.DesiredRevision = p.Revision
		x.ObservationStatus = "unknown"
		obs, e := observation(ctx, tx, p.DeploymentID)
		if e != nil {
			return d, e
		}
		if obs != nil {
			x.ObservationStatus = obs.Receipt.Status
			x.ObservationAt = obs.ObservedAt
			x.Active = obs.Receipt.Active
			x.ObservationStale = now.Unix()-obs.ObservedAt > 900
		}
		var id string
		var since int64
		e = tx.QueryRowContext(ctx, `SELECT o.id,j.created_at FROM software_operations o JOIN software_jobs j ON j.id=o.job_id
  WHERE o.deployment_id=? AND o.phase IN ('requested','recovery-required') ORDER BY o.id LIMIT 1`, p.DeploymentID).Scan(&id, &since)
		if e == nil {
			o, e := operation(ctx, tx, id)
			if e != nil {
				return d, e
			}
			x.OperationID = id
			x.OperationPhase = o.Phase
			x.PendingSince = since
			x.CancellationRequested = o.CancelRequested
			if o.Delivery != nil {
				x.ClaimedAt = o.Delivery.ClaimedAt
				x.LastAdmissionAt = o.Delivery.LastCheckAt
				x.AdmissionBlocked = o.Delivery.Blocked
			}
		} else if !errors.Is(e, sql.ErrNoRows) {
			return d, e
		}
		byTarget[p.TargetID] = x
	}
	for _, x := range byTarget {
		d.Targets = append(d.Targets, x)
	}
	sort.Slice(d.Targets, func(i, j int) bool { return d.Targets[i].TargetID < d.Targets[j].TargetID })
	return d, tx.Commit()
}
