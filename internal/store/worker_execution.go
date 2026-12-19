package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// Trusted Core opt-in only. Default desired-state writes remain embedded.
func (s *Store) EnableWorkerExecution() { s.workerExecution.Store(true) }
func (s *Store) ValidateWorkerExecution(ctx context.Context, d flux.Definition) error {
	if !s.workerExecution.Load() {
		return flux.ErrPlacement
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = validateWorkerExecutionTx(ctx, tx, d, true); e != nil {
		return e
	}
	return tx.Commit()
}
func validateWorkerExecutionTx(ctx context.Context, tx *sql.Tx, d flux.Definition, capacity bool) error {
	if _, e := flux.WorkerStaticSettings(d); e != nil {
		return e
	}
	if !d.Enabled {
		return nil
	}
	groupLimit := 0
	if d.Runtime == flux.SharedWorker {
		g, e := scanWorkerGroup(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM worker_groups WHERE id=?", d.WorkerGroup))
		if e != nil {
			return e
		}
		// Resource limits must not silently become advisory once execution begins.
		if !g.Definition.Enabled || g.Revision != d.WorkerGroupRevision || g.Definition.MemoryBytes != 0 || g.Definition.CPUQuotaPercent != 0 {
			return flux.ErrPlacement
		}
		groupLimit = g.Definition.MaxFluxes
	}
	if !capacity {
		return nil
	}
	rows, e := tx.QueryContext(ctx, "SELECT definition FROM fluxes WHERE id<>?", d.ID)
	if e != nil {
		return e
	}
	defer rows.Close()
	count := 1
	key := func(x flux.Definition) string {
		if x.Runtime == flux.SharedWorker {
			return "group:" + x.WorkerGroup
		}
		return "flux:" + x.ID
	}
	processes := map[string]bool{key(d): true}
	for rows.Next() {
		var raw []byte
		var other flux.Definition
		if e = rows.Scan(&raw); e != nil {
			return e
		}
		if json.Unmarshal(raw, &other) != nil {
			return flux.ErrPlacement
		}
		if other.Enabled && flux.IsWorkerRuntime(other.Runtime) {
			processes[key(other)] = true
			if len(processes) > 64 {
				return flux.ErrPlacement
			}
			if groupLimit > 0 && other.Runtime == flux.SharedWorker && other.WorkerGroup == d.WorkerGroup {
				count++
				if count > groupLimit {
					return flux.ErrPlacement
				}
			}
		}
	}
	return rows.Err()
}

// CheckWorkerDispatch performs a live desired/group revision fence in one
// transaction. Static workers have no dependency or secret grants to recheck.
func (s *Store) CheckWorkerDispatch(ctx context.Context, id string, rev uint64) (flux.DirectSettings, error) {
	if !s.workerExecution.Load() {
		return flux.DirectSettings{}, flux.ErrPlacement
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return flux.DirectSettings{}, e
	}
	defer tx.Rollback()
	var raw []byte
	var actual uint64
	var d flux.Definition
	if e = tx.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", id).Scan(&actual, &raw); e != nil {
		return flux.DirectSettings{}, e
	}
	if actual != rev || rev == 0 || json.Unmarshal(raw, &d) != nil || d.ID != id || !d.Enabled {
		return flux.DirectSettings{}, ErrDenied
	}
	if e = validateWorkerExecutionTx(ctx, tx, d, false); e != nil {
		return flux.DirectSettings{}, e
	}
	settings, e := flux.WorkerStaticSettings(d)
	if e != nil {
		return settings, e
	}
	return settings, tx.Commit()
}
