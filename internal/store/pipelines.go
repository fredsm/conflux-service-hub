package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
)

type PipelineRecord struct {
	Definition processing.Definition `json:"definition"`
	Revision   uint64                `json:"revision"`
}
type PipelineDraft struct {
	Definition   processing.Definition `json:"definition"`
	BaseRevision uint64                `json:"base_revision"`
	Token        string                `json:"token"`
}

// Pipeline registry mutations are trusted internal methods only at 6C;
// management routes and actor-authorized wrappers are a later checkpoint.
func pipelineHead(ctx context.Context, tx *sql.Tx, id string) (uint64, error) {
	var n uint64
	err := tx.QueryRowContext(ctx, "SELECT latest_revision FROM pipeline_heads WHERE id=?", id).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}
func scanPipelineDraft(row interface{ Scan(...any) error }, id string) (PipelineDraft, error) {
	var d PipelineDraft
	var raw []byte
	if err := row.Scan(&d.BaseRevision, &raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = ErrNotFound
		}
		return d, err
	}
	def, err := processing.Decode(raw)
	if err != nil || def.ID != id {
		return d, processing.ErrDefinition
	}
	d.Definition = def
	d.Token = draftToken(d.BaseRevision, raw)
	return d, nil
}
func (s *Store) PipelineDraft(ctx context.Context, id string) (PipelineDraft, error) {
	return scanPipelineDraft(s.db.QueryRowContext(ctx, "SELECT base_revision,definition FROM pipeline_drafts WHERE id=?", id), id)
}
func (s *Store) SavePipelineDraft(ctx context.Context, d processing.Definition, base uint64, token string) (PipelineDraft, error) {
	if _, err := processing.Compile(d); err != nil {
		return PipelineDraft{}, err
	}
	raw, err := json.Marshal(d)
	if err != nil || len(raw) > processing.MaxDefinitionBytes {
		return PipelineDraft{}, processing.ErrDefinition
	}
	if base >= 1<<63-1 {
		return PipelineDraft{}, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PipelineDraft{}, err
	}
	defer tx.Rollback()
	actual, err := pipelineHead(ctx, tx, d.ID)
	if err != nil {
		return PipelineDraft{}, err
	}
	if actual != base {
		return PipelineDraft{}, ErrConflict
	}
	old, err := scanPipelineDraft(tx.QueryRowContext(ctx, "SELECT base_revision,definition FROM pipeline_drafts WHERE id=?", d.ID), d.ID)
	if err == nil {
		if old.Token != token {
			return PipelineDraft{}, ErrConflict
		}
	} else if !errors.Is(err, ErrNotFound) {
		return PipelineDraft{}, err
	} else if token != "" {
		return PipelineDraft{}, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO pipeline_drafts(id,base_revision,definition) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET base_revision=excluded.base_revision,definition=excluded.definition", d.ID, base, raw); err != nil {
		return PipelineDraft{}, err
	}
	if err = tx.Commit(); err != nil {
		return PipelineDraft{}, err
	}
	// Return a detached canonical definition, not caller-owned slice aliases.
	def, err := processing.Decode(raw)
	return PipelineDraft{Definition: def, BaseRevision: base, Token: draftToken(base, raw)}, err
}

func (s *Store) DeletePipelineDraft(ctx context.Context, id, token string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	d, err := scanPipelineDraft(tx.QueryRowContext(ctx, "SELECT base_revision,definition FROM pipeline_drafts WHERE id=?", id), id)
	if err != nil {
		return err
	}
	if d.Token != token {
		return ErrConflict
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM pipeline_drafts WHERE id=?", id); err != nil {
		return err
	}
	return tx.Commit()
}

// Publish creates an immutable revision. There is deliberately no update or
// deletion of published revisions, even if currently unreferenced.
func (s *Store) PublishPipeline(ctx context.Context, id, token string) (PipelineRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PipelineRecord{}, err
	}
	defer tx.Rollback()
	d, err := scanPipelineDraft(tx.QueryRowContext(ctx, "SELECT base_revision,definition FROM pipeline_drafts WHERE id=?", id), id)
	if err != nil {
		return PipelineRecord{}, err
	}
	if d.Token != token || d.BaseRevision >= 1<<63-1 {
		return PipelineRecord{}, ErrConflict
	}
	actual, err := pipelineHead(ctx, tx, id)
	if err != nil {
		return PipelineRecord{}, err
	}
	if actual != d.BaseRevision {
		return PipelineRecord{}, ErrConflict
	}
	if _, err = processing.Compile(d.Definition); err != nil {
		return PipelineRecord{}, err
	}
	raw, err := json.Marshal(d.Definition)
	if err != nil {
		return PipelineRecord{}, err
	}
	next := actual + 1
	if _, err = tx.ExecContext(ctx, "INSERT INTO pipeline_heads(id,latest_revision) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET latest_revision=excluded.latest_revision", id, next); err != nil {
		return PipelineRecord{}, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO pipeline_revisions(id,revision,definition) VALUES(?,?,?)", id, next, raw); err != nil {
		return PipelineRecord{}, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM pipeline_drafts WHERE id=?", id); err != nil {
		return PipelineRecord{}, err
	}
	if err = tx.Commit(); err != nil {
		return PipelineRecord{}, err
	}
	return PipelineRecord{Definition: d.Definition, Revision: next}, nil
}
func pipelineRevision(ctx context.Context, q queryer, id string, revision uint64) (PipelineRecord, error) {
	if !processing.ValidID(id) || revision == 0 || revision >= 1<<63 {
		return PipelineRecord{}, processing.ErrDefinition
	}
	var raw []byte
	err := q.QueryRowContext(ctx, "SELECT definition FROM pipeline_revisions WHERE id=? AND revision=?", id, revision).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return PipelineRecord{}, ErrNotFound
	}
	if err != nil {
		return PipelineRecord{}, err
	}
	d, err := processing.Decode(raw)
	if err != nil || d.ID != id {
		return PipelineRecord{}, processing.ErrDefinition
	}
	return PipelineRecord{Definition: d, Revision: revision}, nil
}
func (s *Store) PipelineRevision(ctx context.Context, id string, revision uint64) (PipelineRecord, error) {
	return pipelineRevision(ctx, s.db, id, revision)
}
func (s *Store) CompilePipeline(ctx context.Context, id string, revision uint64, direction processing.Direction) (*processing.Plan, error) {
	r, err := s.PipelineRevision(ctx, id, revision)
	if err != nil {
		return nil, err
	}
	plan, err := processing.Compile(r.Definition)
	if err != nil {
		return nil, err
	}
	if !plan.Allows(direction) {
		return nil, processing.ErrDefinition
	}
	return plan, nil
}
func (s *Store) ListPipelines(ctx context.Context, after string, limit int) ([]PipelineRecord, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT h.id,h.latest_revision,r.definition FROM pipeline_heads h JOIN pipeline_revisions r ON r.id=h.id AND r.revision=h.latest_revision WHERE h.id>? ORDER BY h.id LIMIT ?", after, boundedLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PipelineRecord{}
	for rows.Next() {
		var id string
		var rev uint64
		var raw []byte
		if err = rows.Scan(&id, &rev, &raw); err != nil {
			return nil, err
		}
		d, err := processing.Decode(raw)
		if err != nil || d.ID != id {
			return nil, processing.ErrDefinition
		}
		out = append(out, PipelineRecord{Definition: d, Revision: rev})
	}
	return out, rows.Err()
}

// Validate only explicit revision pins. Legacy unversioned references remain
// readable, but executable adapters require exact published revision pins.
func validatePipelineBindings(ctx context.Context, q queryer, d flux.Definition) error {
	for _, b := range []struct {
		id  string
		rev uint64
		dir processing.Direction
	}{
		{d.RequestPipeline, d.RequestPipelineRevision, processing.Request},
		{d.ResponsePipeline, d.ResponsePipelineRevision, processing.Response},
	} {
		if b.rev == 0 {
			continue
		}
		r, err := pipelineRevision(ctx, q, b.id, b.rev)
		if err != nil {
			return err
		}
		p, err := processing.Compile(r.Definition)
		if err != nil || (!p.Allows(b.dir) && !(flux.IsDirectType(d.Type) && b.dir == processing.Request && p.Allows(processing.Direct))) {
			return processing.ErrDefinition
		}
	}
	return nil
}
func (s *Store) ValidatePipelineBindings(ctx context.Context, d flux.Definition) error {
	return validatePipelineBindings(ctx, s.db, d)
}

type PipelineConsumer struct {
	FluxID   string `json:"flux_id"`
	Revision uint64 `json:"revision"`
	Source   string `json:"source"`
}

// Consumers includes desired, draft and historical use. Published revisions
// cannot be removed, so even references outside this bounded view are safe.
func (s *Store) PipelineConsumers(ctx context.Context, id string, rev uint64, limit int) ([]PipelineConsumer, error) {
	if !processing.ValidID(id) || rev == 0 || rev >= 1<<63 {
		return nil, processing.ErrDefinition
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,revision,source FROM (
      SELECT id,revision,'desired' AS source,definition FROM fluxes
      UNION ALL SELECT id,base_revision,'draft',definition FROM flux_drafts
      UNION ALL SELECT flux_id,revision,'history',definition FROM flux_revisions
    ) WHERE (json_extract(CAST(definition AS TEXT),'$.requestPipeline')=? AND json_extract(CAST(definition AS TEXT),'$.requestPipelineRevision')=?)
    OR (json_extract(CAST(definition AS TEXT),'$.responsePipeline')=? AND json_extract(CAST(definition AS TEXT),'$.responsePipelineRevision')=?)
    ORDER BY id,revision,source LIMIT ?`, id, rev, id, rev, boundedLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PipelineConsumer{}
	for rows.Next() {
		var r PipelineConsumer
		if err = rows.Scan(&r.FluxID, &r.Revision, &r.Source); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PipelineHistory(ctx context.Context, id string, after uint64, limit int) ([]PipelineRecord, error) {
	if !processing.ValidID(id) || after >= 1<<63 {
		return nil, processing.ErrDefinition
	}
	rows, err := s.db.QueryContext(ctx, "SELECT revision,definition FROM pipeline_revisions WHERE id=? AND revision>? ORDER BY revision LIMIT ?", id, after, boundedLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PipelineRecord{}
	for rows.Next() {
		var rev uint64
		var raw []byte
		if err = rows.Scan(&rev, &raw); err != nil {
			return nil, err
		}
		d, err := processing.Decode(raw)
		if err != nil || d.ID != id {
			return nil, processing.ErrDefinition
		}
		out = append(out, PipelineRecord{Definition: d, Revision: rev})
	}
	return out, rows.Err()
}
