package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

type BlueprintRecord struct {
	Definition blueprint.Definition `json:"definition"`
	Revision   uint64               `json:"revision"`
}

func scanBlueprint(row interface{ Scan(...any) error }) (BlueprintRecord, error) {
	var r BlueprintRecord
	var id string
	var raw []byte
	if e := row.Scan(&id, &r.Revision, &raw); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return r, ErrNotFound
		}
		return r, e
	}
	if len(raw) > blueprint.MaxBytes || json.Unmarshal(raw, &r.Definition) != nil || r.Definition.ID != id || r.Revision == 0 || r.Revision > blueprint.MaxRevisions {
		return BlueprintRecord{}, blueprint.ErrInvalid
	}
	return r, nil
}

func (s *Store) Blueprint(ctx context.Context, id string) (BlueprintRecord, error) {
	return scanBlueprint(s.db.QueryRowContext(ctx, "SELECT id,revision,definition FROM blueprints WHERE id=?", id))
}

func (s *Store) BlueprintRevision(ctx context.Context, id string, rev uint64) (BlueprintRecord, error) {
	if rev == 0 || rev > blueprint.MaxRevisions {
		return BlueprintRecord{}, ErrNotFound
	}
	return scanBlueprint(s.db.QueryRowContext(ctx, "SELECT blueprint_id,revision,definition FROM blueprint_revisions WHERE blueprint_id=? AND revision=?", id, rev))
}

func (s *Store) ListBlueprints(ctx context.Context, after string, limit int) ([]BlueprintRecord, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT id,revision,definition FROM blueprints WHERE id>? ORDER BY id LIMIT ?", after, boundedLimit(limit))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []BlueprintRecord{}
	for rows.Next() {
		r, e := scanBlueprint(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) BlueprintHistory(ctx context.Context, id string, after uint64, limit int) ([]BlueprintRecord, error) {
	if after > blueprint.MaxRevisions {
		return nil, ErrConflict
	}
	rows, e := s.db.QueryContext(ctx, "SELECT blueprint_id,revision,definition FROM blueprint_revisions WHERE blueprint_id=? AND revision>? ORDER BY revision LIMIT ?", id, after, boundedLimit(limit))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []BlueprintRecord{}
	for rows.Next() {
		r, e := scanBlueprint(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutBlueprint stores only metadata; it does not claim or mutate any Flux.
func (s *Store) PutBlueprint(ctx context.Context, a SessionActor, d blueprint.Definition, expected uint64, now time.Time) (BlueprintRecord, error) {
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return BlueprintRecord{},e};defer tx.Rollback()
 if _,e=requireActor(ctx,tx,a,security.BlueprintWrite,true,now);e!=nil{return BlueprintRecord{},e}
 out,e:=putBlueprintTx(ctx,tx,d,expected);if e!=nil{return out,e}
 if e=audit(ctx,tx,now,"human",a.UserID,"blueprint.put",d.ID,"success");e!=nil{return BlueprintRecord{},e}
 if e=tx.Commit();e!=nil{return BlueprintRecord{},e};return out,nil
}

// putBlueprintTx is the common revision write; callers own authorization,
// audit and transaction scope, including source provenance on Git imports.
func putBlueprintTx(ctx context.Context,tx *sql.Tx,d blueprint.Definition,expected uint64)(BlueprintRecord,error){
	var out BlueprintRecord
	if e := d.Validate(); e != nil {
		return out, e
	}
	if expected >= blueprint.MaxRevisions {
		return out, ErrConflict
	}
	raw, e := json.Marshal(d)
	if e != nil {
		return out, e
	}
	var actual uint64
	e = tx.QueryRowContext(ctx, "SELECT revision FROM blueprints WHERE id=?", d.ID).Scan(&actual)
	if errors.Is(e, sql.ErrNoRows) {
		if expected != 0 {
			return out, ErrConflict
		}
		var n int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM blueprints").Scan(&n); e != nil {
			return out, e
		}
		if n >= blueprint.MaxBlueprints {
			return out, ErrConflict
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO blueprints(id,revision,definition) VALUES(?,?,?)", d.ID, 1, raw)
	} else if e == nil {
		if actual != expected {
			return out, ErrConflict
		}
		_, e = tx.ExecContext(ctx, "UPDATE blueprints SET revision=?,definition=? WHERE id=?", expected+1, raw, d.ID)
	}
	if e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO blueprint_revisions(blueprint_id,revision,definition) VALUES(?,?,?)", d.ID, expected+1, raw); e != nil {
		return out, e
	}
	return BlueprintRecord{Definition:d,Revision:expected+1},nil
}

func (s *Store) CheckBlueprintActor(ctx context.Context, a SessionActor, now time.Time) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.BlueprintWrite, true, now); e != nil {
		return e
	}
	return tx.Commit()
}
