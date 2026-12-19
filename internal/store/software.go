package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
)

type SoftwareRecord[T any] struct {
	Definition T      `json:"definition"`
	Revision   uint64 `json:"revision"`
}
type softwareMetadata interface {
	software.Registry | software.Definition
	Validate() error
}

// Table names are internal constants, never supplied by management requests.
type softwareTable struct {
	head, history, id string
	max               int
}

var registryTable = softwareTable{"software_registries", "software_registry_revisions", "registry_id", software.MaxRegistries}
var definitionTable = softwareTable{"software_definitions", "software_definition_revisions", "software_id", software.MaxDefinitions}

func scanSoftware[T softwareMetadata](row interface{ Scan(...any) error }) (SoftwareRecord[T], error) {
	var r SoftwareRecord[T]
	var id string
	var raw []byte
	if e := row.Scan(&id, &r.Revision, &raw); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return r, ErrNotFound
		}
		return r, e
	}
	if json.Unmarshal(raw, &r.Definition) != nil || r.Revision == 0 || r.Revision >= 1<<63 || r.Definition.Validate() != nil || softwareID(r.Definition) != id {
		return SoftwareRecord[T]{}, software.ErrInvalid
	}
	return r, nil
}
func softwareID[T softwareMetadata](d T) string {
	switch v := any(d).(type) {
	case software.Registry:
		return v.ID
	case software.Definition:
		return v.ID
	}
	return ""
}
func softwareGet[T softwareMetadata](ctx context.Context, q queryer, t softwareTable, id string, rev uint64) (SoftwareRecord[T], error) {
	if !software.ValidID(id) || rev >= 1<<63 {
		return SoftwareRecord[T]{}, software.ErrInvalid
	}
	if rev == 0 {
		return scanSoftware[T](q.QueryRowContext(ctx, "SELECT id,revision,definition FROM "+t.head+" WHERE id=?", id))
	}
	return scanSoftware[T](q.QueryRowContext(ctx, "SELECT "+t.id+",revision,definition FROM "+t.history+" WHERE "+t.id+"=? AND revision=?", id, rev))
}
func softwareList[T softwareMetadata](ctx context.Context, s *Store, t softwareTable, after string, limit int) ([]SoftwareRecord[T], error) {
	if after != "" && !software.ValidID(after) {
		return nil, software.ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, "SELECT id,revision,definition FROM "+t.head+" WHERE id>? ORDER BY id LIMIT ?", after, boundedLimit(limit))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []SoftwareRecord[T]{}
	for rows.Next() {
		r, e := scanSoftware[T](rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (s *Store) SoftwareRegistry(ctx context.Context, id string, rev uint64) (SoftwareRecord[software.Registry], error) {
	return softwareGet[software.Registry](ctx, s.db, registryTable, id, rev)
}
func (s *Store) SoftwareDefinition(ctx context.Context, id string, rev uint64) (SoftwareRecord[software.Definition], error) {
	return softwareGet[software.Definition](ctx, s.db, definitionTable, id, rev)
}
func (s *Store) ListSoftwareRegistries(ctx context.Context, after string, limit int) ([]SoftwareRecord[software.Registry], error) {
	return softwareList[software.Registry](ctx, s, registryTable, after, limit)
}
func (s *Store) ListSoftwareDefinitions(ctx context.Context, after string, limit int) ([]SoftwareRecord[software.Definition], error) {
	return softwareList[software.Definition](ctx, s, definitionTable, after, limit)
}

func checkSoftwarePin(ctx context.Context, tx *sql.Tx, p *software.CredentialPin, kind string, now time.Time) error {
	if p == nil {
		return nil
	}
	r, e := getVault(ctx, tx, p.RecordID)
	if errors.Is(e, ErrNotFound) {
		return software.ErrInvalid
	}
	if e != nil {
		return e
	}
	if !r.Enabled || r.Type != kind || r.Version != int64(p.Version) || r.ExpiresAt != nil && *r.ExpiresAt <= now.Unix() {
		return software.ErrInvalid
	}
	return nil
}
func pinID(p *software.CredentialPin) any {
	if p == nil {
		return nil
	}
	return p.RecordID
}
func putSoftware[T softwareMetadata](ctx context.Context, s *Store, a SessionActor, t softwareTable, d T, expected uint64, now time.Time) (SoftwareRecord[T], error) {
	var out SoftwareRecord[T]
	if d.Validate() != nil {
		return out, software.ErrInvalid
	}
	if expected >= software.MaxRevisions {
		return out, ErrConflict
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.SoftwareRegistryWrite, true, now); e != nil {
		return out, e
	}
	id := softwareID(d)
	old, e := softwareGet[T](ctx, tx, t, id, 0)
	if errors.Is(e, ErrNotFound) {
		if expected != 0 {
			return out, ErrConflict
		}
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM "+t.head).Scan(&count); e != nil {
			return out, e
		}
		if count >= t.max {
			return out, ErrConflict
		}
	} else if e != nil {
		return out, e
	} else if old.Revision != expected {
		return out, ErrConflict
	}
	// Revision-pinned dependency validation is in the same write transaction.
	switch v := any(d).(type) {
	case software.Registry:
		if e = checkSoftwarePin(ctx, tx, v.Credential, "api-token", now); e != nil {
			return out, e
		}
	case software.Definition:
		reg, err := softwareGet[software.Registry](ctx, tx, registryTable, v.RegistryID, 0)
		if errors.Is(err, ErrNotFound) {
			return out, software.ErrInvalid
		}
		if err != nil {
			return out, err
		}
		if reg.Revision != v.RegistryRevision {
			return out, ErrConflict
		}
		if e = checkSoftwarePin(ctx, tx, v.Trust.Key, "verification-key", now); e != nil {
			return out, e
		}
	}
	raw, e := json.Marshal(d)
	if e != nil {
		return out, e
	}
	rev := expected + 1
	if expected == 0 {
		_, e = tx.ExecContext(ctx, "INSERT INTO "+t.head+"(id,revision,definition) VALUES(?,?,?)", id, rev, raw)
	} else {
		_, e = tx.ExecContext(ctx, "UPDATE "+t.head+" SET revision=?,definition=? WHERE id=?", rev, raw, id)
	}
	if e != nil {
		return out, e
	}
	action := ""
	switch v := any(d).(type) {
	case software.Registry:
		action = "software.registry.put"
		_, e = tx.ExecContext(ctx, "INSERT INTO software_registry_revisions(registry_id,revision,definition,credential_id) VALUES(?,?,?,?)", id, rev, raw, pinID(v.Credential))
	case software.Definition:
		action = "software.definition.put"
		_, e = tx.ExecContext(ctx, "INSERT INTO software_definition_revisions(software_id,revision,definition,registry_id,registry_revision,key_id) VALUES(?,?,?,?,?,?)", id, rev, raw, v.RegistryID, v.RegistryRevision, pinID(v.Trust.Key))
	default:
		return out, software.ErrInvalid
	}
	if e != nil {
		return out, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, action, id, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return SoftwareRecord[T]{Definition: d, Revision: rev}, nil
}
func (s *Store) PutSoftwareRegistry(ctx context.Context, a SessionActor, d software.Registry, expected uint64, now time.Time) (SoftwareRecord[software.Registry], error) {
	return putSoftware(ctx, s, a, registryTable, d, expected, now)
}
func (s *Store) PutSoftwareDefinition(ctx context.Context, a SessionActor, d software.Definition, expected uint64, now time.Time) (SoftwareRecord[software.Definition], error) {
	return putSoftware(ctx, s, a, definitionTable, d, expected, now)
}

// SetSoftwareCredentialGrant records authorization metadata only. Grants do
// not resolve Vault values and are never usable by a Flux. An edit or rotation
// requires an explicit new registry revision and grant. Old grants may be revoked.
func (s *Store) SetSoftwareCredentialGrant(ctx context.Context, a SessionActor, id string, rev uint64, allow bool, now time.Time) error {
	if rev == 0 {
		return software.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.SoftwareTrustWrite, true, now); e != nil {
		return e
	}
	if _, e = requireActor(ctx, tx, a, security.VaultWrite, true, now); e != nil {
		return e
	}
	r, e := softwareGet[software.Registry](ctx, tx, registryTable, id, rev)
	if e != nil {
		return e
	}
	p := r.Definition.Credential
	if p == nil {
		return software.ErrInvalid
	}
	action := "software.credential.revoke"
	if allow {
		current, err := softwareGet[software.Registry](ctx, tx, registryTable, id, 0)
		if err != nil {
			return err
		}
		if current.Revision != rev || !current.Definition.Enabled {
			return ErrConflict
		}
		if e = checkSoftwarePin(ctx, tx, p, "api-token", now); e != nil {
			return e
		}
		action = "software.credential.grant"
		_, e = tx.ExecContext(ctx, "INSERT INTO software_vault_grants(registry_id,registry_revision,record_id,record_version,operation,created_at) VALUES(?,?,?,?,'acquire',?) ON CONFLICT DO NOTHING", id, rev, p.RecordID, p.Version, now.Unix())
	} else {
		_, e = tx.ExecContext(ctx, "DELETE FROM software_vault_grants WHERE registry_id=? AND registry_revision=? AND record_id=? AND operation='acquire'", id, rev, p.RecordID)
	}
	if e != nil {
		return e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, action, id, "success"); e != nil {
		return e
	}
	return tx.Commit()
}
