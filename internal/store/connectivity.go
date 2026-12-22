package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

// ConnectivityRecord is a typed configuration record, not a running service.
// Retired IDs are never reused, so an old revision cannot target a new owner.
type ConnectivityRecord struct {
	Definition connectivity.Definition `json:"definition"`
	Revision int64 `json:"revision"`
}

const connectivitySelect = "SELECT m.id,m.revision,r.definition FROM connectivity_managed m LEFT JOIN resources r ON r.id=m.id WHERE m.retired=0"

type connectivityQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func strictConnectivityJSON(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil { return err }
	if err := dec.Decode(new(any)); err != io.EOF { return connectivity.ErrInvalid }
	return nil
}

func scanConnectivity(row interface{ Scan(...any) error }) (ConnectivityRecord, error) {
	var id string
	var raw []byte
	var rec ConnectivityRecord
	if err := row.Scan(&id, &rec.Revision, &raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) { return rec, ErrNotFound }
		return rec, err
	}
	var resource Resource
	if err := strictConnectivityJSON(raw, &resource); err != nil { return rec, err }
	if resource.ID != id || rec.Revision < 1 { return rec, connectivity.ErrInvalid }
	rec.Definition.ID, rec.Definition.Name, rec.Definition.Kind = id, resource.Name, resource.Kind
	if err := strictConnectivityJSON(resource.Settings, &rec.Definition.Configuration); err != nil { return rec, err }
	if err := rec.Definition.Validate(); err != nil { return rec, err }
	return rec, nil
}

func getConnectivity(ctx context.Context, q connectivityQuery, id string) (ConnectivityRecord, error) {
	return scanConnectivity(q.QueryRowContext(ctx, connectivitySelect+" AND m.id=?", id))
}

func listConnectivity(ctx context.Context, q connectivityQuery, after string, limit int) ([]ConnectivityRecord, error) {
	rows, err := q.QueryContext(ctx, connectivitySelect+" AND m.id>? ORDER BY m.id LIMIT ?", after, limit)
	if err != nil { return nil, err }
	defer rows.Close()
	out := make([]ConnectivityRecord, 0)
	for rows.Next() {
		rec, err := scanConnectivity(rows)
		if err != nil { return nil, err }
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) Connectivity(ctx context.Context, id string) (ConnectivityRecord, error) {
	return getConnectivity(ctx, s.db, id)
}

func (s *Store) ListConnectivity(ctx context.Context, after string, limit int) ([]ConnectivityRecord, error) {
	return listConnectivity(ctx, s.db, after, boundedLimit(limit))
}

func connectivityGraph(ctx context.Context, tx *sql.Tx, replacement *connectivity.Definition, remove string) error {
	records, err := listConnectivity(ctx, tx, "", connectivity.MaxDefinitions+1)
	if err != nil { return err }
	if len(records) > connectivity.MaxDefinitions { return connectivity.ErrInvalid }
	defs := make([]connectivity.Definition, 0, len(records)+1)
	for _, rec := range records {
		d := rec.Definition
		if d.ID != remove && (replacement == nil || d.ID != replacement.ID) { defs = append(defs, d) }
	}
	if replacement != nil { defs = append(defs, *replacement) }
	return connectivity.ValidateGraph(defs)
}

// PutConnectivity uses the original resources table and a revision sidecar.
// Legacy opaque resources cannot be overwritten by this API. The graph,
// session permission, revision, and audit commit in the same transaction.
func (s *Store) PutConnectivity(ctx context.Context, actor SessionActor, d connectivity.Definition, expected int64, now time.Time) (ConnectivityRecord, error) {
	return s.putConnectivity(ctx,actor,d,expected,now,nil)
}

// PutConnectivity validates pinned TLS material within the same transaction as
// the graph update. Store-only callers cannot create TLS-dependent definitions.
func (v *Vault) PutConnectivity(ctx context.Context, actor SessionActor, d connectivity.Definition, expected int64, now time.Time) (ConnectivityRecord, error) {
	return v.s.putConnectivity(ctx,actor,d,expected,now,v)
}

func (s *Store) putConnectivity(ctx context.Context, actor SessionActor, d connectivity.Definition, expected int64, now time.Time, v *Vault) (ConnectivityRecord, error) {
	var rec ConnectivityRecord
	if d.Validate() != nil || expected < 0 || expected >= 1<<63-1 { return rec, connectivity.ErrInvalid }
 if d.Listener!=nil&&d.Listener.Enabled {
 if d.Listener.Protocol==connectivity.TCPProtocol&&!s.TCPListenerApproved(*d.Listener){return rec,connectivity.ErrInvalid}
 if d.Listener.Protocol==connectivity.UDPProtocol&&!s.UDPListenerApproved(*d.Listener){return rec,connectivity.ErrInvalid}
 if d.Listener.Protocol==connectivity.ForwardProxyProtocol&&!s.ForwardListenerApproved(*d.Listener){return rec,connectivity.ErrInvalid}
 if s.TCPBindReserved(*d.Listener)||s.ForwardBindReserved(*d.Listener){return rec,connectivity.ErrConflict}
 }
	settings, err := json.Marshal(d.Configuration)
	if err != nil { return rec, err }
	body, err := json.Marshal(Resource{ID:d.ID, Name:d.Name, Kind:d.Kind, Settings:settings})
	if err != nil { return rec, err }
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return rec, err }
	defer tx.Rollback()
	if _, err = requireActor(ctx, tx, actor, security.ConnectivityWrite, true, now); err != nil { return rec, err }
	var actual int64
	var retired bool
	err = tx.QueryRowContext(ctx, "SELECT revision,retired FROM connectivity_managed WHERE id=?", d.ID).Scan(&actual, &retired)
	create := errors.Is(err, sql.ErrNoRows)
	if create {
		var exists int
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM resources WHERE id=?)", d.ID).Scan(&exists); err != nil { return rec, err }
		if expected != 0 || exists != 0 { return rec, connectivity.ErrConflict }
	} else {
		if err != nil { return rec, err }
		if retired || expected != actual { return rec, connectivity.ErrConflict }
		old, err := getConnectivity(ctx, tx, d.ID)
		if err != nil { return rec, err }
		if old.Definition.Kind != d.Kind { return rec, connectivity.ErrConflict }
	}
	if err = connectivityGraph(ctx, tx, &d, ""); err != nil { return rec, err }
	if d.FileShare != nil {
		for _, grant := range d.FileShare.Grants {
			if _, err := clientByID(ctx, tx, grant.ClientID); err != nil {
				if errors.Is(err, ErrNotFound) { return rec, connectivity.ErrReference }; return rec, err
			}
		}
	}
	if d.NeedsTLSValidation() {
		if v == nil { return rec, connectivity.ErrTLSMaterial }
		if err = v.validateTLSChange(ctx,tx,d,now); err != nil { return rec,err }
	}
	if create {
		if _, err = tx.ExecContext(ctx, "INSERT INTO resources(id,definition) VALUES (?,?)", d.ID, body); err != nil { return rec, err }
		if _, err = tx.ExecContext(ctx, "INSERT INTO connectivity_managed(id,revision) VALUES (?,1)", d.ID); err != nil { return rec, err }
	} else {
		if _, err = tx.ExecContext(ctx, "UPDATE resources SET definition=? WHERE id=?", body, d.ID); err != nil { return rec, err }
		if _, err = tx.ExecContext(ctx, "UPDATE connectivity_managed SET revision=? WHERE id=?", expected+1, d.ID); err != nil { return rec, err }
	}
	if err = audit(ctx, tx, now, "human", actor.UserID, "connectivity.put", d.ID, "success"); err != nil { return rec, err }
	if err = tx.Commit(); err != nil { return rec, err }
	return ConnectivityRecord{Definition:d, Revision:expected+1}, nil
}

func fluxResourceReferenced(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	// History is included: rollback should not silently resolve a different
	// resource. Decode all definitions to avoid substring false positives.
	rows, err := tx.QueryContext(ctx, "SELECT definition FROM fluxes UNION ALL SELECT definition FROM flux_drafts UNION ALL SELECT definition FROM flux_revisions")
	if err != nil { return false, err }
	defer rows.Close()
	for rows.Next() {
		var body []byte
		if err = rows.Scan(&body); err != nil { return false, err }
		var d flux.Definition
		if err = json.Unmarshal(body, &d); err != nil { return false, err }
		for _, ref := range append(append([]string{}, d.ResourceRefs...), d.PolicyRef, d.RequestPipeline, d.ResponsePipeline) {
			if ref == id { return true, nil }
		}
	}
	return false, rows.Err()
}

func (s *Store) DeleteConnectivity(ctx context.Context, actor SessionActor, id string, expected int64, now time.Time) error {
	if !connectivity.ValidID(id) || expected < 1 || expected >= 1<<63-1 { return connectivity.ErrInvalid }
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	if _, err = requireActor(ctx, tx, actor, security.ConnectivityWrite, true, now); err != nil { return err }
	old, err := getConnectivity(ctx, tx, id)
	if err != nil { return err }
	if old.Revision != expected { return connectivity.ErrConflict }
	if err = connectivityGraph(ctx, tx, nil, id); err != nil {
		if errors.Is(err, connectivity.ErrReference) { return connectivity.ErrConflict }
		return err
	}
	referenced, err := fluxResourceReferenced(ctx, tx, id)
	if err != nil { return err }
	if referenced { return connectivity.ErrConflict }
	var certificateRefs int
	if err=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM client_certificates WHERE trust_profile_id=? AND revoked_at IS NULL AND expires_at>?)",id,now.Unix()).Scan(&certificateRefs);err!=nil{return err}
	if certificateRefs!=0{return connectivity.ErrConflict}
	if _, err = tx.ExecContext(ctx, "DELETE FROM resources WHERE id=?", id); err != nil { return err }
	if _, err = tx.ExecContext(ctx, "UPDATE connectivity_managed SET retired=1,revision=? WHERE id=?", expected+1, id); err != nil { return err }
	if err = audit(ctx, tx, now, "human", actor.UserID, "connectivity.delete", id, "success"); err != nil { return err }
	return tx.Commit()
}
