package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

const discoveryInterval = 30 * time.Second
const maxConcurrentDiscovery = 4
const maxDiscoveryInventory = 4096
const maxDiscoveryInventoryBytes = 128 << 20

type discoverySnapshot struct {
	definition SoftwareRecord[software.Definition]
	registry   SoftwareRecord[software.Registry]
}

// Recheck the current desired definition, registry and exact credential grant
// on every request and again before storing observations. Historical metadata
// is readable but cannot authorize provider traffic.
func discoveryScope(ctx context.Context, tx *sql.Tx, a SessionActor, id string, rev uint64, now time.Time) (discoverySnapshot, error) {
	var snap discoverySnapshot
	if rev == 0 {
		return snap, software.ErrInvalid
	}
	if _, e := requireActor(ctx, tx, a, security.SoftwareRegistryWrite, true, now); e != nil {
		return snap, e
	}
	d, e := softwareGet[software.Definition](ctx, tx, definitionTable, id, 0)
	if e != nil {
		return snap, e
	}
	if d.Revision != rev || !d.Definition.Enabled {
		return snap, ErrConflict
	}
	reg, e := softwareGet[software.Registry](ctx, tx, registryTable, d.Definition.RegistryID, 0)
	if e != nil {
		return snap, e
	}
	if reg.Revision != d.Definition.RegistryRevision || !reg.Definition.Enabled {
		return snap, ErrConflict
	}
	if p := reg.Definition.Credential; p != nil {
		if e = checkSoftwarePin(ctx, tx, p, "api-token", now); e != nil {
			return snap, e
		}
		var n int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM software_vault_grants WHERE registry_id=? AND registry_revision=? AND record_id=? AND record_version=? AND operation='acquire'", reg.Definition.ID, reg.Revision, p.RecordID, p.Version).Scan(&n); e != nil {
			return snap, e
		}
		if n != 1 {
			return snap, ErrDenied
		}
	}
	return discoverySnapshot{d, reg}, nil
}
func (s *Store) reserveDiscovery(id string) bool {
	s.discoveryMu.Lock()
	defer s.discoveryMu.Unlock()
	if s.discoveryActive == nil {
		s.discoveryActive = map[string]bool{}
	}
	if s.discoveryActive[id] || len(s.discoveryActive) >= maxConcurrentDiscovery {
		return false
	}
	s.discoveryActive[id] = true
	return true
}
func (s *Store) releaseDiscovery(id string) {
	s.discoveryMu.Lock()
	defer s.discoveryMu.Unlock()
	delete(s.discoveryActive, id)
}

func (s *Store) beginDiscovery(ctx context.Context, a SessionActor, id string, rev uint64, now time.Time, manual bool) (discoverySnapshot, error) {
	var empty discoverySnapshot
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	snap, e := discoveryScope(ctx, tx, a, id, rev, now)
	if e != nil {
		return empty, e
	}
	if (snap.registry.Definition.Provider == software.Manual) != manual {
		return empty, software.ErrInvalid
	}
	action := "software.discovery.request"
	if manual {
		action = "software.release.register.request"
	} else {
		// Durable cooldown is per software ID (not revision) across restarts.
		key := "software.discovery." + id
		var raw string
		e = tx.QueryRowContext(ctx, "SELECT value FROM platform_settings WHERE key=?", key).Scan(&raw)
		if e == nil {
			last, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || last < 0 {
				return empty, software.ErrInvalid
			}
			if now.Unix()-last < int64(discoveryInterval/time.Second) {
				return empty, software.ErrBusy
			}
		} else if !errors.Is(e, sql.ErrNoRows) {
			return empty, e
		}
		if _, e = tx.ExecContext(ctx, "INSERT INTO platform_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, strconv.FormatInt(now.Unix(), 10)); e != nil {
			return empty, e
		}
	}
	if e = audit(ctx, tx, now, "human", a.UserID, action, id, "success"); e != nil {
		return empty, e
	}
	return snap, tx.Commit()
}

// Resolve only within this request, using the registry pin and operation grant.
// No general secret resolver or reusable credential-bearing client is exported.
func (s *Store) metadataToken(ctx context.Context, v *Vault, a SessionActor, id string, rev uint64, now time.Time) (software.Registry, []byte, error) {
	var reg software.Registry
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return reg, nil, e
	}
	defer tx.Rollback()
	snap, e := discoveryScope(ctx, tx, a, id, rev, now)
	if e != nil {
		return reg, nil, e
	}
	reg = snap.registry.Definition
	p := reg.Credential
	if p == nil {
		return reg, nil, tx.Commit()
	}
	if v == nil || v.s != s {
		return reg, nil, ErrDenied
	}
	r, e := getVault(ctx, tx, p.RecordID)
	if e != nil {
		return reg, nil, e
	}
	var kv int64
	var nonce, ct, fp []byte
	if e = tx.QueryRowContext(ctx, "SELECT r.key_version,r.nonce,r.ciphertext,k.fingerprint FROM vault_records r JOIN vault_keys k ON k.version=r.key_version WHERE r.id=? AND r.version=?", r.ID, r.Version).Scan(&kv, &nonce, &ct, &fp); e != nil {
		return reg, nil, vault.ErrKey
	}
	key, e := v.keys.Load(kv, fp)
	if e != nil {
		return reg, nil, e
	}
	defer clear(key)
	secret, e := vault.Open(key, r.ID, r.Type, r.Version, kv, nonce, ct)
	if e != nil {
		return reg, nil, e
	}
	defer clear(secret)
	var token string
	if json.Unmarshal(secret, &token) != nil || len(token) > 8192 || !bearerToken.MatchString(token) {
		return reg, nil, ErrVaultInvalid
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.credential.use", reg.ID, "success"); e != nil {
		return reg, nil, e
	}
	if e = tx.Commit(); e != nil {
		return reg, nil, e
	}
	return reg, []byte(token), nil
}

// DiscoverSoftware is a bounded, synchronous metadata refresh. Cancellation,
// origin failure, stale revisions, and revoked credentials do not publish a
// partial set. No binary acquisition or background scheduling occurs.
func (s *Store) DiscoverSoftware(ctx context.Context, v *Vault, a SessionActor, id string, rev uint64, clock func() time.Time) (software.Result, error) {
	if !software.ValidID(id) || rev == 0 || clock == nil {
		return software.Result{}, software.ErrInvalid
	}
	if !s.reserveDiscovery(id) {
		return software.Result{}, software.ErrBusy
	}
	defer s.releaseDiscovery(id)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	snap, e := s.beginDiscovery(ctx, a, id, rev, clock(), false)
	if e != nil {
		return software.Result{}, e
	}
	batch, e := software.Discover(ctx, snap.registry.Definition, snap.definition.Definition, func(c context.Context, raw string) ([]byte, error) {
		reg, token, err := s.metadataToken(c, v, a, id, rev, clock())
		if err != nil {
			return nil, err
		}
		defer clear(token)
		return software.FetchMetadata(c, reg, raw, token)
	})
	if e != nil {
		return software.Result{}, e
	}
	return s.persistDiscovery(ctx, a, id, rev, batch, clock())
}
func (s *Store) RegisterSoftwareRelease(ctx context.Context, a SessionActor, id string, rev uint64, c software.Candidate, now time.Time) (software.Result, error) {
	if !software.ValidID(id) || rev == 0 {
		return software.Result{}, software.ErrInvalid
	}
	if !s.reserveDiscovery(id) {
		return software.Result{}, software.ErrBusy
	}
	defer s.releaseDiscovery(id)
	if _, e := s.beginDiscovery(ctx, a, id, rev, now, true); e != nil {
		return software.Result{}, e
	}
	return s.persistDiscovery(ctx, a, id, rev, software.Discovery{Candidates: []software.Candidate{c}}, now)
}

func (s *Store) persistDiscovery(ctx context.Context, a SessionActor, id string, rev uint64, batch software.Discovery, now time.Time) (software.Result, error) {
	out := software.Result{Items: []software.Observation{}, Truncated: batch.Truncated}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return software.Result{}, e
	}
	defer tx.Rollback()
	snap, e := discoveryScope(ctx, tx, a, id, rev, now)
	if e != nil {
		return software.Result{}, e
	}
	normalized, e := software.Normalize(snap.registry.Definition, snap.definition.Definition, batch)
	if e != nil {
		return software.Result{}, e
	}
	var count, total int
	var size int64
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM software_releases WHERE software_id=?", id).Scan(&count); e != nil {
		return software.Result{}, e
	}
	if e = tx.QueryRowContext(ctx, "SELECT count(*),COALESCE(sum(length(metadata)),0) FROM software_releases").Scan(&total, &size); e != nil {
		return software.Result{}, e
	}
	for _, c := range normalized.Candidates {
		obs, err := software.Observe(snap.definition.Definition, rev, c)
		if err != nil {
			return software.Result{}, err
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return software.Result{}, err
		}
		var old []byte
		var oldID string
		var oldRev uint64
		e = tx.QueryRowContext(ctx, "SELECT software_id,software_revision,metadata FROM software_releases WHERE id=?", obs.Release.ID).Scan(&oldID, &oldRev, &old)
		if errors.Is(e, sql.ErrNoRows) {
			if count >= software.MaxObservations || total >= maxDiscoveryInventory || size+int64(len(raw)) > maxDiscoveryInventoryBytes {
				return software.Result{}, software.ErrLimit
			}
			if _, e = tx.ExecContext(ctx, "INSERT INTO software_releases(id,software_id,software_revision,version,prerelease,metadata) VALUES(?,?,?,?,?,?)", obs.Release.ID, id, rev, c.Version, c.Prerelease, raw); e != nil {
				return software.Result{}, e
			}
			for _, asset := range c.Assets {
				md, err := json.Marshal(asset)
				if err != nil {
					return software.Result{}, err
				}
				// A provider claim or asset ID is not a local artifact digest.
				if _, e = tx.ExecContext(ctx, "INSERT INTO software_release_artifacts(release_id,asset_id,os,arch,digest,metadata) VALUES(?,?,?,?,NULL,?)", obs.Release.ID, asset.ID, asset.Platform.OS, asset.Platform.Arch, md); e != nil {
					return software.Result{}, e
				}
			}
			count++
			total++
			size += int64(len(raw))
		} else if e != nil {
			return software.Result{}, e
		} else if oldID != id || oldRev != rev || !bytes.Equal(old, raw) {
			return software.Result{}, ErrConflict
		}
		out.Items = append(out.Items, obs)
	}
	out.Selected = out.Items[0].Release.ID
	if e = audit(ctx, tx, now, "human", a.UserID, "software.discovery.persist", id, "success"); e != nil {
		return software.Result{}, e
	}
	if e = tx.Commit(); e != nil {
		return software.Result{}, e
	}
	return out, nil
}

// Historical observation reads pin the original immutable software revision.
func (s *Store) ListSoftwareReleases(ctx context.Context, id string, rev uint64, after string, limit int) ([]software.Observation, error) {
	if !software.ValidID(id) || (after != "" && !software.ValidDigest(after)) || rev >= 1<<63 || limit < 1 || limit > 20 {
		return nil, software.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	d, e := softwareGet[software.Definition](ctx, tx, definitionTable, id, rev)
	if e != nil {
		return nil, e
	}
	reg, e := softwareGet[software.Registry](ctx, tx, registryTable, d.Definition.RegistryID, d.Definition.RegistryRevision)
	if e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, "SELECT id,version,prerelease,metadata FROM software_releases WHERE software_id=? AND software_revision=? AND id>? ORDER BY id LIMIT ?", id, d.Revision, after, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []software.Observation{}
	for rows.Next() {
		var rowID, ver string
		var pre bool
		var raw []byte
		var c software.Candidate
		if e = rows.Scan(&rowID, &ver, &pre, &raw); e != nil {
			return nil, e
		}
		if len(raw) > software.MaxMetadataBytes || json.Unmarshal(raw, &c) != nil || !software.ValidSource(reg.Definition, c) || !software.Matches(d.Definition, c) {
			return nil, software.ErrInvalid
		}
		obs, err := software.Observe(d.Definition, d.Revision, c)
		if err != nil || rowID != obs.Release.ID || ver != obs.Release.Version || pre != obs.Release.Prerelease {
			return nil, software.ErrInvalid
		}
		out = append(out, obs)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	if e = rows.Close(); e != nil {
		return nil, e
	}
	return out, tx.Commit()
}
