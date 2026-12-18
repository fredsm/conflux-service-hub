package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/payloadcrypto"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

const maxPayloadEncryptions = 1 << 20

func validatePipelineKeyMetadata(ctx context.Context, q queryer, d processing.Definition) error {
	p, err := processing.Compile(d)
	if err != nil {
		return err
	}
	for _, u := range p.CryptoUses() {
		id, ok := vault.ReferenceID(u.Config.KeyRef)
		if !ok {
			return ErrVaultInvalid
		}
		r, err := getVault(ctx, q, id)
		if err != nil {
			return err
		}
		if r.Type != u.KeyType() || r.Version != u.Config.KeyVersion {
			return ErrVaultInvalid
		}
	}
	return nil
}

type CryptoGrant struct {
	FluxID    string `json:"flux_id"`
	Operation string `json:"operation"`
}

func (v *Vault) CryptoGrants(ctx context.Context, id, after string, limit int) ([]CryptoGrant, error) {
	if _, err := v.Get(ctx, id); err != nil {
		return nil, err
	}
	rows, err := v.s.db.QueryContext(ctx, "SELECT flux_id,operation FROM payload_crypto_grants WHERE record_id=? AND (flux_id || '/' || operation)>? ORDER BY (flux_id || '/' || operation) LIMIT ?", id, after, boundedLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CryptoGrant{}
	for rows.Next() {
		var g CryptoGrant
		if err = rows.Scan(&g.FluxID, &g.Operation); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (v *Vault) SetCryptoGrant(ctx context.Context, a SessionActor, id, fluxID, op string, allow bool, now time.Time) error {
	if !vault.ValidID(id) || !vault.ValidID(fluxID) {
		return ErrVaultInvalid
	}
	kind := (processing.CryptoUse{Operation: op}).KeyType()
	if kind == "" {
		return ErrVaultInvalid
	}
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = requireActor(ctx, tx, a, security.VaultWrite, true, now); err != nil {
		return err
	}
	r, err := getVault(ctx, tx, id)
	if err != nil {
		return err
	}
	if r.Type != kind {
		return ErrVaultInvalid
	}
	action := "vault.crypto-grant.revoke"
	if allow {
		if _, err = validateVaultReference(ctx, tx, fluxID, "vault://"+id, now); err != nil {
			return err
		}
		action = "vault.crypto-grant.add"
		_, err = tx.ExecContext(ctx, "INSERT INTO payload_crypto_grants VALUES(?,?,?) ON CONFLICT DO NOTHING", id, fluxID, op)
	} else {
		_, err = tx.ExecContext(ctx, "DELETE FROM payload_crypto_grants WHERE record_id=? AND flux_id=? AND operation=?", id, fluxID, op)
	}
	if err != nil {
		return err
	}
	if err = audit(ctx, tx, now, "human", a.UserID, action, id+"/"+fluxID+"/"+op, "success"); err != nil {
		return err
	}
	return tx.Commit()
}

func validateCryptoUse(ctx context.Context, q queryer, d flux.Definition, u processing.CryptoUse, now time.Time) (VaultRecord, error) {
	if !slices.Contains(d.SecretRefs, u.Config.KeyRef) {
		return VaultRecord{}, ErrDenied
	}
	r, err := validateVaultReference(ctx, q, d.ID, u.Config.KeyRef, now)
	if err != nil {
		return r, err
	}
	if r.Type != u.KeyType() || r.Version != u.Config.KeyVersion {
		return r, ErrVaultInvalid
	}
	var n int
	if err = q.QueryRowContext(ctx, "SELECT count(*) FROM payload_crypto_grants WHERE record_id=? AND flux_id=? AND operation=?", r.ID, d.ID, u.Operation).Scan(&n); err != nil {
		return r, err
	}
	if n != 1 {
		return r, ErrDenied
	}
	return r, nil
}

func validateCryptoBindings(ctx context.Context, q queryer, d flux.Definition, now time.Time) error {
	for _, b := range []struct {
		id  string
		rev uint64
	}{{d.RequestPipeline, d.RequestPipelineRevision}, {d.ResponsePipeline, d.ResponsePipelineRevision}} {
		if b.rev == 0 {
			continue
		}
		r, err := pipelineRevision(ctx, q, b.id, b.rev)
		if err != nil {
			return err
		}
		p, err := processing.Compile(r.Definition)
		if err != nil {
			return err
		}
		for _, u := range p.CryptoUses() {
			if _, err = validateCryptoUse(ctx, q, d, u, now); err != nil {
				return err
			}
		}
	}
	return nil
}

func (v *Vault) PreparePipelineCrypto(ctx context.Context, d flux.Definition) error {
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = validatePipelineBindings(ctx, tx, d); err != nil {
		return err
	}
	if err = validateCryptoBindings(ctx, tx, d, time.Now()); err != nil {
		return err
	}
	return tx.Commit()
}

// RunPipelineCrypto is only called from the admitted runtime lease adapter.
// In one serialized transaction, recheck desired Flux revision, exact pipeline
// pin, step identity, current record version, expiry and both grants. Never
// return key material to the runtime. A result is returned only after commit.
func (v *Vault) RunPipelineCrypto(ctx context.Context, fluxID string, revision uint64, dir processing.Direction, pipelineID string, pipelineRev uint64, stepID string, data []byte, limit int) ([]byte, error) {
	if revision == 0 || pipelineRev == 0 || limit < 1 || limit > processing.MaxPayloadBytes || len(data) > limit {
		return nil, processing.ErrLimit
	}
	tx, err := v.s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, processing.ErrDependency
	}
	defer tx.Rollback()
	var raw []byte
	var d flux.Definition
	if err = tx.QueryRowContext(ctx, "SELECT definition FROM fluxes WHERE id=? AND revision=?", fluxID, revision).Scan(&raw); err != nil || json.Unmarshal(raw, &d) != nil || d.ID != fluxID || !d.Enabled || d.Validate() != nil || (!flux.IsHTTPType(d.Type) && !flux.IsDirectType(d.Type)) {
		return nil, processing.ErrDependency
	}
	id, rev := d.RequestPipeline, d.RequestPipelineRevision
	switch dir {
	case processing.Response:
		id, rev = d.ResponsePipeline, d.ResponsePipelineRevision
	case processing.Request:
	case processing.Direct:
		if !flux.IsDirectType(d.Type) {
			return nil, processing.ErrDependency
		}
	default:
		return nil, processing.ErrDependency
	}
	if id != pipelineID || rev != pipelineRev {
		return nil, processing.ErrDependency
	}
	rec, err := pipelineRevision(ctx, tx, id, rev)
	if err != nil {
		return nil, processing.ErrDependency
	}
	p, err := processing.Compile(rec.Definition)
	if err != nil || !p.Allows(dir) || limit != rec.Definition.Limits.IntermediateBytes {
		return nil, processing.ErrDependency
	}
	var use processing.CryptoUse
	for _, u := range p.CryptoUses() {
		if u.StepID == stepID {
			use = u
			break
		}
	}
	if use.StepID == "" {
		return nil, processing.ErrDependency
	}
	now := time.Now()
	r, err := validateCryptoUse(ctx, tx, d, use, now)
	if err != nil {
		return nil, processing.ErrDependency
	}
	var kv int64
	var nonce, ct, fp []byte
	if err = tx.QueryRowContext(ctx, "SELECT r.key_version,r.nonce,r.ciphertext,k.fingerprint FROM vault_records r JOIN vault_keys k ON k.version=r.key_version WHERE r.id=? AND r.version=?", r.ID, r.Version).Scan(&kv, &nonce, &ct, &fp); err != nil {
		return nil, processing.ErrDependency
	}
	master, err := v.keys.Load(kv, fp)
	if err != nil {
		return nil, processing.ErrDependency
	}
	defer clear(master)
	value, err := vault.Open(master, r.ID, r.Type, r.Version, kv, nonce, ct)
	if err != nil {
		return nil, processing.ErrDependency
	}
	defer clear(value)
	var encoded string
	if json.Unmarshal(value, &encoded) != nil {
		return nil, processing.ErrDependency
	}
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, processing.ErrDependency
	}
	defer clear(key)
	if use.Operation == "encrypt" {
		// Count by actual key bytes, not record ID/version, so aliases and
		// re-importing a key do not reset the budget. Retain ledger on delete.
		h := sha256.New()
		h.Write([]byte("conflux/payload/aes-gcm/v1:"))
		h.Write(key)
		fingerprint := h.Sum(nil)
		res, err := tx.ExecContext(ctx, "INSERT INTO payload_crypto_usage VALUES(?,1) ON CONFLICT(fingerprint) DO UPDATE SET encryptions=encryptions+1 WHERE encryptions<?", fingerprint, maxPayloadEncryptions)
		if err != nil {
			return nil, processing.ErrDependency
		}
		n, err := res.RowsAffected()
		if err != nil || n != 1 {
			return nil, processing.ErrDependency
		}
	}
	out, err := applyPayloadCrypto(use, key, data, limit)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		clear(out)
		return nil, processing.ErrDependency
	}
	if err = audit(ctx, tx, now, "flux", fluxID, "vault.crypto."+use.Operation, r.ID, "success"); err != nil {
		clear(out)
		return nil, processing.ErrDependency
	}
	if err = tx.Commit(); err != nil {
		clear(out)
		return nil, processing.ErrDependency
	}
	return out, nil
}

func applyPayloadCrypto(u processing.CryptoUse, key, data []byte, limit int) ([]byte, error) {
	var out []byte
	var err error
	switch u.Operation {
	case "encrypt":
		if len(data) > limit-payloadcrypto.EncryptionOverhead {
			return nil, processing.ErrLimit
		}
		out, err = payloadcrypto.Encrypt(key, data, []byte(u.Config.AAD))
	case "decrypt":
		out, err = payloadcrypto.Decrypt(key, data, []byte(u.Config.AAD))
	case "mac", "sign", "verify-mac", "verify-signature":
		n := 64
		if u.Config.Algorithm == payloadcrypto.HMACSHA256 {
			n = 32
		}
		if u.Operation == "mac" || u.Operation == "sign" {
			if len(data) > limit-n {
				return nil, processing.ErrLimit
			}
			var tag []byte
			if u.Operation == "mac" {
				tag, err = payloadcrypto.MAC(u.Config.Algorithm, key, data)
			} else {
				tag, err = payloadcrypto.Sign(key, data)
			}
			if err == nil {
				out = make([]byte, n+len(data))
				copy(out, tag)
				copy(out[n:], data)
			}
			clear(tag)
		} else {
			if len(data) < n {
				return nil, processing.ErrRejected
			}
			if u.Operation == "verify-mac" {
				err = payloadcrypto.VerifyMAC(u.Config.Algorithm, key, data[n:], data[:n])
			} else {
				err = payloadcrypto.Verify(key, data[n:], data[:n])
			}
			if err == nil {
				out = slices.Clone(data[n:])
			}
		}
	default:
		return nil, processing.ErrDefinition
	}
	if err != nil {
		if errors.Is(err, payloadcrypto.ErrLimit) {
			return nil, processing.ErrLimit
		}
		if errors.Is(err, payloadcrypto.ErrAuthentication) {
			return nil, processing.ErrRejected
		}
		return nil, processing.ErrDependency
	}
	if len(out) > limit {
		clear(out)
		return nil, processing.ErrLimit
	}
	return out, nil
}
