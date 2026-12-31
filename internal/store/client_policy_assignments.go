package store

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"time"
)

func (s *Store) SetClientPolicy(ctx context.Context, a SessionActor, client, policy string, assigned bool, now time.Time) error {
	if !security.ValidPolicyID(client) || !security.ValidPolicyID(policy) {
		return ErrClientInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = requireActor(ctx, tx, a, security.ClientWrite, true, now); err != nil {
		return err
	}
	if _, err = requireActor(ctx, tx, a, security.PolicyWrite, true, now); err != nil {
		return err
	}
	if _, err = clientByID(ctx, tx, client); err != nil {
		return err
	}
	if _, err = scanPolicy(tx.QueryRowContext(ctx, "SELECT "+policyColumns+" FROM policy_library WHERE id=?", policy)); err != nil {
		return err
	}
	var exists, count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*),COALESCE(sum(policy_id=?),0) FROM client_policy_assignments WHERE client_id=?", policy, client).Scan(&count, &exists); err != nil {
		return err
	}
	if assigned {
		if exists == 1 {
			return tx.Commit()
		}
		if count >= 64 {
			return ErrClientConflict
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO client_policy_assignments(client_id,policy_id) VALUES(?,?)", client, policy); err != nil {
			return err
		}
	} else {
		if exists == 0 {
			return tx.Commit()
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM client_policy_assignments WHERE client_id=? AND policy_id=?", client, policy); err != nil {
			return err
		}
	}
	action := "client.policy.assign"
	if !assigned {
		action = "client.policy.unassign"
	}
	if err = audit(ctx, tx, now, "human", a.UserID, action, client+":"+policy, "success"); err != nil {
		return err
	}
	return tx.Commit()
}
