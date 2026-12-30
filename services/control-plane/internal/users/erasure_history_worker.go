package users

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/lib/pq"

	eh "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
)

// AdvanceHistory applies a committed operation's next revocation. It has
// no scheduler in this release. Content retirement belongs to the explicit
// handoff, never to the legacy account deletion transaction.
func (s *AccountService) AdvanceHistory(ctx context.Context, service *eh.Service, lease eh.Lease, resolver *rbac.Resolver) (bool, error) {
	if s == nil || service == nil || service.DB != s.db || resolver == nil {
		return false, eh.ErrUnavailable
	}
	var change *rbac.PermissionInputChange
	done, err := service.Advance(ctx, lease, func(ctx context.Context, tx *sql.Tx, op, subject uuid.UUID, c eh.Context) error {
		switch c.Kind {
		case "server":
			if !c.SubjectMember {
				return nil
			}
			ch := rbac.UserPermissionChange(c.ID.String(), subject.String())
			change = &ch
			return s.leaveHistoryServer(ctx, tx, op, subject, c)
		case "channel":
			return checkHistoryChannelFence(ctx, tx, op, c)
		case "dm":
			return advanceHistoryDM(ctx, tx, op, subject, c)
		}
		return eh.ErrConflict
	})
	// Invalidate on uncertain commit too. Durable replay is independent of
	// best-effort cache publication and of this worker's lease.
	if change != nil {
		err = errors.Join(err, resolver.PublishPermissionInputChange(ctx, *change))
	}
	return done, err
}

func checkHistoryChannelFence(ctx context.Context, tx *sql.Tx, op uuid.UUID, c eh.Context) error {
	if !c.SubjectMember {
		return nil
	}
	// Membership and all sibling channels rotated in the server step.
	// Never rotate one half of a linked voice/text pair in isolation.
	var fenced bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM erasure_history_contexts
	    WHERE operation_id=$1 AND kind='server' AND context_id=$2 AND completed_at IS NOT NULL)`, op, c.ServerID).Scan(&fenced)
	if err != nil || !fenced {
		return eh.ErrConflict
	}
	return nil
}

func advanceHistoryDM(ctx context.Context, tx *sql.Tx, op, subject uuid.UUID, c eh.Context) error {
	if c.Effect == "retire" {
		if !c.Personal || !c.SubjectMember || len(c.Members) != 1 || c.Members[0] != subject {
			return eh.ErrConflict
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key) VALUES($1,'private_retirement',$2)`, op, c.ID.String())
		return err
	}
	if !c.SubjectMember && c.CreatorID != subject {
		return nil
	}
	return TransitionHistoryDM(ctx, tx, op, subject, c)
}

func (s *AccountService) leaveHistoryServer(ctx context.Context, tx *sql.Tx, op, subject uuid.UUID, c eh.Context) error {
	if s.channelKeyFencer == nil || c.OwnerID == subject || c.Effect != "survive" {
		return eh.ErrUnavailable
	}
	server, user := c.ID.String(), subject.String()
	ids, err := s.channelKeyFencer.LockServerAuthorityChannelsTx(ctx, tx, server)
	if err != nil {
		return err
	}
	var owner uuid.UUID
	if err = tx.QueryRowContext(ctx, `SELECT owner_id FROM servers WHERE id=$1 FOR UPDATE`, c.ID).Scan(&owner); err != nil || owner != c.OwnerID {
		return eh.ErrConflict
	}
	// The server lock serializes new member inserts. Lock the reviewed
	// roster as well so a departure cannot race this comparison.
	var members pq.StringArray
	if err = tx.QueryRowContext(ctx, `SELECT ARRAY(SELECT user_id FROM server_members
        WHERE server_id=$1 ORDER BY user_id FOR UPDATE)`, c.ID).Scan(&members); err != nil {
		return err
	}
	if !slices.EqualFunc(c.Members, members, func(id uuid.UUID, value string) bool { return id.String() == value }) {
		return eh.ErrConflict
	}
	var planned pq.StringArray
	if err = tx.QueryRowContext(ctx, `SELECT ARRAY(SELECT ch.id FROM channels ch
  JOIN erasure_history_contexts ec ON ec.kind='channel' AND ec.context_id=ch.id AND ec.operation_id=$1
  WHERE ch.server_id=$2 AND NOT EXISTS (SELECT FROM channel_initial_key_distributions d WHERE d.channel_id=ch.id AND d.creator_id=$3)
    AND ec.epoch=GREATEST(COALESCE((SELECT MAX(key_version) FROM channel_keys WHERE channel_id=ch.id),0),
      COALESCE((SELECT MAX(successor_epoch) FROM key_revocations WHERE channel_id=ch.id),0),
      COALESCE((SELECT MAX(key_version) FROM channel_initial_key_distributions WHERE channel_id=ch.id),0))
  ORDER BY ch.id)`, op, c.ID, subject).Scan(&planned); err != nil {
		return err
	}
	actual := slices.Clone(ids)
	slices.Sort(actual)
	if !slices.Equal(actual, []string(planned)) {
		return eh.ErrConflict
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM server_members WHERE user_id=$1 AND server_id=$2`, subject, c.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return eh.ErrConflict
	}
	rotations, denied, err := s.channelKeyFencer.FenceKnownLossTx(ctx, tx, server, user, user, ids)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]any{"rotations": rotations, "denied": denied, "channels": ids})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key,payload)
 VALUES($1,'channel_authority',$2,$3::jsonb)`, op, server, string(payload))
	return err
}
