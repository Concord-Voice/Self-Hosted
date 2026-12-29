package members

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/google/uuid"
)

// prunePresenceGuard serializes the final check with visible transitions.
// The hub remains the authority even when the historical basis is activity.
type prunePresenceGuard interface {
	MemberPruningReady() bool
	IsUserVisiblyOnline(uuid.UUID) bool
	GuardMemberPrune(uuid.UUID) (func() bool, func(), bool)
}

// prepareRemovalFenceTx has already taken the normal kick's visibility,
// login-family, user, server and channel authority locks, in that order.
// Take the membership lock separately: if a qualifying activity writer
// was ahead of us, a new READ COMMITTED statement must see its commit.
func (h *Handler) guardPruneTx(ctx context.Context, tx *sql.Tx, req removalFenceRequest) (func() bool, func(), error) {
	if req.targetUserID == req.actorID || h.hub == nil || h.prunePresence == nil || !h.prunePresence.MemberPruningReady() {
		return nil, nil, errPruneChanged
	}
	perms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, req.serverID, req.actorID)
	if err != nil {
		return nil, nil, err
	}
	if !mayPrune(perms) {
		return nil, nil, errManagementDenied
	}
	var locked bool
	err = tx.QueryRowContext(ctx, `SELECT true FROM server_members WHERE server_id=$1 AND user_id=$2 FOR UPDATE`,
		req.serverID, req.targetUserID).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, errPruneChanged
	}
	if err != nil {
		return nil, nil, err
	}

	var basis string
	err = tx.QueryRowContext(ctx, `SELECT p.basis FROM member_prune_previews p
 JOIN member_activity_coverage cov ON cov.basis=p.basis
 JOIN member_prune_targets t ON t.preview_id=p.id
 WHERE p.id=$1 AND p.server_id=$2 AND p.actor_id=$3 AND t.user_id=$4
 AND p.confirmed_at IS NOT NULL AND p.selection ? $4::uuid::text
 AND t.outcome IS NULL AND p.generation=cov.generation
 AND cov.observed_since<=p.cutoff AND cov.fresh_until>clock_timestamp()
 FOR SHARE OF cov,p FOR UPDATE OF t`, req.pruneID, req.serverID, req.actorID, req.targetUserID).Scan(&basis)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, errPruneChanged
	}
	if err != nil {
		return nil, nil, err
	}

	var eligible bool
	// Reapply the preview hierarchy and voice exclusions against current data.
	const eligibleSQL = `WITH ranks AS (
 SELECT mr.user_id, MAX(r.position) AS pos, BOOL_OR((r.permissions & $3::bigint)<>0) AS admin
 FROM member_roles mr JOIN roles r ON (r.server_id,r.id)=(mr.server_id,mr.role_id)
 WHERE mr.server_id=$1 GROUP BY mr.user_id
)
 SELECT NOT  (sm.user_id=$2 OR sm.user_id=s.owner_id OR COALESCE(target.admin,false)
 OR (s.owner_id<>$2 AND COALESCE(target.pos,0)>=COALESCE(actor.pos,0))
 OR EXISTS (SELECT 1 FROM voice_participants vp JOIN channels c ON c.id=vp.channel_id
 WHERE c.server_id=sm.server_id AND vp.user_id=sm.user_id)) AND COALESCE((CASE WHEN $4='server_activity' THEN a.last_server_activity_at ELSE a.last_visible_online_at END)=t.observed_at,false)
 AND sm.joined_at=t.joined_at AND sm.joined_at<=t.observed_at AND t.observed_at<p.cutoff
  FROM server_members sm
 JOIN servers s ON s.id=sm.server_id
 LEFT JOIN ranks target ON target.user_id=sm.user_id
 LEFT JOIN ranks actor ON actor.user_id=$2
 LEFT JOIN server_member_activity a ON (a.server_id,a.user_id,a.joined_at)=(sm.server_id,sm.user_id,sm.joined_at)  JOIN member_prune_targets t ON t.user_id=sm.user_id AND t.preview_id=$5
 JOIN member_prune_previews p ON p.id=t.preview_id
 WHERE sm.server_id=$1 AND sm.user_id=$6`
	err = tx.QueryRowContext(ctx, eligibleSQL, req.serverID, req.actorID, int64(rbac.PermAdministrator), basis, req.pruneID, req.targetUserID).Scan(&eligible)
	if err != nil {
		return nil, nil, err
	}
	if !eligible {
		return nil, nil, errPruneChanged
	}
	seal, release, safe := h.prunePresence.GuardMemberPrune(uuid.MustParse(req.targetUserID))
	if !safe {
		return nil, nil, errPruneChanged
	}
	return seal, release, nil
}

func recordPruneRemovalTx(ctx context.Context, tx *sql.Tx, req removalFenceRequest) error {
	result, err := tx.ExecContext(ctx, `UPDATE member_prune_targets SET outcome='delivery_pending'
 WHERE preview_id=$1 AND user_id=$2 AND outcome IS NULL`, req.pruneID, req.targetUserID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errPruneChanged
	}
	return nil
}
