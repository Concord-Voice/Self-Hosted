package members

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

type pruneSelection struct {
	preview string
	users   []string
}

func (s *pruneSelection) valid() bool {
	if len(s.users) == 0 || len(s.users) > pruneBatchSize {
		return false
	}
	preview, err := uuid.Parse(s.preview)
	if err != nil {
		return false
	}
	s.preview = preview.String()
	for i, raw := range s.users {
		u, err := uuid.Parse(raw)
		if err != nil {
			return false
		}
		s.users[i] = u.String()
	}
	slices.Sort(s.users)
	for i := 1; i < len(s.users); i++ {
		if s.users[i] == s.users[i-1] {
			return false
		}
	}
	return true
}

// Take ownership before doing any work. No other request, including a
// replay after an interrupted response, may attempt any of these kicks.
func (h *Handler) claimPrune(ctx context.Context, id managementIdentity, s pruneSelection) (bool, error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var selection []byte
	var active bool
	const claimSQL = `SELECT selection,expires_at > clock_timestamp() FROM member_prune_previews
 WHERE id=$1 AND server_id=$2 AND actor_id=$3 AND session_id=$4
 AND (confirmed_at IS NULL OR confirmed_at > clock_timestamp()-INTERVAL '24 hours') FOR UPDATE`
	err = tx.QueryRowContext(ctx, claimSQL, s.preview, id.server, id.actor, id.session).Scan(&selection, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return false, errPruneUnavailable
	}
	if err != nil {
		return false, err
	}
	perms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, id.server, id.actor)
	if err != nil {
		return false, err
	}
	if !mayPrune(perms) {
		return false, errManagementDenied
	}
	if len(selection) > 0 {
		var previous []string
		if err := json.Unmarshal(selection, &previous); err != nil {
			return false, err
		}
		if !slices.Equal(previous, s.users) {
			return false, errPruneChanged
		}
		return false, nil
	}
	if !active || h.hub == nil || h.prunePresence == nil || !h.prunePresence.MemberPruningReady() || h.redis == nil {
		return false, errPruneChanged
	}
	var matches int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM member_prune_targets
 WHERE preview_id=$1 AND user_id=ANY($2::uuid[])`, s.preview, pq.Array(s.users)).Scan(&matches); err != nil {
		return false, err
	}
	if matches != len(s.users) {
		return false, errPruneInvalid
	}
	// The standard request limiter accounts for each confirmation. Also
	// bound per-target work across all servers, independently of message purge.
	for range s.users {
		allowed, err := middleware.AllowUserAction(ctx, h.redis, "ratelimit:user:"+id.actor+":member-prune", pruneBatchSize, time.Minute)
		if err != nil {
			return false, err
		}
		if !allowed {
			return false, errPruneLimited
		}
	}
	encoded, err := json.Marshal(s.users)
	if err != nil {
		return false, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE member_prune_previews SET selection=$2::jsonb,confirmed_at=clock_timestamp()
 WHERE id=$1 AND confirmed_at IS NULL AND expires_at>clock_timestamp()`, s.preview, string(encoded))
	if err != nil {
		return false, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return false, errPruneChanged
	}
	return true, tx.Commit()
}

// ConfirmMemberPrune claims one explicit selection and returns its durable outcomes.
func (h *Handler) ConfirmMemberPrune(c *gin.Context) {
	id, ok := managementRequest(c, true)
	if !ok {
		return
	}
	var s pruneSelection
	if !bindPrune(c, map[string]any{"preview_id": &s.preview, "user_ids": &s.users}) || !s.valid() {
		managementError(c, errPruneInvalid)
		return
	}
	ctx := c.Request.Context()
	claimed, err := h.claimPrune(ctx, id, s)
	if err != nil {
		managementError(c, err)
		return
	}
	if claimed {
		for _, user := range s.users {
			if ctx.Err() != nil {
				break
			}
			req := removalFenceRequest{serverID: id.server, targetUserID: user, actorID: id.actor, credentialEpoch: middleware.TokenCredentialEpoch(c), pruneID: s.preview}
			if !h.pruneOne(ctx, req) {
				break
			}
		}
	}
	h.writePruneReceipt(c, id, s.preview)
}

// A pending-delivery receipt is committed atomically with the audit and
// membership deletion. A lost acknowledgement can never turn it into a
// failed kick or make a repeat request remove a new membership.
func (h *Handler) pruneOne(ctx context.Context, req removalFenceRequest) bool {
	fence, err := h.execRemovalFenceTx(ctx, req)
	outcome := "failed"
	proceed := true
	switch {
	case err == nil || errors.Is(err, presencecapture.ErrPostCommitDelivery):
		h.completeMemberRemoval(ctx, req, fence)
		if err != nil {
			return true
		}
		outcome = "removed"
	case isAmbiguousMemberCommit(err):
		h.reconcileAmbiguousMemberDeauthorization(req.serverID, req.targetUserID, fence, "removed")
		return false
	case errors.Is(err, errPruneChanged), errors.Is(err, errModerationHierarchyDenied), errors.Is(err, errRemoveCurrentOwner), errors.Is(err, errModerationTargetGone):
		outcome = "skipped"
	case errors.Is(err, errModerationPermissionDenied), errors.Is(err, errManagementDenied), errors.Is(err, rbac.ErrNotMember):
		outcome = "skipped"
		proceed = false
	default:
		// Includes a lost login family or unavailable authority. Do not keep
		// attempting further removals when an invariant could not be verified.
		proceed = false
	}
	_, err = h.db.ExecContext(ctx, `UPDATE member_prune_targets SET outcome=$3
 WHERE preview_id=$1 AND user_id=$2 AND ((outcome IS NULL AND $3<>'removed') OR (outcome='delivery_pending' AND $3='removed'))`,
		req.pruneID, req.targetUserID, outcome)
	return proceed && err == nil
}

// MemberPruneStatus reads an existing receipt without attempting any removals.
func (h *Handler) MemberPruneStatus(c *gin.Context) {
	id, ok := managementRequest(c, true)
	if !ok {
		return
	}
	preview, err := uuid.Parse(c.Param("preview_id"))
	if err != nil {
		managementError(c, errPruneInvalid)
		return
	}
	h.writePruneReceipt(c, id, preview.String())
}

type pruneResult struct {
	UserID  string `json:"user_id"`
	Outcome string `json:"outcome"`
}

func (h *Handler) writePruneReceipt(c *gin.Context, id managementIdentity, preview string) {
	ctx := c.Request.Context()
	tx, _, err := h.managementTx(ctx, id, true, false)
	if err != nil {
		managementError(c, err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	var selection []byte
	const receiptSQL = `SELECT selection FROM member_prune_previews
 WHERE id=$1 AND server_id=$2 AND actor_id=$3 AND session_id=$4
 AND (confirmed_at IS NULL OR confirmed_at > clock_timestamp()-INTERVAL '24 hours') AND (confirmed_at IS NOT NULL OR expires_at>clock_timestamp())`
	err = tx.QueryRowContext(ctx, receiptSQL, preview, id.server, id.actor, id.session).Scan(&selection)
	if errors.Is(err, sql.ErrNoRows) {
		err = errPruneUnavailable
	}
	if err != nil {
		managementError(c, err)
		return
	}
	results := []pruneResult{}
	counts := map[string]int{}
	status := "preview"
	if len(selection) > 0 {
		status = "completed"
		rows, err := tx.QueryContext(ctx, `SELECT selected.uid, COALESCE(t.outcome,'unconfirmed')
   FROM jsonb_array_elements_text($2::jsonb) AS selected(uid)
   LEFT JOIN member_prune_targets t ON t.preview_id=$1 AND t.user_id=selected.uid::uuid ORDER BY selected.uid`, preview, string(selection))
		if err != nil {
			managementError(c, err)
			return
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var result pruneResult
			if err := rows.Scan(&result.UserID, &result.Outcome); err != nil {
				managementError(c, err)
				return
			}
			if result.Outcome == "unconfirmed" {
				status = "processing"
			}
			results = append(results, result)
			counts[result.Outcome]++
		}
		if err := rows.Err(); err != nil {
			managementError(c, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		managementError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"preview_id": preview, "status": status, "results": results, "counts": counts})
}
