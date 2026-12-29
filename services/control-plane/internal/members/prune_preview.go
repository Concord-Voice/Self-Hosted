package members

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const pruneBatchSize = 25

type pruneCriteria struct {
	Basis  string `json:"basis"`
	Period string `json:"period"`
}

type pruneCandidate struct {
	UserID      string    `json:"user_id"`
	Username    string    `json:"username"`
	DisplayName *string   `json:"display_name,omitempty"`
	JoinedAt    time.Time `json:"joined_at"`
	ObservedAt  time.Time `json:"observed_at"`
}

type prunePreview struct {
	pruneCriteria
	ID         string           `json:"preview_id"`
	Cutoff     time.Time        `json:"cutoff"`
	ExpiresAt  time.Time        `json:"expires_at"`
	Eligible   int              `json:"eligible_total"`
	Excluded   map[string]int   `json:"excluded"`
	Candidates []pruneCandidate `json:"candidates"`
	generation int64
}

// Only accept the two exact keys for this operation. Disallow duplicate
// properties too, particularly two different lists of confirmed targets.
func bindPrune(c *gin.Context, fields map[string]any) bool {
	reader := http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	dec := json.NewDecoder(reader)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || fields[key] == nil || dec.Decode(fields[key]) != nil {
			return false
		}
		delete(fields, key)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || len(fields) != 0 {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

// PreviewMemberPrune records an expiring candidate set without changing membership.
func (h *Handler) PreviewMemberPrune(c *gin.Context) {
	id, ok := managementRequest(c, true)
	if !ok {
		return
	}
	var criteria pruneCriteria
	if !bindPrune(c, map[string]any{"basis": &criteria.Basis, "period": &criteria.Period}) ||
		(criteria.Basis != visibleOnline && criteria.Basis != serverActivity) || !slices.Contains(prunePeriods, criteria.Period) {
		managementError(c, errPruneInvalid)
		return
	}
	preview, err := h.previewPrune(c.Request.Context(), id, criteria)
	if err != nil {
		managementError(c, err)
		return
	}
	c.JSON(http.StatusOK, preview)
}

func (h *Handler) previewPrune(ctx context.Context, id managementIdentity, criteria pruneCriteria) (*prunePreview, error) {
	tx, _, err := h.managementTx(ctx, id, true, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if h.hub == nil || h.prunePresence == nil || !h.prunePresence.MemberPruningReady() || h.redis == nil {
		return nil, errPruneUnavailable
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT CURRENT_TIMESTAMP").Scan(&now); err != nil {
		return nil, err
	}
	coverage, err := readCoverage(ctx, tx, now)
	if err != nil {
		return nil, err
	}
	state, ok := coverage[criteria.Basis]
	if !ok || !slices.Contains(state.Periods, criteria.Period) {
		return nil, errPruneChanged
	}
	cutoff, _ := pruneCutoff(now, criteria.Period)
	p := &prunePreview{pruneCriteria: criteria, ID: uuid.NewString(), Cutoff: cutoff, ExpiresAt: now.Add(5 * time.Minute), generation: state.generation,
		Excluded: map[string]int{"protected": 0, "unknown": 0, "recent": 0}, Candidates: []pruneCandidate{}}
	if err := h.collectPruneCandidates(ctx, tx, id, p); err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO member_prune_previews
 (id,server_id,actor_id,session_id,basis,period,cutoff,generation,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, p.ID, id.server, id.actor, id.session, p.Basis, p.Period, p.Cutoff, p.generation, p.ExpiresAt)
	if err != nil {
		return nil, err
	}
	for _, target := range p.Candidates {
		if _, err := tx.ExecContext(ctx, `INSERT INTO member_prune_targets (preview_id,user_id,joined_at,observed_at)
  VALUES($1,$2,$3,$4)`, p.ID, target.UserID, target.JoinedAt, target.ObservedAt); err != nil {
			return nil, err
		}
	}
	return p, tx.Commit()
}

// The ordinary hierarchy lets administrators bypass role position checks.
// Bulk removal is deliberately stricter. Only the owner bypasses rank, and
// administrator assignments protect their holders even when MFA masks them.
// Keep this projection consistent with the final check in guardPruneTx.
func (h *Handler) collectPruneCandidates(ctx context.Context, tx *sql.Tx, id managementIdentity, p *prunePreview) error {
	// Candidates and exclusion counts may only reflect voice occupancy the
	// actor can see in this snapshot. Confirmation still checks every channel
	// and returns a generic skip for any active call.
	visible, err := h.resolver.GetVisibleChannelIDsTx(ctx, tx, id.server, id.actor)
	if err != nil {
		return err
	}
	canViewNSFW, err := age.CanAccessNSFW(ctx, tx, id.actor)
	if err != nil {
		return err
	}
	const candidateSQL = `WITH ranks AS (
 SELECT mr.user_id, MAX(r.position) AS pos, BOOL_OR((r.permissions & $3::bigint)<>0) AS admin
 FROM member_roles mr JOIN roles r ON (r.server_id,r.id)=(mr.server_id,mr.role_id)
 WHERE mr.server_id=$1 GROUP BY mr.user_id
)
 SELECT sm.user_id,u.username,u.display_name,sm.joined_at, (sm.user_id=$2 OR sm.user_id=s.owner_id OR COALESCE(target.admin,false)
 OR (s.owner_id<>$2 AND COALESCE(target.pos,0)>=COALESCE(actor.pos,0))
 OR EXISTS (SELECT 1 FROM voice_participants vp JOIN channels c ON c.id=vp.channel_id
 WHERE c.server_id=sm.server_id AND vp.user_id=sm.user_id
 AND c.id=ANY($5::uuid[]) AND (NOT c.is_nsfw OR $6))), CASE WHEN $4='server_activity' THEN a.last_server_activity_at ELSE a.last_visible_online_at END AS observed
  FROM server_members sm
 JOIN servers s ON s.id=sm.server_id
 LEFT JOIN ranks target ON target.user_id=sm.user_id
 LEFT JOIN ranks actor ON actor.user_id=$2
 LEFT JOIN server_member_activity a ON (a.server_id,a.user_id,a.joined_at)=(sm.server_id,sm.user_id,sm.joined_at)  JOIN users u ON u.id=sm.user_id WHERE sm.server_id=$1
 ORDER BY observed ASC NULLS LAST,sm.user_id`
	rows, err := tx.QueryContext(ctx, candidateSQL, id.server, id.actor, int64(rbac.PermAdministrator), p.Basis, pq.Array(visible), canViewNSFW)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var target pruneCandidate
		var observed sql.NullTime
		var protected bool
		if err := rows.Scan(&target.UserID, &target.Username, &target.DisplayName, &target.JoinedAt, &protected, &observed); err != nil {
			return err
		}
		switch {
		case protected || h.prunePresence.IsUserVisiblyOnline(uuid.MustParse(target.UserID)):
			p.Excluded["protected"]++
		case !observed.Valid || observed.Time.Before(target.JoinedAt):
			p.Excluded["unknown"]++
		case !target.JoinedAt.Before(p.Cutoff) || !observed.Time.Before(p.Cutoff):
			p.Excluded["recent"]++
		default:
			p.Eligible++
			if len(p.Candidates) < pruneBatchSize {
				target.ObservedAt = observed.Time
				p.Candidates = append(p.Candidates, target)
			}
		}
	}
	return rows.Err()
}
