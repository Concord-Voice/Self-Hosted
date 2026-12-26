package members

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	visibleOnline  = "visible_online"
	serverActivity = "server_activity"
)

var (
	prunePeriods        = []string{"7d", "15d", "30d", "60d", "90d", "6mo", "1y"}
	errManagementDenied = errors.New("member management denied")
	errPruneUnavailable = errors.New("member prune unavailable")
	errPruneChanged     = errors.New("member prune preview changed or expired")
	errPruneInvalid     = errors.New("invalid member prune request")
	errPruneLimited     = errors.New("member prune rate limit")
)

func pruneCutoff(now time.Time, period string) (time.Time, bool) {
	now = now.UTC()
	switch period {
	case "7d", "15d", "30d", "60d", "90d":
		days := map[string]int{"7d": 7, "15d": 15, "30d": 30, "60d": 60, "90d": 90}
		return now.AddDate(0, 0, -days[period]), true
	case "6mo", "1y":
		months := 6
		if period == "1y" {
			months = 12
		}
		// Anchor on the first to avoid AddDate normalizing a missing day into
		// the next month, e.g. 31 August minus 6 months.
		first := now.AddDate(0, 0, 1-now.Day()).AddDate(0, -months, 0)
		last := first.AddDate(0, 1, -1).Day()
		return first.AddDate(0, 0, min(now.Day(), last)-1), true
	}
	return time.Time{}, false
}

type managementIdentity struct {
	server, actor, session string
}

func managementRequest(c *gin.Context, requireSession bool) (managementIdentity, bool) {
	c.Header("Cache-Control", "private, no-store")
	var id managementIdentity
	server, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return id, false
	}
	actor, err := uuid.Parse(c.GetString("user_id"))
	session := middleware.TokenSessionID(c)
	if err != nil || (requireSession && session == "") {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Sign in again to manage members"})
		return id, false
	}
	return managementIdentity{server.String(), actor.String(), session}, true
}

func managementError(c *gin.Context, err error) {
	status, message := http.StatusServiceUnavailable, "Member management unavailable"
	switch {
	case errors.Is(err, errManagementDenied), errors.Is(err, rbac.ErrNotMember):
		status, message = http.StatusForbidden, errMsgInsufficientPerms
	case errors.Is(err, errPruneInvalid):
		status, message = http.StatusBadRequest, errMsgInvalidRequestBody
	case errors.Is(err, errPruneUnavailable):
		status, message = http.StatusNotFound, "Preview unavailable"
	case errors.Is(err, errPruneChanged):
		status, message = http.StatusConflict, "Activity coverage or preview changed. Request a new preview."
	case errors.Is(err, errPruneLimited):
		status, message = http.StatusTooManyRequests, "Member removal limit reached"
	}
	c.JSON(status, gin.H{"error": message})
}

func mayPrune(p rbac.Permission) bool {
	return p.Has(rbac.PermKick) && p.Has(rbac.PermViewMemberActivity)
}

// Authorize from the same snapshot used to read the private projection. A
// cached grant, or a channel-level override, cannot authorize these reads.
func (h *Handler) managementTx(ctx context.Context, id managementIdentity, prune, write bool) (*sql.Tx, rbac.Permission, error) {
	opts := &sql.TxOptions{ReadOnly: !write, Isolation: sql.LevelRepeatableRead}
	tx, err := h.db.BeginTx(ctx, opts)
	if err != nil {
		return nil, 0, err
	}
	perms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, id.server, id.actor)
	if err == nil && ((!perms.Has(rbac.PermManageRolesAssign) && !perms.Has(rbac.PermKick) && !perms.Has(rbac.PermViewMemberActivity)) || (prune && !mayPrune(perms))) {
		err = errManagementDenied
	}
	if err != nil {
		_ = tx.Rollback()
		return nil, 0, err
	}
	return tx, perms, nil
}

type activityCoverage struct {
	ObservedSince time.Time `json:"observed_since"`
	FreshUntil    time.Time `json:"fresh_until"`
	Periods       []string  `json:"periods"`
	generation    int64
}

func readCoverage(ctx context.Context, tx *sql.Tx, now time.Time) (map[string]activityCoverage, error) {
	rows, err := tx.QueryContext(ctx, `SELECT basis, observed_since, fresh_until, generation FROM member_activity_coverage
 WHERE fresh_until > $1 AND observed_since <= $1`, now)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make(map[string]activityCoverage)
	for rows.Next() {
		var basis string
		v := activityCoverage{Periods: []string{}}
		if err := rows.Scan(&basis, &v.ObservedSince, &v.FreshUntil, &v.generation); err != nil {
			return nil, err
		}
		if basis != visibleOnline && basis != serverActivity {
			continue
		}
		for _, period := range prunePeriods {
			cutoff, _ := pruneCutoff(now, period)
			if !v.ObservedSince.After(cutoff) {
				v.Periods = append(v.Periods, period)
			}
		}
		result[basis] = v
	}
	return result, rows.Err()
}

type managementMember struct {
	UserID               string     `json:"user_id"`
	JoinedAt             time.Time  `json:"joined_at"`
	AccountCreatedAt     time.Time  `json:"account_created_at"`
	LastVisibleOnlineAt  *time.Time `json:"last_visible_online_at,omitempty"`
	LastServerActivityAt *time.Time `json:"last_server_activity_at,omitempty"`
}

func managementRows(ctx context.Context, tx *sql.Tx, server string, view bool) ([]managementMember, error) {
	rows, err := tx.QueryContext(ctx, `SELECT sm.user_id, sm.joined_at, u.created_at,
 CASE WHEN $2 THEN a.last_visible_online_at END,
 CASE WHEN $2 THEN a.last_server_activity_at END
 FROM server_members sm JOIN users u ON u.id=sm.user_id
 LEFT JOIN server_member_activity a ON (a.server_id,a.user_id,a.joined_at)=(sm.server_id,sm.user_id,sm.joined_at)
 WHERE sm.server_id=$1 ORDER BY sm.user_id`, server, view)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	members := []managementMember{}
	for rows.Next() {
		var m managementMember
		if err := rows.Scan(&m.UserID, &m.JoinedAt, &m.AccountCreatedAt, &m.LastVisibleOnlineAt, &m.LastServerActivityAt); err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	return members, rows.Err()
}

// MemberManagement returns dates allowed by the requester's current server permissions.
func (h *Handler) MemberManagement(c *gin.Context) {
	id, ok := managementRequest(c, false)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	tx, perms, err := h.managementTx(ctx, id, false, false)
	if err != nil {
		managementError(c, err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT CURRENT_TIMESTAMP").Scan(&now); err != nil {
		managementError(c, err)
		return
	}
	view := perms.Has(rbac.PermViewMemberActivity)
	members, err := managementRows(ctx, tx, id.server, view)
	if err != nil {
		managementError(c, err)
		return
	}
	coverage := map[string]activityCoverage{}
	bases := []string{}
	if view {
		coverage, err = readCoverage(ctx, tx, now)
		if err != nil {
			managementError(c, err)
			return
		}
		if mayPrune(perms) && id.session != "" && h.hub != nil && h.prunePresence != nil && h.prunePresence.MemberPruningReady() && h.redis != nil {
			for _, basis := range []string{serverActivity, visibleOnline} {
				if _, ok := coverage[basis]; ok {
					bases = append(bases, basis)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		managementError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"server_time": now, "can_view_activity": view, "prune_bases": bases, "coverage": coverage, "members": members})
}
