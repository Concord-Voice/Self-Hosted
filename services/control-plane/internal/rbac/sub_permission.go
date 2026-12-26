package rbac

// The voice any-rank sub-permissions (bits 33-35, S =
// AnyRankPermissions). Each sub-bit has a base permission in the same row
// (33 on 18, 34 on 19 and 35 on 20). splitAnyRank encodes the pairing. A flag
// stays set; it takes effect only while its base permission is on in the same
// row.
//
// Storage (D-P4, D-P25): a row keeps a sub-bit whose base permission is on in
// its live column (roles.permissions, an override's allow), and one whose base
// permission is off in inactive_any_rank. No permission computation reads
// inactive_any_rank. Every write splits the request (splitAnyRank); every
// response merges the two columns (mergeAnyRank), and the merged value is the
// flag state.
//
// The verdict (D-P26): only the server owner or an actor whose MFA-masked
// server-scope permissions carry Administrator may change S on a role or an
// override row, in either direction and in every base-permission state. It
// compares merged values, so turning a base permission on or off changes no
// flag. It runs after the route permission and the escalation check, which
// leaves S out (D-P28).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
)

const (
	errMsgAnyRankRequiresAdministrator = `Only the server owner or an Administrator can change "any rank" permissions`
	errMsgSubPermissionDeny            = `"Any rank" permissions cannot be denied`
)

// splitAnyRank splits a requested value into the two stored columns: a
// sub-bit whose base permission is off in p goes to inactive, everything else
// stays live. Bits 18-20 are the parents of bits 33-35, in the same order.
func splitAnyRank(p int64) (live, inactive int64) {
	inactive = p & (((^p >> 18) & 7) << 33)
	return p &^ inactive, inactive
}

// mergeAnyRank is a stored row's flag state: the two columns together. Every
// response and event carries it.
func mergeAnyRank(live, inactive int64) int64 {
	return live | inactive
}

// A deny of Mute, Deafen or Move also removes the corresponding any-rank bit
// at that layer. A later allow of the parent alone cannot restore the flag.
func expandAnyRankDeny(deny Permission) Permission {
	return deny | ((deny & (PermMuteMembers | PermDeafenMembers | PermMoveMembers)) << 15)
}

// SQL counterpart of expandAnyRankDeny, applied before aggregating override rows.
const expandedChannelDenySQL = channelperm.ExpandedChannelDenySQL

// anyRankChanged is the sub-bits a write changes. Both arguments are merged
// values, so a base permission toggled on or off changes nothing here.
func anyRankChanged(requested, stored int64) Permission {
	return Permission(requested^stored) & AnyRankPermissions
}

// anyRankChangeVerdict is the bits the verdict refuses: changed, unless it is
// 0 or the actor is the owner or holds Administrator. actorPerms must be the
// masked server-scope value, never a channel-scope one (RBACD 7).
func anyRankChangeVerdict(changed Permission, isOwner bool, actorPerms Permission) Permission {
	if changed == 0 || isOwner || actorPerms.Has(PermAdministrator) {
		return 0
	}
	return changed
}

// anyRankRefusal is the verdict's refusal. Invalid is the changed sub-bits,
// which the 403 reports.
type anyRankRefusal struct{ Invalid Permission }

func (e anyRankRefusal) Error() string {
	return "rbac: any-rank change needs the owner or an Administrator"
}

// respondAnyRankRequiresAdministrator writes the verdict's 403.
func respondAnyRankRequiresAdministrator(c *gin.Context, invalid Permission) {
	c.JSON(http.StatusForbidden, gin.H{
		"error":                           errMsgAnyRankRequiresAdministrator,
		"any_rank_requires_administrator": true,
		"invalid_bits":                    strconv.FormatInt(int64(invalid), 10),
	})
}

// anyRankOwnerQuery reads the owner for a route that holds no owner identity.
// It takes no lock: like the role guard's owner_id, it is a fact the verdict
// reads, not a row the write changes.
const anyRankOwnerQuery = `SELECT owner_id FROM servers WHERE id = $1`

// requireAnyRankChangeTx is the verdict for a route that holds no owner
// identity: nil when changed is 0 or actorPerms carries Administrator, else
// nil for the owner and anyRankRefusal for anyone else. A missing servers row
// reads as no owner and refuses. actorPerms is the masked server-scope value
// from ResolveServerPermissionsTx; a caller holding only a channel-scope value
// resolves it on tx, and only when changed is not 0.
func requireAnyRankChangeTx(ctx context.Context, tx *sql.Tx, serverID, actorID string, actorPerms, changed Permission) error {
	if anyRankChangeVerdict(changed, false, actorPerms) == 0 {
		return nil
	}
	var ownerID sql.NullString
	if err := tx.QueryRowContext(ctx, anyRankOwnerQuery, serverID).Scan(&ownerID); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("rbac: read server owner for any-rank verdict: %w", err)
	}
	if invalid := anyRankChangeVerdict(changed, ownerID.Valid && ownerID.String == actorID, actorPerms); invalid != 0 {
		return anyRankRefusal{Invalid: invalid}
	}
	return nil
}

// unsyncedChannelAnyRankQuery is the own-rows read: the merged S on the
// override rows of the unsynced channels among $1. A synced channel's rows
// are copies of its category's (LF) and count for nothing.
const unsyncedChannelAnyRankQuery = `SELECT COALESCE(BIT_OR((cpo.allow | cpo.inactive_any_rank) & $2::bigint), 0)
	FROM channel_permission_overrides cpo
	JOIN channels ch ON ch.id = cpo.channel_id
	WHERE cpo.channel_id = ANY($1::uuid[]) AND NOT ch.sync_permissions`

// unsyncedChannelAnyRankTx is the merged S on the own rows of the unsynced
// channels among channelIDs: the flags a write that deletes those rows, by
// turning sync on, removes (D-P26, LF). Callers read it before the write flips
// sync, with the channels locked. An empty list is 0 and sends no statement.
func unsyncedChannelAnyRankTx(ctx context.Context, tx *sql.Tx, channelIDs []string) (Permission, error) {
	if len(channelIDs) == 0 {
		return 0, nil
	}
	var s int64
	if err := tx.QueryRowContext(ctx, unsyncedChannelAnyRankQuery,
		pq.Array(channelIDs), int64(AnyRankPermissions)).Scan(&s); err != nil {
		return 0, fmt.Errorf("read unsynced channel any-rank flags: %w", err)
	}
	return Permission(s), nil
}

// syncedChannelCopiedAnyRankQuery is the copied-rows read: the merged S on a
// channel's override rows.
const syncedChannelCopiedAnyRankQuery = `SELECT COALESCE(BIT_OR((allow | inactive_any_rank) & $2::bigint), 0)
	FROM channel_permission_overrides WHERE channel_id = $1`

// syncedChannelCopiedAnyRankTx is the merged S on the copied rows of a synced
// channel: the flags that turning sync off makes the channel's own (D-P26,
// consequence 9). It first locks the channel row FOR UPDATE, the lock the
// category cascades take, so the two take turns. A missing channel, or one
// whose sync is already off, is 0, so the idempotent disable takes no verdict.
func syncedChannelCopiedAnyRankTx(ctx context.Context, tx *sql.Tx, channelID string) (Permission, error) {
	var synced bool
	err := tx.QueryRowContext(ctx, `SELECT sync_permissions FROM channels WHERE id = $1 FOR UPDATE`, channelID).Scan(&synced)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("lock channel for sync disable: %w", err)
	}
	if !synced {
		return 0, nil
	}
	var s int64
	if err := tx.QueryRowContext(ctx, syncedChannelCopiedAnyRankQuery, channelID, int64(AnyRankPermissions)).Scan(&s); err != nil {
		return 0, fmt.Errorf("read synced channel any-rank flags: %w", err)
	}
	return Permission(s), nil
}

// rejectOverrideSubPermissionDeny writes the deny 400 and returns false when
// the request denies a sub-bit. A sub-permission cannot be denied: a deny of
// its base permission removes it (D-P5). Both override upserts run it before
// any database read.
func rejectOverrideSubPermissionDeny(c *gin.Context, req UpsertOverrideRequest) bool {
	invalid := Permission(req.Deny) & AnyRankPermissions
	if invalid == 0 {
		return true
	}
	c.JSON(http.StatusBadRequest, gin.H{
		"error":               errMsgSubPermissionDeny,
		"sub_permission_deny": true,
		"invalid_bits":        strconv.FormatInt(int64(invalid), 10),
	})
	return false
}

// The stored row an override upsert replaces, both columns, with the same
// arguments and lock as the gate's prior-allow reads (override_gates.go), so
// they add no lock strength. The channel one serves the server-manager path
// only; the delegated path reads its own locked prior row, already merged.
const (
	channelOverridePriorRowQuery = `
		SELECT allow, inactive_any_rank FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = $2 AND target_id = $3
		FOR NO KEY UPDATE`
	categoryOverridePriorRowQuery = `
		SELECT allow, inactive_any_rank FROM category_permission_overrides
		WHERE category_id = $1 AND target_type = $2 AND target_id = $3
		FOR NO KEY UPDATE`
)

// overridePriorRow is one stored override row.
type overridePriorRow struct{ allow, inactive int64 }

// readOverridePriorRowTx reads the stored row with query on tx. A missing row
// is all zero.
func readOverridePriorRowTx(ctx context.Context, tx *sql.Tx, query string, args ...any) (overridePriorRow, error) {
	var row overridePriorRow
	err := tx.QueryRowContext(ctx, query, args...).Scan(&row.allow, &row.inactive)
	if errors.Is(err, sql.ErrNoRows) {
		return overridePriorRow{}, nil
	}
	if err != nil {
		return overridePriorRow{}, fmt.Errorf("read prior override row: %w", err)
	}
	return row, nil
}

// overrideAnyRankVerdict is the server-manager upsert's verdict on the
// requested allow (merged, as sent) against the stored row's merged allow.
func overrideAnyRankVerdict(requestedAllow, priorMerged int64, isOwner bool, actorPerms Permission) error {
	if invalid := anyRankChangeVerdict(anyRankChanged(requestedAllow, priorMerged), isOwner, actorPerms); invalid != 0 {
		return anyRankRefusal{Invalid: invalid}
	}
	return nil
}
