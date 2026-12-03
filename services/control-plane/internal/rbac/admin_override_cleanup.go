package rbac

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/lib/pq"
)

// auditActionAdministratorOverrideRevoked records one channel override that
// lost its legacy bit-62 (Administrator) allow or deny on a channel that still
// exists after the write (#452 §7.1). Every interactive writer writes it with
// the acting user; the cleanup runner writes it with a NULL actor (D-P11).
// Each row carries a cause naming the writer (AdministratorStripCause), and
// override_deleted is true when the writer deleted the row rather than
// rewriting it.
const auditActionAdministratorOverrideRevoked = "channel_override_administrator_revoked"

// failure_class literals of the administrator override cleanup (#452 §7.1).
// Discovery, view-bit drift and the single-flight lock belong to the pass
// loop; the next four belong to the per-channel transaction below;
// stop_overran belongs to the shutdown wait
// (AwaitAdministratorOverrideCleanupStop). strip_unconfirmed belongs to the
// interactive writers: their bit-62 strip or delete reached an ambiguous
// commit, so no audit row is written.
const (
	failureClassAdminOverrideCleanupDiscovery         = "admin_override_cleanup_discovery"
	failureClassAdminOverrideCleanupViewBitDrift      = "admin_override_cleanup_view_bit_drift"
	failureClassAdminOverrideCleanupLock              = "admin_override_cleanup_lock"
	failureClassAdminOverrideCleanupCapture           = "admin_override_cleanup_capture"
	failureClassAdminOverrideCleanupWrite             = "admin_override_cleanup_write"
	failureClassAdminOverrideCleanupCommitAmbiguous   = "admin_override_cleanup_commit_ambiguous"
	failureClassAdminOverrideCleanupAudit             = "admin_override_cleanup_audit"
	failureClassAdminOverrideCleanupStopOverran       = "admin_override_cleanup_stop_overran"
	failureClassAdministratorOverrideStripUnconfirmed = "administrator_override_strip_unconfirmed"
)

// AdministratorStripCause names the writer that removed bit 62 from a channel
// override, for the cause field of its audit row and of its unconfirmed-commit
// log line (#452 §7.1, Phase 4 M5). The set is closed: every writer uses one
// of the constants below.
type AdministratorStripCause string

// The cause vocabulary (#452 §7.1 "Audit attribution").
const (
	StripCauseOverrideUpsert         AdministratorStripCause = "override_upsert"
	StripCauseOverrideDelete         AdministratorStripCause = "override_delete"
	StripCauseCategoryOverrideDelete AdministratorStripCause = "category_override_delete"
	StripCausePermissionSyncEnable   AdministratorStripCause = "permission_sync_enable"
	StripCauseCategoryOverrideUpsert AdministratorStripCause = "category_override_upsert"
	StripCauseSyncedChannelMove      AdministratorStripCause = "synced_channel_move"
	StripCauseChannelReorder         AdministratorStripCause = "channel_reorder"
	StripCauseChannelGroupDelete     AdministratorStripCause = "channel_group_delete"
	StripCauseRoleDelete             AdministratorStripCause = "role_delete"
	StripCauseRoleUnassign           AdministratorStripCause = "role_unassign"
	StripCauseRoleAssign             AdministratorStripCause = "role_assign"
	StripCauseCleanupRunner          AdministratorStripCause = "cleanup_runner"
	// StripCauseLinkedChatCleanup is the runner's linked-chat step, which
	// deletes a linked chat's bit-62 rows (#467 §6.10, D11).
	StripCauseLinkedChatCleanup AdministratorStripCause = "linked_chat_cleanup"
)

// errNothingToClean reports that a channel holds no bit-62 override row the
// cleanup may change. Its transaction rolls back with no rotation.
var errNothingToClean = errors.New("no administrator override bits to clean")

// errAdministratorOverrideCleanupStopped reports that shutdown cancelled a
// channel before its commit. The transaction rolled back, nothing was written,
// and nothing is logged: a stop is not a failure (D-P23).
var errAdministratorOverrideCleanupStopped = errors.New("administrator override cleanup stopped by shutdown")

// administratorOverrideStrip is one override row a writer changed: its values
// before and after. deleted is true when the writer deleted the row
// (collectAdministratorOverrideRowsTx); its after values are then zero.
type administratorOverrideStrip struct {
	overrideID  string
	channelID   string
	targetType  string
	targetID    string
	allowBefore Permission
	denyBefore  Permission
	allow       Permission
	deny        Permission
	deleted     bool
}

// AdministratorOverrideStrips is what a writer in another package changed: the
// bit-62 rows a delete-all writer is about to delete, for the
// channel_override_administrator_revoked audit rows written after a confirmed
// commit (LogAdministratorOverrideStrips).
type AdministratorOverrideStrips struct {
	administrator []administratorOverrideStrip
}

// AdministratorRows is the number of bit-62 rows the writer collected for
// deletion.
func (s AdministratorOverrideStrips) AdministratorRows() int {
	return len(s.administrator)
}

// Append adds other's rows to s, for a writer whose transaction strips or
// deletes in more than one step.
func (s *AdministratorOverrideStrips) Append(other AdministratorOverrideStrips) {
	s.administrator = append(s.administrator, other.administrator...)
}

// stripAdministratorOverrideRowsQuery locks every channel override row that
// carries bit 62 in allow or deny. The move_granted user rows are skipped:
// their lifecycle owns them (backend.md, protected predicate). The channel type
// comes from the same read so each row is masked to its own type set (D-M11).
const stripAdministratorOverrideRowsQuery = `
	SELECT o.id, o.channel_id, o.target_type, o.target_id, o.allow, o.deny, COALESCE(c.type, '')
	FROM channel_permission_overrides o
	JOIN channels c ON c.id = o.channel_id
	WHERE o.channel_id = ANY($1::uuid[])
	  AND ((o.allow | o.deny) & $2::bigint) <> 0
	  AND NOT (o.target_type = 'user' AND o.is_temporary AND COALESCE(o.temporary_reason, '') = 'move_granted')
	ORDER BY o.channel_id, o.id
	FOR UPDATE OF o`

// stripAdministratorOverrideRowsUpdate writes the new allow and deny of every
// locked row in one statement. The NOT VALID bit-62 CHECKs refuse any new row
// version that keeps bit 62 in either column, so both columns change together.
const stripAdministratorOverrideRowsUpdate = `
	UPDATE channel_permission_overrides o
	SET allow = v.allow, deny = v.deny, updated_at = NOW()
	FROM unnest($1::uuid[], $2::bigint[], $3::bigint[]) AS v(id, allow, deny)
	WHERE o.id = v.id`

// stripChannelAdministratorBitsTx clears bit 62 from the allow and the deny of
// every non-move_granted override row on channelIDs, and masks both columns to
// the channel's type set (#452 §7.1, D-P1, D-M11). Allow and deny lose bit 62
// together, so a bit-62 deny never goes while a bit-62 allow on the same
// channel survives (I7). It returns the rows it changed, with their prior
// values, for the audit rows.
//
// The caller holds the server visibility lock and the channel rows, and calls
// this first inside its FencePostStateLossTx (or FencePostStateLossAsSystemTx)
// write, so the key revocation for any VIEW the strip removes is recorded in
// the same transaction (I3).
func stripChannelAdministratorBitsTx(ctx context.Context, tx *sql.Tx, channelIDs []string) ([]administratorOverrideStrip, error) {
	strips, err := lockAdministratorOverrideRowsTx(ctx, tx, channelIDs, func(s *administratorOverrideStrip, keep Permission) {
		s.allow, s.deny = s.allowBefore&keep, s.denyBefore&keep
	})
	if err != nil || len(strips) == 0 {
		return nil, err
	}
	ids := make([]string, len(strips))
	allows := make([]int64, len(strips))
	denies := make([]int64, len(strips))
	for i, s := range strips {
		ids[i], allows[i], denies[i] = s.overrideID, int64(s.allow), int64(s.deny)
	}
	result, err := tx.ExecContext(ctx, stripAdministratorOverrideRowsUpdate, pq.Array(ids), pq.Array(allows), pq.Array(denies))
	if err != nil {
		return nil, fmt.Errorf("strip administrator override bits: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("count stripped administrator overrides: %w", err)
	}
	if updated != int64(len(strips)) {
		return nil, fmt.Errorf("strip administrator override bits: updated %d of %d locked rows", updated, len(strips))
	}
	return strips, nil
}

// lockAdministratorOverrideRowsTx locks every non-move_granted bit-62 row on
// channelIDs (stripAdministratorOverrideRowsQuery) and returns each with its
// prior values, after set has filled in its new ones. keep is the row's
// channel type set without bit 62.
func lockAdministratorOverrideRowsTx(
	ctx context.Context, tx *sql.Tx, channelIDs []string,
	set func(s *administratorOverrideStrip, keep Permission),
) ([]administratorOverrideStrip, error) {
	if len(channelIDs) == 0 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, stripAdministratorOverrideRowsQuery, pq.Array(channelIDs), int64(PermAdministrator))
	if err != nil {
		return nil, fmt.Errorf("lock administrator override rows: %w", err)
	}
	var strips []administratorOverrideStrip
	for rows.Next() {
		var (
			s           administratorOverrideStrip
			allow, deny int64
			channelType string
		)
		if err := rows.Scan(&s.overrideID, &s.channelID, &s.targetType, &s.targetID, &allow, &deny, &channelType); err != nil {
			return nil, fmt.Errorf("scan administrator override row: %w", errors.Join(err, rows.Close()))
		}
		s.allowBefore, s.denyBefore = Permission(allow), Permission(deny)
		set(&s, OverridablePermissionsForChannelType(channelType)&^PermAdministrator)
		strips = append(strips, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate administrator override rows: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close administrator override rows: %w", err)
	}
	return strips, nil
}

// collectAdministratorOverrideRowsTx locks the bit-62 rows on channelIDs that
// a delete-all writer is about to delete, and returns them with allow and deny
// zero and deleted set, for the post-commit audit (#452 §7.1, Phase 4 M4). It
// writes nothing. It reads the rows the strip reads, move_granted rows
// excluded: every caller refuses with 409 while one exists, before this runs.
//
// A delete-all writer removes bit 62 from a channel that still exists after
// the write, and 000209 keeps no receipt for a channel row's bit 62 (D-P1), so
// the audit row is the only record that the grant existed and ended. The
// caller runs it in the same transaction, immediately before its DELETE and
// after its protected-row check.
func collectAdministratorOverrideRowsTx(ctx context.Context, tx *sql.Tx, channelIDs []string) ([]administratorOverrideStrip, error) {
	return lockAdministratorOverrideRowsTx(ctx, tx, channelIDs, func(s *administratorOverrideStrip, _ Permission) {
		s.deleted = true
	})
}

// markAdministratorStripsDeleted records, for each strip match selects, that
// the writer deleted the row after stripping it: allow and deny zero and
// override_deleted true, as collectAdministratorOverrideRowsTx records a row
// it collects for deletion. The audit then shows the row's final state, not
// the intermediate stripped values (Phase 8 L3).
func markAdministratorStripsDeleted(strips []administratorOverrideStrip, match func(administratorOverrideStrip) bool) {
	for i := range strips {
		if match(strips[i]) {
			strips[i].allow, strips[i].deny, strips[i].deleted = 0, 0, true
		}
	}
}

// setAdministratorStripFinalValues records that the writer overwrote the
// stripped row overrideID with allow and deny, so its audit row shows the
// values the row holds after the commit (Phase 8 L3).
func setAdministratorStripFinalValues(strips []administratorOverrideStrip, overrideID string, allow, deny Permission) {
	for i := range strips {
		if strips[i].overrideID == overrideID {
			strips[i].allow, strips[i].deny = allow, deny
		}
	}
}

// CollectAdministratorOverrideRowsForDeleteTx is collectAdministratorOverrideRowsTx
// for the delete-all writers in internal/channels: a synced channel move, a
// reorder that moves a synced channel, and a channel group delete.
func CollectAdministratorOverrideRowsForDeleteTx(ctx context.Context, tx *sql.Tx, channelIDs []string) (AdministratorOverrideStrips, error) {
	rows, err := collectAdministratorOverrideRowsTx(ctx, tx, channelIDs)
	if err != nil {
		return AdministratorOverrideStrips{}, err
	}
	return AdministratorOverrideStrips{administrator: rows}, nil
}

// roleAdministratorChannelsQuery finds, among the locked channels, those where
// the role has a bit-62 override row in allow or deny.
const roleAdministratorChannelsQuery = `
	SELECT DISTINCT channel_id FROM channel_permission_overrides
	WHERE channel_id = ANY($1::uuid[])
	  AND target_type = 'role' AND target_id = $2::uuid
	  AND ((allow | deny) & $3::bigint) <> 0
	ORDER BY channel_id`

// stripRoleAdministratorChannelsTx strips bit 62 on every channel, among
// lockedChannelIDs, where roleID has a bit-62 override row (#452 §7.1 "Role
// writers"). A role's bit-62 deny can mask another row's bit-62 allow, and a
// role's bit-62 allow confers 62 on assignment, so DeleteRole, UnassignRole
// and AssignRole call it before their role DML. On each such channel the
// shared stripChannelAdministratorBitsTx clears allow and deny together on
// every row, not only the role's (D-P1). It returns the changed rows for the
// audit.
//
// The caller holds the server visibility lock and every channel row in
// lockedChannelIDs, inside withServerChannelKeyAuthorityMutation.
func stripRoleAdministratorChannelsTx(ctx context.Context, tx *sql.Tx, roleID string, lockedChannelIDs []string) ([]administratorOverrideStrip, error) {
	if len(lockedChannelIDs) == 0 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, roleAdministratorChannelsQuery, pq.Array(lockedChannelIDs), roleID, int64(PermAdministrator))
	if err != nil {
		return nil, fmt.Errorf("find role administrator override channels: %w", err)
	}
	var channelIDs []string
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return nil, fmt.Errorf("scan role administrator override channel: %w", errors.Join(err, rows.Close()))
		}
		channelIDs = append(channelIDs, channelID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate role administrator override channels: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close role administrator override channels: %w", err)
	}
	return stripChannelAdministratorBitsTx(ctx, tx, channelIDs)
}

// stripRoleAdministratorOnServerTx runs stripRoleAdministratorChannelsTx from
// a withServerChannelKeyAuthorityMutation write. That callback is not handed
// the locked channel set, so this re-reads it with LockServerAuthorityChannelsTx.
// The re-read locks only rows this transaction already holds FOR UPDATE, and
// CreateChannel is fenced by the servers row lock, so it takes no new lock and
// returns the same set the coordinator locked.
func (h *Handler) stripRoleAdministratorOnServerTx(ctx context.Context, tx *sql.Tx, serverID, roleID string) ([]administratorOverrideStrip, error) {
	lockedChannelIDs, err := h.LockServerAuthorityChannelsTx(ctx, tx, serverID)
	if err != nil {
		return nil, err
	}
	return stripRoleAdministratorChannelsTx(ctx, tx, roleID, lockedChannelIDs)
}

// auditAdministratorStrips writes one channel_override_administrator_revoked
// row per changed or deleted override, after a confirmed commit. actorID is
// the acting user for every interactive writer and nil for the cleanup runner
// (D-P11); cause names the writer. channel_deleted is true when the rotator's
// fail-closed rule deleted the channel in the same transaction (D-P10), and
// override_deleted when the writer deleted the row itself.
func (h *Handler) auditAdministratorStrips(
	ctx context.Context,
	serverID string,
	actorID *string,
	cause AdministratorStripCause,
	strips []administratorOverrideStrip,
	rotations []keyrotation.Rotation,
) error {
	if h.audit == nil || len(strips) == 0 {
		return nil
	}
	deleted := make(map[string]bool)
	for _, rotation := range rotations {
		for _, channelID := range rotation.DeletedChannelIDs {
			deleted[channelID] = true
		}
	}
	var errs []error
	for _, s := range strips {
		channelID := s.channelID
		if err := h.audit.Log(ctx, serverID, actorID, auditActionAdministratorOverrideRevoked, "channel", &channelID,
			map[string]interface{}{
				"override_id":      s.overrideID,
				"target_type":      s.targetType,
				"target_id":        s.targetID,
				"allow_before":     s.allowBefore,
				"deny_before":      s.denyBefore,
				"allow":            s.allow,
				"deny":             s.deny,
				"channel_deleted":  deleted[channelID],
				"override_deleted": s.deleted,
				"cause":            string(cause),
			}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// logAdministratorStrips is auditAdministratorStrips for the interactive
// writers: their change has already committed, so a failure is logged, not
// returned. Every one of them passes the acting user and its own cause; the
// role writers too, since a role change has a human initiator (Phase 4 M5).
func (h *Handler) logAdministratorStrips(
	ctx context.Context,
	serverID string,
	actorID *string,
	cause AdministratorStripCause,
	strips []administratorOverrideStrip,
	rotations []keyrotation.Rotation,
) {
	if err := h.auditAdministratorStrips(ctx, serverID, actorID, cause, strips, rotations); err != nil {
		h.log.Error("Failed to write audit log", "action", auditActionAdministratorOverrideRevoked, "error", err)
	}
}

// LogAdministratorOverrideStrips writes one
// channel_override_administrator_revoked row, with the acting user and cause,
// for each bit-62 row a committed writer in another package deleted: a synced
// channel move, a reorder that moves a synced channel, and a channel group
// delete (#452 §7.1). The
// change has already committed, so a failure is logged, not returned. The
// caller does not call it after an ambiguous commit; it calls
// LogUnconfirmedAdministratorOverrideStrips instead.
func (h *Handler) LogAdministratorOverrideStrips(
	ctx context.Context, serverID, actorID string, cause AdministratorStripCause,
	s AdministratorOverrideStrips, rotations []keyrotation.Rotation,
) {
	if len(s.administrator) == 0 {
		return
	}
	actor := actorID
	h.logAdministratorStrips(ctx, serverID, &actor, cause, s.administrator, rotations)
}

// logUnconfirmedAdministratorStrips is the trace an interactive writer leaves
// when its bit-62 strip or delete reached an ambiguous commit (Phase 4 M5). An
// audit row is a commit-derived effect, so none is written. One ERROR line
// carries the server, the cause and the channel and override ids, and no
// bitfield. If the commit rolled back, the runner rediscovers the rows and
// audits them; if it committed, this line is the record.
func (h *Handler) logUnconfirmedAdministratorStrips(serverID string, cause AdministratorStripCause, strips []administratorOverrideStrip) {
	if len(strips) == 0 {
		return
	}
	channelIDs := make([]string, 0, len(strips))
	seen := make(map[string]bool, len(strips))
	overrideIDs := make([]string, len(strips))
	for i, s := range strips {
		overrideIDs[i] = s.overrideID
		if !seen[s.channelID] {
			seen[s.channelID] = true
			channelIDs = append(channelIDs, s.channelID)
		}
	}
	h.log.Error("Administrator override strip commit is unconfirmed; no audit row was written",
		"failure_class", failureClassAdministratorOverrideStripUnconfirmed,
		"server_id", serverID, "cause", string(cause),
		"channel_ids", channelIDs, "override_ids", overrideIDs)
}

// LogUnconfirmedAdministratorOverrideStrips is logUnconfirmedAdministratorStrips
// for the writers in internal/channels, on their ambiguous-commit branch.
func (h *Handler) LogUnconfirmedAdministratorOverrideStrips(serverID string, cause AdministratorStripCause, s AdministratorOverrideStrips) {
	h.logUnconfirmedAdministratorStrips(serverID, cause, s.administrator)
}

// cleanChannelAdministratorOverrides removes the legacy bit-62 allows and
// denies of one channel through the delete-path shape (#452 §7.1, D-P9):
// withAuthorityCapture with no principals, the channel lock, the strip inside
// FencePostStateLossAsSystemTx, then the shared completion after commit. The
// revocations it records have the system actor (D-P11).
//
// It returns errNothingToClean when the channel holds no bit-62 row it may
// change, including when the channel or its server is gone. It logs every
// other failure with its failure_class and returns it; the caller continues
// with the next channel. An audit failure after a confirmed commit is logged
// and not returned, because the authority change stands.
//
// Shutdown stops the channel before its commit (D-P23). The capture and the
// transaction run on ctx, the runner's context, capped at
// administratorOverrideCleanupTransactionBudget, so a shutdown cancellation
// rolls back a channel that has not committed. Such a channel writes nothing,
// logs no failure_class and returns errAdministratorOverrideCleanupStopped;
// the next boot retries it. A COMMIT in flight at the cancellation takes the
// ambiguous-commit path, which is fail-closed.
//
// Everything after a commit runs detached from ctx's cancellation, each stage
// under its own bound: the post-commit completion bounds itself (10 s), and
// the audit rows run under administratorOverrideCleanupAuditBudget. So a slow
// stage never expires a later one, and a committed strip is never left
// without its audit rows because an earlier stage used up a shared deadline.
func (h *Handler) cleanChannelAdministratorOverrides(ctx context.Context, serverID, channelID string) error {
	postCtx := context.WithoutCancel(ctx)
	txCtx, cancelTx := context.WithTimeout(ctx, administratorOverrideCleanupTransactionBudget)
	defer cancelTx()
	channelIDs := []string{channelID}
	var (
		strips          []administratorOverrideStrip
		rotations       []keyrotation.Rotation
		deniedByChannel map[string][]string
		writeStarted    bool
	)
	plan, err := h.withAuthorityCapture(txCtx, serverID, channelIDs, nil,
		func(ctx context.Context, tx *sql.Tx) error {
			writeStarted = true
			if _, _, err := lockChannelOverrideAuthority(ctx, tx, channelID, serverID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return errNothingToClean
				}
				return err
			}
			var fenceErr error
			rotations, deniedByChannel, fenceErr = h.FencePostStateLossAsSystemTx(ctx, tx, serverID, channelIDs, func() error {
				var stripErr error
				strips, stripErr = stripChannelAdministratorBitsTx(ctx, tx, channelIDs)
				if stripErr != nil {
					return stripErr
				}
				if len(strips) == 0 {
					return errNothingToClean
				}
				return nil
			})
			return fenceErr
		},
	)
	switch outcome, failureClass := classifyAdministratorOverrideCleanupErr(err, writeStarted, ctx.Err() != nil); outcome {
	case cleanupOutcomeCleaned:
	case cleanupOutcomeAmbiguous:
		h.log.Error("Administrator override cleanup commit is ambiguous",
			"failure_class", failureClass,
			"server_id", serverID, "channel_id", channelID, "error", err)
		h.completeAmbiguousCategoryOverrideCommit(postCtx, serverID, channelIDs)
		return err
	case cleanupOutcomeStopped:
		return errAdministratorOverrideCleanupStopped
	case cleanupOutcomeNothingToClean:
		return errNothingToClean
	default:
		msg := "Administrator override cleanup write failed"
		if failureClass == failureClassAdminOverrideCleanupCapture {
			msg = "Administrator override cleanup capture failed"
		}
		h.log.Error(msg, "failure_class", failureClass,
			"server_id", serverID, "channel_id", channelID, "error", err)
		return err
	}

	// The completion and the audit run on postCtx, which neither shutdown nor
	// any stage's deadline shortens: the completion bounds itself, and the
	// audit takes its own.
	h.CompleteChannelAuthorityMutationWithRotations(postCtx, serverID, channelIDs, plan, rotations, deniedByChannel)
	auditCtx, cancelAudit := context.WithTimeout(postCtx, administratorOverrideCleanupAuditBudget)
	defer cancelAudit()
	if err := h.auditAdministratorStrips(auditCtx, serverID, nil, StripCauseCleanupRunner, strips, rotations); err != nil {
		h.log.Error("Administrator override cleanup audit failed",
			"failure_class", failureClassAdminOverrideCleanupAudit,
			"server_id", serverID, "channel_id", channelID, "error", err)
	}
	return nil
}

// cleanupOutcome is what one channel's cleanup attempt came to.
type cleanupOutcome int

const (
	// cleanupOutcomeCleaned: the strip committed.
	cleanupOutcomeCleaned cleanupOutcome = iota
	// cleanupOutcomeAmbiguous: COMMIT's outcome is unknown; fail closed.
	cleanupOutcomeAmbiguous
	// cleanupOutcomeStopped: shutdown rolled the channel back (D-P23).
	cleanupOutcomeStopped
	// cleanupOutcomeNothingToClean: no bit-62 row was left to change.
	cleanupOutcomeNothingToClean
	// cleanupOutcomeFailed: a capture or write failure, logged with its class.
	cleanupOutcomeFailed
)

// classifyAdministratorOverrideCleanupErr maps one channel's result to its
// outcome and failure_class (Phase 4 M3). writeStarted reports that the write
// callback ran; stopped that the runner's context was cancelled. The order is
// load-bearing:
//
//  1. An ambiguous commit is fail-closed, whatever else holds.
//  2. A stop is shutdown, not a failure, and is checked before the
//     nothing-to-clean case, so a cancelled read is never taken for an empty
//     channel.
//  3. errNothingToClean: the channel or its rows were gone.
//  4. ErrNotMember before the write is the vanished server: no principals are
//     passed, so the server row lock is its one source, and nothing is left
//     to clean.
//  5. Any other failure before the write is a capture failure.
//  6. Everything else is a write failure, including an ErrNotMember raised
//     inside the write, such as a wrapped ErrChannelNotInServer from the
//     fence's resolver. Taking that one for nothing-to-clean rolled the
//     channel back with no failure_class, and the runner never completed.
func classifyAdministratorOverrideCleanupErr(err error, writeStarted, stopped bool) (cleanupOutcome, string) {
	switch {
	case err == nil:
		return cleanupOutcomeCleaned, ""
	case errors.Is(err, errAmbiguousAuthorityCommit):
		return cleanupOutcomeAmbiguous, failureClassAdminOverrideCleanupCommitAmbiguous
	case stopped:
		return cleanupOutcomeStopped, ""
	case errors.Is(err, errNothingToClean):
		return cleanupOutcomeNothingToClean, ""
	case errors.Is(err, ErrNotMember) && !writeStarted:
		return cleanupOutcomeNothingToClean, ""
	case !writeStarted:
		return cleanupOutcomeFailed, failureClassAdminOverrideCleanupCapture
	default:
		return cleanupOutcomeFailed, failureClassAdminOverrideCleanupWrite
	}
}

// Schedule and bound of the administrator override cleanup runner (#452 §7.1).
const (
	// AdministratorOverrideCleanupInterval is the period between passes.
	AdministratorOverrideCleanupInterval = 10 * time.Minute
	// AdministratorOverrideCleanupFirstDelay delays the first pass so that it
	// does not compete with boot.
	AdministratorOverrideCleanupFirstDelay = 30 * time.Second
	// administratorOverrideCleanupBatch bounds one discovery query.
	administratorOverrideCleanupBatch = 100
	// administratorOverrideCleanupTransactionBudget bounds one channel's
	// capture and transaction: the presence capture, BeginTx, the waits on the
	// server visibility advisory lock, the login-family writer barrier and the
	// row locks, the strip, the fence and COMMIT. It does not cover the
	// post-commit completion, which takes its own 10 s context, or the audit
	// rows, which take administratorOverrideCleanupAuditBudget. It caps the
	// runner's context, which shutdown cancels, so a channel that has not
	// committed rolls back at shutdown (D-P23). A channel that runs out rolls
	// back, or takes the ambiguous-commit path if COMMIT was in flight, and is
	// retried on the next pass.
	administratorOverrideCleanupTransactionBudget = 30 * time.Second
	// administratorOverrideCleanupAuditBudget bounds the audit rows of one
	// channel. It is detached from the transaction budget and from the
	// post-commit completion, so neither can expire it.
	administratorOverrideCleanupAuditBudget = 10 * time.Second
	// administratorOverrideCleanupUnlockBudget bounds the session unlock.
	administratorOverrideCleanupUnlockBudget = 5 * time.Second
	// AdministratorOverrideCleanupStopWait bounds how long shutdown waits for
	// the runner after cancelling it (D-P23). A channel that has committed
	// still runs its detached completion (10 s) and audit (10 s), which can
	// outlast this wait. Then the closer logs admin_override_cleanup_stop_overran
	// and closes the presence workers anyway: the closed executor abandons the
	// late plan (fail-closed), the hub is still up during that stage, and the
	// key revocation rows are already committed; only the audit row can be
	// lost. It is pinned at no more than half of the drain budget left after
	// the HTTP drain (TestCleanupStopWaitFitsDrainBudget).
	AdministratorOverrideCleanupStopWait = 5 * time.Second
)

// AwaitAdministratorOverrideCleanupStop calls wait, the function
// StartAdministratorOverrideCleanup returned, after the caller has cancelled
// the runner's context, and returns when wait returns or after stopWait,
// whichever is first. When stopWait runs out it logs
// admin_override_cleanup_stop_overran and returns false; the runner's
// goroutine keeps running its detached tail. Shutdown passes
// AdministratorOverrideCleanupStopWait.
func AwaitAdministratorOverrideCleanupStop(wait func(), stopWait time.Duration, log *logger.Logger) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		wait()
	}()
	timer := time.NewTimer(stopWait)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		log.Error("Administrator override cleanup did not stop within its shutdown wait; closing the presence workers",
			"failure_class", failureClassAdminOverrideCleanupStopOverran,
			"stop_wait_ms", stopWait.Milliseconds())
		return false
	}
}

// administratorOverrideCleanupLockDomain is the domain of the runner's session
// advisory key. It is disjoint from "rbac_visibility_capture\x00", so the
// runner's key never equals a visibility transaction's key.
const administratorOverrideCleanupLockDomain = "rbac_admin_override_cleanup\x00"

// administratorOverrideCleanupAdvisoryKey derives the runner's single-flight
// key as ServerVisibilityCaptureAdvisoryKey derives its own: the first eight
// bytes of SHA-256 over the domain string, big-endian.
func administratorOverrideCleanupAdvisoryKey() int64 {
	digest := sha256.Sum256([]byte(administratorOverrideCleanupLockDomain))
	// PostgreSQL advisory locks accept signed int64 keys; preserve all digest bits.
	return int64(binary.BigEndian.Uint64(digest[:8])) //nolint:gosec // bit-preserving conversion into the signed advisory key space
}

// discoverAdministratorOverrideChannelsQuery finds the channels that still
// hold a bit-62 allow or deny that the cleanup may change. It reads the pool
// with no lock; each channel's transaction re-reads its rows under the
// visibility lock. The move_granted user rows are excluded because the strip
// skips them, so a channel whose only bit-62 row is a move grant cannot keep
// the runner alive. Linked chats are skipped: the linked-chat step deletes
// their rows, so the two steps never touch the same rows (#467 A7). The keyset
// cursor ($1, $2) pages past a full batch, so a channel that keeps failing
// cannot starve the channels after it.
const discoverAdministratorOverrideChannelsQuery = `
	SELECT DISTINCT c.server_id::text, o.channel_id::text
	FROM channel_permission_overrides o
	JOIN channels c ON c.id = o.channel_id
	WHERE ((o.allow | o.deny) & $3::bigint) <> 0
	  AND NOT (o.target_type = 'user' AND o.is_temporary AND COALESCE(o.temporary_reason, '') = 'move_granted')
	  AND c.linked_voice_channel_id IS NULL
	  AND (c.server_id::text, o.channel_id::text) > ($1::text, $2::text)
	ORDER BY 1, 2
	LIMIT $4`

// administratorOverrideChannel is one channel that discovery found.
type administratorOverrideChannel struct {
	serverID  string
	channelID string
}

// StartAdministratorOverrideCleanup starts the runner that removes the legacy
// bit-62 (Administrator) channel overrides (#452 §7.1). The first pass runs
// 30 s after the start, and each later pass runs one interval after the one
// before. Each pass also runs the linked-chat step (#467 §6.10). The runner
// stops for the life of the process after the first pass in which neither
// step finds anything, and logs admin_override_cleanup_complete once. The
// NOT VALID CHECK keeps a new bit-62 row from appearing.
//
// A pass runs only while it holds a session advisory lock on a dedicated
// connection, so one instance cleans at a time. Correctness does not depend on
// that lock, because each channel's transaction re-reads its rows under the
// visibility lock. A failed channel is logged with its failure_class and
// retried on the next pass. Nothing is fatal.
//
// Start it only after h is fully wired. To stop it, cancel ctx, then wait for
// it through AwaitAdministratorOverrideCleanupStop before the presence
// executor's Close and before hub.Shutdown: the post-commit effects of a
// cleaned channel deliver through both. Cancelling rolls back a channel that
// has not committed (D-P23).
func StartAdministratorOverrideCleanup(ctx context.Context, h *Handler, interval time.Duration) (wait func()) {
	return StartAdministratorOverrideCleanupAfter(ctx, h, AdministratorOverrideCleanupFirstDelay, interval)
}

// StartAdministratorOverrideCleanupAfter is StartAdministratorOverrideCleanup
// with the first-pass delay as a parameter, so a test need not wait 30 s.
// Production calls StartAdministratorOverrideCleanup.
func StartAdministratorOverrideCleanupAfter(ctx context.Context, h *Handler, firstDelay, interval time.Duration) (wait func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(firstDelay)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			if h.runAdministratorOverrideCleanupPass(ctx) {
				return
			}
			timer.Reset(interval)
		}
	}()
	return func() { <-done }
}

// runAdministratorOverrideCleanupPass runs one pass under the single-flight
// lock: the bit-62 step, then the linked-chat step (cleanLinkedChats). It
// returns true only when neither step found anything to clean.
func (h *Handler) runAdministratorOverrideCleanupPass(ctx context.Context) bool {
	conn, err := h.db.Conn(ctx)
	if err != nil {
		if ctx.Err() == nil {
			h.log.Error("Administrator override cleanup could not reserve its lock connection",
				"failure_class", failureClassAdminOverrideCleanupLock, "error", err)
		}
		return false
	}
	defer func() {
		// After releaseAdministratorOverrideCleanupLock discards a connection,
		// Close reports sql.ErrConnDone. That is the expected result of the
		// discard, already logged there, not a close failure.
		if err := conn.Close(); err != nil && !errors.Is(err, sql.ErrConnDone) {
			h.log.Warn("Administrator override cleanup lock connection close failed", "error", err)
		}
	}()
	key := administratorOverrideCleanupAdvisoryKey()
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&acquired); err != nil {
		if ctx.Err() == nil {
			h.log.Error("Administrator override cleanup lock failed",
				"failure_class", failureClassAdminOverrideCleanupLock, "error", err)
		}
		return false
	}
	if !acquired {
		h.log.Info("Administrator override cleanup is running on another instance; retrying on the next pass")
		return false
	}
	// Runs before the deferred conn.Close above (defers run last-in, first-out).
	defer h.releaseAdministratorOverrideCleanupLock(ctx, conn, key)

	h.logAdministratorOverrideViewBitDrift(ctx)
	found, cleaned, failed, err := h.cleanAdministratorOverrideChannels(ctx)
	if err != nil {
		if ctx.Err() == nil {
			h.log.Error("Administrator override cleanup discovery failed",
				"failure_class", failureClassAdminOverrideCleanupDiscovery, "error", err)
		}
		return false
	}
	// The linked-chat step runs second, under the same lock (#467 §6.10).
	chatsFound, chatsCleaned, chatsFailed, err := h.cleanLinkedChats(ctx)
	if err != nil {
		if ctx.Err() == nil {
			h.log.Error("Administrator override cleanup discovery failed",
				"failure_class", failureClassAdminOverrideCleanupDiscovery, "step", linkedChatCleanupStep, "error", err)
		}
		return false
	}
	if found == 0 && chatsFound == 0 {
		h.log.Info("admin_override_cleanup_complete")
		return true
	}
	h.log.Info("Administrator override cleanup pass finished",
		"channels_found", found, "channels_cleaned", cleaned, "channels_failed", failed,
		"linked_chats_found", chatsFound, "linked_chats_cleaned", chatsCleaned, "linked_chats_failed", chatsFailed)
	return false
}

// viewBitDriftQuery finds channels whose override rows hold a deny of the
// other type's view bit without their own type's (Phase 4 M8): deny 9 without
// deny 10 on a non-voice channel, deny 10 without deny 9 on a voice channel.
// An old process that changed a channel's type during the blue-green overlap,
// or while 000209 ran, leaves that shape, and the channel is then visible to
// the members the deny hid. It reads the pool with no lock. $1 is
// PermViewVoiceChannels (bit 9) and $2 is PermViewTextChannels (bit 10), passed
// by viewBitDriftChannels so the query cannot drift from the constants.
const viewBitDriftQuery = `
	SELECT o.channel_id FROM channel_permission_overrides o JOIN channels c ON c.id = o.channel_id
	WHERE (c.type <> 'voice' AND (o.deny & $1::bigint) <> 0 AND (o.deny & $2::bigint) = 0)
	   OR (c.type = 'voice' AND (o.deny & $2::bigint) <> 0 AND (o.deny & $1::bigint) = 0)
	GROUP BY o.channel_id ORDER BY o.channel_id LIMIT 100`

// logAdministratorOverrideViewBitDrift runs viewBitDriftQuery at the start of
// a pass, under the single-flight lock and before discovery, and logs its
// matches as one ERROR line with failure_class
// admin_override_cleanup_view_bit_drift (Phase 4 M8). It repairs nothing: a
// repair would be a VIEW removal by the system actor on a heuristic, and would
// also hide a channel an old binary deliberately gave an inert deny of the
// other type's view bit. Drift never blocks the pass or its completion. A
// query error logs admin_override_cleanup_discovery and the pass continues.
// The runner stops after its first zero-row pass, which can come while the
// overlap is still running, so the runbook query stays authoritative.
func (h *Handler) logAdministratorOverrideViewBitDrift(ctx context.Context) {
	channelIDs, err := h.viewBitDriftChannels(ctx)
	if err != nil {
		if ctx.Err() == nil {
			h.log.Error("Administrator override cleanup view-bit drift check failed",
				"failure_class", failureClassAdminOverrideCleanupDiscovery, "error", err)
		}
		return
	}
	if len(channelIDs) == 0 {
		return
	}
	h.log.Error("Channel overrides deny only the other type's view bit; review them with the runbook query",
		"failure_class", failureClassAdminOverrideCleanupViewBitDrift,
		"count", len(channelIDs), "channel_ids", channelIDs)
}

// viewBitDriftChannels reads viewBitDriftQuery.
func (h *Handler) viewBitDriftChannels(ctx context.Context) ([]string, error) {
	rows, err := h.db.QueryContext(ctx, viewBitDriftQuery,
		int64(PermViewVoiceChannels), int64(PermViewTextChannels))
	if err != nil {
		return nil, fmt.Errorf("query view-bit drift: %w", err)
	}
	var channelIDs []string
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return nil, fmt.Errorf("scan view-bit drift channel: %w", errors.Join(err, rows.Close()))
		}
		channelIDs = append(channelIDs, channelID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate view-bit drift channels: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close view-bit drift channels: %w", err)
	}
	return channelIDs, nil
}

// releaseAdministratorOverrideCleanupLock unlocks the runner's session
// advisory lock on conn. The pass context can be cancelled by now, so the
// unlock runs on its own bounded context. When the unlock fails or reports
// that the lock was not held, the connection may still hold the session lock,
// so it is discarded rather than returned to the pool: a pooled connection
// holding it would make every later pass report another instance until the
// pool recycled that connection.
func (h *Handler) releaseAdministratorOverrideCleanupLock(ctx context.Context, conn *sql.Conn, key int64) {
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), administratorOverrideCleanupUnlockBudget)
	defer cancel()
	var released bool
	err := conn.QueryRowContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, key).Scan(&released)
	if err == nil && released {
		return
	}
	h.log.Warn("Administrator override cleanup unlock failed; discarding its connection",
		"released", released, "error", err)
	// Returning driver.ErrBadConn from Raw marks the connection bad, so the
	// deferred conn.Close closes it instead of returning it to the pool.
	if rawErr := conn.Raw(func(any) error { return driver.ErrBadConn }); !errors.Is(rawErr, driver.ErrBadConn) {
		h.log.Warn("Administrator override cleanup could not discard its lock connection", "error", rawErr)
	}
}

// cleanAdministratorOverrideChannels pages through discovery in batches of
// administratorOverrideCleanupBatch and cleans each channel in turn. It
// returns how many channels discovery found, how many were cleaned and how
// many failed. errNothingToClean is a success that cleaned nothing: the
// channel had no row left by the time its transaction read it.
//
// Shutdown cancels ctx (D-P23). A channel that has not committed then rolls
// back and returns errAdministratorOverrideCleanupStopped, and the pass
// returns ctx's error, so a cancelled pass logs no outcome and never counts as
// a pass that found nothing. A channel that has committed finishes its
// detached completion and audit rows (see cleanChannelAdministratorOverrides),
// and the closer waits for that at most AdministratorOverrideCleanupStopWait.
func (h *Handler) cleanAdministratorOverrideChannels(ctx context.Context) (found, cleaned, failed int, err error) {
	var cursor administratorOverrideChannel
	for {
		batch, err := h.discoverAdministratorOverrideChannels(ctx, cursor)
		if err != nil {
			return found, cleaned, failed, err
		}
		found += len(batch)
		for _, ch := range batch {
			if err := ctx.Err(); err != nil {
				// Shutdown: the caller logs nothing for a cancelled pass.
				return found, cleaned, failed, err
			}
			switch err := h.cleanChannelAdministratorOverrides(ctx, ch.serverID, ch.channelID); {
			case err == nil:
				cleaned++
			case errors.Is(err, errNothingToClean):
			case errors.Is(err, errAdministratorOverrideCleanupStopped):
				// Shutdown: neither cleaned nor failed, and nothing logged.
				return found, cleaned, failed, ctx.Err()
			default:
				// cleanChannelAdministratorOverrides logged it with its
				// failure_class. The next pass retries the channel.
				failed++
			}
		}
		if err := ctx.Err(); err != nil {
			// Shutdown after the batch's last channel: still a cancelled pass.
			return found, cleaned, failed, err
		}
		if len(batch) < administratorOverrideCleanupBatch {
			return found, cleaned, failed, nil
		}
		cursor = batch[len(batch)-1]
	}
}

// discoverAdministratorOverrideChannels reads one discovery batch after cursor.
func (h *Handler) discoverAdministratorOverrideChannels(ctx context.Context, cursor administratorOverrideChannel) ([]administratorOverrideChannel, error) {
	rows, err := h.db.QueryContext(ctx, discoverAdministratorOverrideChannelsQuery,
		cursor.serverID, cursor.channelID, int64(PermAdministrator), administratorOverrideCleanupBatch)
	if err != nil {
		return nil, fmt.Errorf("discover administrator override channels: %w", err)
	}
	var batch []administratorOverrideChannel
	for rows.Next() {
		var ch administratorOverrideChannel
		if err := rows.Scan(&ch.serverID, &ch.channelID); err != nil {
			return nil, fmt.Errorf("scan administrator override channel: %w", errors.Join(err, rows.Close()))
		}
		batch = append(batch, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate administrator override channels: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close administrator override channels: %w", err)
	}
	return batch, nil
}
