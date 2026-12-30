package voice

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/google/uuid"
)

// tempGrantAllow is the EXACT permission bitmask granted to a user moved into a
// voice channel they cannot otherwise see (#487 D1 course-correction — full voice
// participation). It is VIEW + CONNECT + SPEAK only: never SEND_MESSAGES, never any
// management bit. Changing this mask is a security-relevant decision (grant integrity,
// §6.3 of the spec) — do not widen it without review.
const tempGrantAllow = rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermSpeak

// tempGrantReason is the temporary_reason value stamped on a move-granted override.
const tempGrantReason = "move_granted"

// revokeReason is the key_revocations reason used when a temporary grant is cleaned up.
const revokeReason = "temp_access_revoked"

const tempGrantEffectTimeout = 10 * time.Second

func beginAudienceRevocationForTemporaryGrant(hub *websocket.Hub, temporary bool) func() {
	if temporary {
		return hub.BeginAudienceRevocation()
	}
	return func() {
		// No audience fence was opened for a permanent or absent grant.
	}
}

func detachedTempGrantContext(ctx context.Context) (context.Context, context.CancelFunc) {
	detached := context.WithoutCancel(ctx)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(time.Now().Add(tempGrantEffectTimeout)) {
		return context.WithDeadline(detached, deadline)
	}
	return context.WithTimeout(detached, tempGrantEffectTimeout)
}

// detachedTempGrantCompensationContext gives durable post-commit effects and
// fail-closed ambiguous-commit recovery a fresh bounded attempt; a completed
// request deadline must not suppress the authorization convergence work.
func detachedTempGrantCompensationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), tempGrantEffectTimeout)
}

// tempGrantManager owns the grant/revoke convergence logic for temporary SBAC
// overrides (#487 Scope C). It is shared by the voice Handler (REST move grant +
// the moderator-revoke endpoint DELETE /servers/:id/voice/:userId/temp-access,
// RevokeTempAccess) and the NATSSubscriber (voice.left / heartbeat cleanup
// triggers) so the security-critical cleanup runs through ONE code path
// (revokeTemporaryChannelAccess), regardless of which trigger fires.
type tempGrantManager struct {
	db              *sql.DB
	log             *logger.Logger
	hub             *websocket.Hub
	resolver        *rbac.Resolver
	rotator         *keyrotation.Rotator
	nats            *natsclient.Client
	presenceRecheck rbac.PresenceRecheck
	grantCommit     func(*sql.Tx) error
	grantRollback   func(*sql.Tx) error
}

// temporaryGrantAuthorityTx is supplied by REST moderation paths. A grant must
// carry one; revoke cleanup paths have no moderator authority to revalidate
// and pass none.
type temporaryGrantAuthorityTx func(context.Context, *sql.Tx) error

type temporaryGrantAuthorization struct {
	actorID                 string
	credentialEpoch         string
	expectedSourceChannelID string
	guardCredential         bool
	authority               temporaryGrantAuthorityTx
	// afterInsert, when set, runs inside the grant transaction after the
	// override INSERT/UPDATE returns a row and before commit.
	afterInsert func(txCtx context.Context, tx *sql.Tx) error
}

var errTemporaryGrantSourceChanged = errors.New("temporary grant source participant changed")

// errTemporaryGrantAuthorityRequired refuses a grant that carries no authority
// closure. Every grant must be authorized under its own locks.
var errTemporaryGrantAuthorityRequired = errors.New("temporary grant requires an authority check")

// SetPresenceRecheck wires the #2445 Rich Presence capture. Nil leaves the
// revoke path at its pre-#2445 behavior.
func (m *tempGrantManager) SetPresenceRecheck(p rbac.PresenceRecheck) {
	m.presenceRecheck = p
}

// newTempGrantManager constructs the manager. The rotator is built from the same
// db/log/hub so the temp-revoke CSK rotation shares the member-removal core.
func newTempGrantManager(db *sql.DB, log *logger.Logger, hub *websocket.Hub, resolver *rbac.Resolver, nats *natsclient.Client) *tempGrantManager {
	return &tempGrantManager{
		db:       db,
		log:      log,
		hub:      hub,
		resolver: resolver,
		rotator:  keyrotation.NewContextRotator(db, log, resolver.CanDistributeChannelKeyTx, websocket.KeyRevocationContextBroadcaster(hub)),
		nats:     nats,
		grantCommit: func(tx *sql.Tx) error {
			return tx.Commit()
		},
		grantRollback: func(tx *sql.Tx) error {
			return tx.Rollback()
		},
	}
}

// grantTemporaryChannelAccessWithCredential gives a moved user just-enough
// access to participate in a channel they cannot otherwise see (#487 D1). It
// inserts a user-specific channel_permission_overrides row with allow =
// VIEW|CONNECT|SPEAK, deny = 0, is_temporary = true. It shares the
// authority-write lock order with terminal voice cleanup: visibility ->
// lifecycle -> override -> commit -> cache invalidate.
//
// GRANT INTEGRITY (security-critical): it NEVER downgrades or mutates a permanent
// override. If a non-temporary row already exists for (channel, user) the function
// is a no-op — the user already has (or is explicitly governed by) a permanent
// grant and the temp layer must not touch it. The guarded ON CONFLICT is the
// permanent-override check under those locks; an unlocked preflight would reopen
// the terminal-cleanup race this transaction closes.
//
// GRANT AUTHORITY: authorization.authority is mandatory. A grant without one
// is refused with errTemporaryGrantAuthorityRequired before its transaction
// begins, so no caller can write access without an authority decision taken
// under the grant's own locks.
//
// It commits the credential- and authority-fenced grant before its caller
// sends a move signal. The boolean is false only when a permanent override
// made the locked upsert a no-op.
func (m *tempGrantManager) grantTemporaryChannelAccessWithCredential(
	ctx context.Context, serverID, channelID, userID string, authorization temporaryGrantAuthorization,
) (granted bool, returnErr error) {
	if authorization.authority == nil {
		return false, errTemporaryGrantAuthorityRequired
	}
	parsedUserID, err := uuid.Parse(userID)
	if err != nil || parsedUserID == uuid.Nil {
		return false, errors.New("invalid temporary grant user")
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("temp grant begin: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("temp grant rollback: %w", rollbackErr))
		}
	}()
	if err := rbac.LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		return false, fmt.Errorf("temp grant visibility lock: %w", err)
	}
	if err := guardTemporaryGrantAuthorization(ctx, tx, authorization); err != nil {
		return false, err
	}
	if err := LockServerVoiceLifecycleTx(ctx, tx, parsedUserID); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, fmt.Errorf("temp grant lifecycle lock: %w", ctxErr)
		}
		return false, fmt.Errorf("temp grant lifecycle lock: %w", err)
	}
	if err := verifyTemporaryGrantSource(ctx, tx, authorization.expectedSourceChannelID, userID, serverID); err != nil {
		return false, err
	}

	// Insert (or refresh an existing TEMP row). The ON CONFLICT ... WHERE is_temporary
	// predicate makes a permanent row a committed no-op and never overwrites it.
	// A refresh also clears inactive_any_rank, so a temporary row holds exactly
	// tempGrantAllow, 0 and 0 (D-P19, I7).
	if err := rbac.EnsureChannelOverrideCapacityTx(ctx, tx, channelID, "user", userID); err != nil {
		return false, fmt.Errorf("temp grant channel override capacity: %w", err)
	}

	var grantXmin string
	err = tx.QueryRowContext(ctx,
		`INSERT INTO channel_permission_overrides
		   (channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		 VALUES ($1, 'user', $2, $3, 0, true, $4, clock_timestamp())
		 ON CONFLICT (channel_id, target_type, target_id)
		   DO UPDATE SET allow = EXCLUDED.allow, deny = 0, inactive_any_rank = 0, is_temporary = true,
		                 temporary_reason = $4, granted_at = clock_timestamp()
		   WHERE channel_permission_overrides.is_temporary
		 RETURNING xmin::text`,
		channelID, userID, int64(tempGrantAllow), tempGrantReason,
	).Scan(&grantXmin)
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("temp grant permanent no-op commit: %w", err)
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("temp grant insert: %w", err)
	}
	if authorization.afterInsert != nil {
		if err := authorization.afterInsert(ctx, tx); err != nil {
			return false, err
		}
	}
	if err := m.grantCommit(tx); err != nil {
		// A failed COMMIT acknowledgement is ambiguous, but a locally rejected
		// commit can still hold the visibility/lifecycle locks. Release that
		// transaction before reconciliation so the compensator never waits on
		// our own locks. A committed transaction reports ErrTxDone here.
		if rollbackErr := m.grantRollback(tx); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			safeCtx, cancel := detachedTempGrantCompensationContext(ctx)
			m.revalidateTemporaryGrantAuthority(safeCtx, serverID, channelID, userID, nil)
			cancel()
			return false, errors.Join(fmt.Errorf("temp grant commit: %w", err), fmt.Errorf("temp grant rollback before reconcile: %w", rollbackErr))
		}
		reconcileErr := m.reconcileAmbiguousTemporaryGrant(ctx, serverID, channelID, userID, parsedUserID, grantXmin)
		return false, errors.Join(fmt.Errorf("temp grant commit: %w", err), reconcileErr)
	}
	m.revalidateGrantedTemporaryAuthority(ctx, serverID, channelID)
	return true, nil
}

// guardTemporaryGrantAuthorization runs inside the grant transaction, after the
// visibility lock and before the lifecycle lock: the actor's credential guard
// when guardCredential is set, then the authority closure, always.
func guardTemporaryGrantAuthorization(
	ctx context.Context, tx *sql.Tx, authorization temporaryGrantAuthorization,
) error {
	if authorization.guardCredential {
		if err := credepoch.GuardFamilyTx(ctx, tx, authorization.actorID, authorization.credentialEpoch); err != nil {
			return fmt.Errorf("temp grant credential guard: %w", err)
		}
	}
	if authorization.authority == nil {
		return errTemporaryGrantAuthorityRequired
	}
	if err := authorization.authority(ctx, tx); err != nil {
		return fmt.Errorf("temp grant authority guard: %w", err)
	}
	return nil
}

func verifyTemporaryGrantSource(
	ctx context.Context, tx *sql.Tx, expectedSourceChannelID, userID, serverID string,
) error {
	if expectedSourceChannelID == "" {
		return nil
	}
	var sourceStillCurrent bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM voice_participants vp
			JOIN channels source ON source.id = vp.channel_id
			WHERE vp.channel_id = $1 AND vp.user_id = $2 AND source.server_id = $3
			  AND vp.disconnected_at IS NULL
		)`, expectedSourceChannelID, userID, serverID,
	).Scan(&sourceStillCurrent); err != nil {
		return fmt.Errorf("temp grant source participant check: %w", err)
	}
	if !sourceStillCurrent {
		return errTemporaryGrantSourceChanged
	}
	return nil
}

// reconcileAmbiguousTemporaryGrant closes the only unsafe outcome of a failed
// grant COMMIT acknowledgement: PostgreSQL may have committed the grant even
// though the caller will not signal the move. The row-version fence (xmin)
// returned by the locked upsert is an operation fence. Cleanup may touch only
// that exact temporary move grant; a later refresh or permanent override writes
// a new tuple/xmin and remains authoritative. granted_at is audit/grace data,
// not an operation fence.
func (m *tempGrantManager) reconcileAmbiguousTemporaryGrant(
	ctx context.Context,
	serverID, channelID, userID string,
	userUUID uuid.UUID,
	grantXmin string,
) (returnErr error) {
	safeCtx, cancel := detachedTempGrantCompensationContext(ctx)
	defer cancel()

	plan, err := m.prepareTemporaryGrantCapture(safeCtx, serverID, channelID, userID)
	if err != nil {
		m.revalidateTemporaryGrantAuthority(safeCtx, serverID, channelID, userID, nil)
		return fmt.Errorf("reconcile ambiguous temp grant prepare capture: %w", err)
	}
	tx, err := m.db.BeginTx(safeCtx, nil)
	if err != nil {
		m.revalidateTemporaryGrantAuthority(safeCtx, serverID, channelID, userID, plan)
		return fmt.Errorf("reconcile ambiguous temp grant begin: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("reconcile ambiguous temp grant rollback: %w", rollbackErr))
		}
	}()
	if err := rbac.LockServerVisibilityCapture(safeCtx, tx, serverID); err != nil {
		m.revalidateTemporaryGrantAuthority(safeCtx, serverID, channelID, userID, plan)
		return fmt.Errorf("reconcile ambiguous temp grant visibility lock: %w", err)
	}
	if err := LockServerVoiceLifecycleTx(safeCtx, tx, userUUID); err != nil {
		m.revalidateTemporaryGrantAuthority(safeCtx, serverID, channelID, userID, plan)
		return fmt.Errorf("reconcile ambiguous temp grant lifecycle lock: %w", err)
	}
	if err := m.captureTemporaryGrantVisibility(safeCtx, tx, plan); err != nil {
		m.revalidateTemporaryGrantAuthority(safeCtx, serverID, channelID, userID, plan)
		return err
	}

	rotations, removed, err := m.deleteTemporaryGrantFenceAlreadyLocked(
		safeCtx, tx, channelID, userID, grantXmin,
	)
	if err != nil {
		m.revalidateTemporaryGrantAuthority(safeCtx, serverID, channelID, userID, plan)
		return err
	}
	if err := tx.Commit(); err != nil {
		if removed {
			m.completeAmbiguousTemporaryGrantRevocation(safeCtx, serverID, channelID, userID, plan)
		} else {
			m.revalidateAmbiguousTemporaryGrantSuccessor(safeCtx, serverID, channelID, plan)
		}
		return fmt.Errorf("reconcile ambiguous temp grant commit: %w", err)
	}
	if !removed {
		m.revalidateAmbiguousTemporaryGrantSuccessor(safeCtx, serverID, channelID, plan)
		return nil
	}
	m.completeTemporaryGrantRevocation(safeCtx, serverID, channelID, userID, plan, rotations)
	return nil
}

// revalidateAmbiguousTemporaryGrantSuccessor abandons a capture derived from an
// old xmin without evicting the holder. An exact-fence miss proves that this
// operation cannot revoke the current row: it may be a newer retry or a
// permanent replacement, both of which remain authoritative.
func (m *tempGrantManager) revalidateAmbiguousTemporaryGrantSuccessor(
	ctx context.Context, serverID, channelID string, plan rbac.PresenceRecheckPlan,
) {
	m.presenceAbandon(plan, "ambiguous_commit")
	m.revalidateGrantedTemporaryAuthority(ctx, serverID, channelID)
}

// revalidateGrantedTemporaryAuthority drops stale reads after a confirmed grant.
// The grant is durable, so cache delivery failure is logged but must not turn a
// successful move into an unsignaled error response.
func (m *tempGrantManager) revalidateGrantedTemporaryAuthority(ctx context.Context, serverID, channelID string) {
	safeCtx, cancel := detachedTempGrantCompensationContext(ctx)
	defer cancel()
	if err := m.resolver.PublishPermissionInputChange(safeCtx, rbac.ServerPermissionChange(serverID)); err != nil {
		m.log.Error("temp grant cache invalidate", "error", err, "channel_id", channelID, "server_id", serverID)
	}
	if m.hub == nil {
		return
	}
	serverUUID, serverErr := uuid.Parse(serverID)
	channelUUID, channelErr := uuid.Parse(channelID)
	if serverErr == nil && channelErr == nil {
		m.hub.RevalidateChannelSubscriptions(serverUUID, channelUUID)
	}
}

// revalidateTemporaryGrantAuthority discards stale reads and disconnects the
// target when ambiguous-grant compensation cannot establish a durable outcome.
func (m *tempGrantManager) revalidateTemporaryGrantAuthority(ctx context.Context, serverID, channelID, userID string, plan rbac.PresenceRecheckPlan) {
	m.presenceAbandon(plan, "ambiguous_commit")
	if err := m.resolver.PublishPermissionInputChange(ctx, rbac.UserPermissionChange(serverID, userID)); err != nil {
		m.log.Error("temp grant ambiguous cache invalidate", "error", err, "channel_id", channelID, "server_id", serverID)
	}
	m.publishForceDisconnect(channelID, userID)
	if m.hub == nil {
		return
	}
	serverUUID, serverErr := uuid.Parse(serverID)
	channelUUID, channelErr := uuid.Parse(channelID)
	if serverErr == nil && channelErr == nil {
		m.hub.RevalidateChannelSubscriptionsOnly(serverUUID, channelUUID)
	}
}

// revokeTemporaryChannelAccess is the SINGLE convergence point for temp-grant
// cleanup (#487 P1). Every trigger (graceful leave, heartbeat stale-removal,
// moderator revoke, nightly sweep) calls this.
//
// SECURITY-CRITICAL (E2EE integrity, §6.2/§6.3): it deletes ONLY is_temporary=true
// user overrides. A permanent override for the same (channel, user) is untouched,
// and in that case the entire function is a NO-OP — no channel_keys/pending purge,
// no CSK rotation, no force-disconnect, no purge broadcast. The is_temporary guard
// on the DELETE is the integrity-critical line: it must never remove a permanent
// grant. When a real temp grant IS removed, the CSK is rotated so the departed user
// cannot decrypt post-visit traffic (exactly as member-removal does).
//
// actorID is the actor attributed to the key_revocations row ("system" for
// presence/sweep triggers, the moderator's user_id for an explicit revoke).
func (m *tempGrantManager) revokeTemporaryChannelAccess(ctx context.Context, serverID, channelID, userID, actorID string) (bool, error) {
	return m.revokeTemporaryChannelAccessWithCredential(ctx, serverID, channelID, userID, temporaryGrantAuthorization{actorID: actorID})
}

func (m *tempGrantManager) revokeTemporaryChannelAccessWithCredential(ctx context.Context, serverID, channelID, userID string, authorization temporaryGrantAuthorization) (bool, error) {
	removed, _, err := m.revokeTemporaryChannelAccessWithSoftCleanup(ctx, serverID, channelID, userID, authorization)
	return removed, err
}

func (m *tempGrantManager) revokeTemporaryChannelAccessWithSoftCleanup(
	ctx context.Context,
	serverID, channelID, userID string,
	authorization temporaryGrantAuthorization,
) (bool, uuid.UUID, error) {
	plan, rotations, removed, softTerminalOpID, err := m.deleteTemporaryGrantWithCaptureSoftCleanup(ctx, serverID, channelID, userID, authorization)
	if err != nil {
		return false, uuid.Nil, err
	}
	if !removed {
		// No temporary grant → permanent grant or none at all; do nothing.
		// Total no-op: no capture is dispatched, no viewer is disconnected.
		return false, uuid.Nil, nil
	}
	m.completeTemporaryGrantRevocation(ctx, serverID, channelID, userID, plan, rotations)
	return true, softTerminalOpID, nil
}

func (m *tempGrantManager) prepareOrphanTemporaryGrantCapture(
	ctx context.Context,
	serverID, channelID, userID string,
) (bool, rbac.PresenceRecheckPlan, error) {
	preflightTemporary, err := m.hasTemporaryGrant(ctx, channelID, userID)
	if err != nil {
		return false, nil, fmt.Errorf("preflight orphan temporary grant: %w", err)
	}
	if !preflightTemporary {
		return false, nil, nil
	}
	plan, err := m.prepareTemporaryGrantCapture(ctx, serverID, channelID, userID)
	if err != nil {
		return false, nil, err
	}
	return true, plan, nil
}

// revokeOrphanedTemporaryChannelAccess closes the sweep selection-to-revoke
// window. It rechecks both the missing participant and past-grace predicates
// under the visibility and exact lifecycle locks before taking the channel lock
// through deleteTemporaryGrantAlreadyLocked.
func (m *tempGrantManager) revokeOrphanedTemporaryChannelAccess(
	ctx context.Context,
	serverID, channelID, userID string,
) (removed bool, returnErr error) {
	parsedUserID, err := uuid.Parse(userID)
	if err != nil || parsedUserID == uuid.Nil {
		return false, errors.New("invalid orphan temporary grant user")
	}
	preflightTemporary, plan, err := m.prepareOrphanTemporaryGrantCapture(ctx, serverID, channelID, userID)
	if err != nil {
		return false, err
	}
	closeAudienceFence := beginAudienceRevocationForTemporaryGrant(m.hub, preflightTemporary)
	defer closeAudienceFence()
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin orphan temporary grant cleanup: %w", err)
	}
	defer func() {
		returnErr = joinRollbackErr(returnErr, tx.Rollback(), "rollback orphan temporary grant cleanup")
	}()
	if err := rbac.LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		return false, fmt.Errorf("lock orphan temporary grant visibility: %w", err)
	}
	if err := LockServerVoiceLifecycleTx(ctx, tx, parsedUserID); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, fmt.Errorf("lock orphan temporary grant lifecycle: %w", ctxErr)
		}
		return false, fmt.Errorf("lock orphan temporary grant lifecycle: %w", err)
	}
	eligible, err := orphanTemporaryGrantEligibleTx(ctx, tx, channelID, userID)
	if err != nil {
		return false, err
	}
	if !eligible {
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("commit orphan temporary grant no-op: %w", err)
		}
		return false, nil
	}
	if !preflightTemporary {
		return false, errors.New("orphan temporary grant changed before visibility capture")
	}
	if err := m.captureTemporaryGrantVisibility(ctx, tx, plan); err != nil {
		return false, err
	}
	rotations, removed, err := m.deleteTemporaryGrantAlreadyLocked(ctx, tx, channelID, userID, "")
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		if removed {
			m.completeAmbiguousTemporaryGrantRevocation(ctx, serverID, channelID, userID, plan)
		}
		return false, fmt.Errorf("commit orphan temporary grant cleanup: %w", err)
	}
	closeAudienceFence()
	if removed {
		m.completeTemporaryGrantRevocation(ctx, serverID, channelID, userID, plan, rotations)
	}
	return removed, nil
}

func orphanTemporaryGrantEligibleTx(ctx context.Context, tx *sql.Tx, channelID, userID string) (bool, error) {
	var pastGrace bool
	err := tx.QueryRowContext(ctx, `
		SELECT granted_at IS NULL OR granted_at < clock_timestamp() - INTERVAL '60 seconds'
		FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
		  AND is_temporary = true AND temporary_reason = $3
		FOR UPDATE
	`, channelID, userID, tempGrantReason).Scan(&pastGrace)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock orphan temporary grant: %w", err)
	}
	if !pastGrace {
		return false, nil
	}
	var participantExists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM voice_participants
			WHERE channel_id = $1 AND user_id = $2
			  AND (disconnected_at IS NULL OR disconnect_expires_at > clock_timestamp())
		)`,
		channelID, userID,
	).Scan(&participantExists); err != nil {
		return false, fmt.Errorf("recheck orphan temporary grant participant: %w", err)
	}
	return !participantExists, nil
}

// completeAmbiguousTemporaryGrantRevocation runs only idempotent fail-closed
// effects. A commit error has an unknown durable outcome, so it must never announce the
// locally computed rotation. A later sweep converges durable state either way.
func (m *tempGrantManager) completeAmbiguousTemporaryGrantRevocation(
	ctx context.Context, serverID, channelID, userID string, plan rbac.PresenceRecheckPlan,
) {
	m.presenceAbandon(plan, "ambiguous_commit")
	safeCtx, cancel := detachedTempGrantCompensationContext(ctx)
	defer cancel()
	if err := m.resolver.PublishPermissionInputChange(safeCtx, rbac.UserPermissionChange(serverID, userID)); err != nil {
		m.log.Error("temp revoke ambiguous cache invalidate", "error", err, "channel_id", channelID, "server_id", serverID)
	}
	if m.hub != nil {
		serverUUID, serverErr := uuid.Parse(serverID)
		channelUUID, channelErr := uuid.Parse(channelID)
		if serverErr == nil && channelErr == nil {
			m.hub.RevalidateChannelSubscriptionsOnly(serverUUID, channelUUID)
		}
	}
	m.revalidateLinkedChatSubscriptions(safeCtx, serverID, channelID)
	m.publishForceDisconnect(channelID, userID)
}

// revalidateLinkedChatSubscriptions revalidates the WebSocket subscribers of
// channelID's linked chat, found on the pool. After an ambiguous commit the
// chat's key may have been revoked, and its subscriptions are keyed by the
// chat's own ID (#467, §6.11). A failed lookup is logged and never blocks the
// other fail-closed effects.
func (m *tempGrantManager) revalidateLinkedChatSubscriptions(ctx context.Context, serverID, channelID string) {
	if m.hub == nil || m.db == nil {
		return
	}
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		return
	}
	chatIDs, err := rbac.LinkedChatIDs(ctx, m.db, serverID, []string{channelID})
	if err != nil {
		m.log.Error("temp revoke ambiguous linked chat lookup", "error", err, "failure_class", "linked_chat_lookup", "channel_id", channelID, "server_id", serverID)
		return
	}
	for _, linkedID := range chatIDs {
		if channelUUID, parseErr := uuid.Parse(linkedID); parseErr == nil {
			m.hub.RevalidateChannelSubscriptionsOnly(serverUUID, channelUUID)
		}
	}
}

// revalidateSubscriptions revalidates the WebSocket subscribers of each
// channel. A channel ID that does not parse is skipped.
func (m *tempGrantManager) revalidateSubscriptions(serverUUID uuid.UUID, channelIDs []string) {
	for _, channelID := range channelIDs {
		if channelUUID, err := uuid.Parse(channelID); err == nil {
			m.hub.RevalidateChannelSubscriptions(serverUUID, channelUUID)
		}
	}
}

// completeTemporaryGrantRevocation performs only post-commit effects for a
// temporary-grant deletion. The durable override/key changes are already
// committed by deleteTemporaryGrantAlreadyLocked before this runs. rotations
// holds the voice channel's rotation, then its linked chat's when the user
// lost the chat too (#467, L8); the chat gets the same subscriber, key and
// directed effects as the voice channel.
func (m *tempGrantManager) completeTemporaryGrantRevocation(
	ctx context.Context,
	serverID, channelID, userID string,
	plan rbac.PresenceRecheckPlan,
	rotations []keyrotation.Rotation,
) {
	m.presenceExecute(plan)
	safeCtx, cancel := detachedTempGrantContext(ctx)
	defer cancel()

	if err := m.resolver.PublishPermissionInputChange(safeCtx, rbac.UserPermissionChange(serverID, userID)); err != nil {
		m.log.Error("temp revoke: cache invalidate", "error", err, "channel_id", channelID, "server_id", serverID)
	}
	revokedChannelIDs := temporaryGrantRevokedChannelIDs(channelID, rotations)
	if m.hub != nil {
		if serverUUID, serverErr := uuid.Parse(serverID); serverErr == nil {
			m.revalidateSubscriptions(serverUUID, revokedChannelIDs)
		}
	}

	// P2: the committed CSK rotation is best-effort to deliver; the durable
	// revocation record and key-material purge already committed atomically.
	for _, rotation := range rotations {
		if err := m.rotator.BroadcastContext(safeCtx, rotation); err != nil {
			m.log.Error("temp revoke key revocation delivery failed", "failure_class", "key_revocation_delivery")
		}
	}

	// P3: force-disconnect the live peer (revoking VIEW/CONNECT does not eject a
	// connected peer).
	m.publishForceDisconnect(channelID, userID)

	// P4: directed WS to the affected user so the client purges the channel from its
	// sidebar/state and invalidates its cached channel key.
	m.notifyChannelAccessRevoked(safeCtx, serverID, userID, revokedChannelIDs)
}

// notifyChannelAccessRevoked sends userID one channel_access_revoked message
// per channel. Each failed delivery is logged.
func (m *tempGrantManager) notifyChannelAccessRevoked(ctx context.Context, serverID, userID string, channelIDs []string) {
	userUUID, parseErr := uuid.Parse(userID)
	if parseErr != nil {
		m.log.Error("temp revoke: invalid user UUID for directed broadcast", "error", parseErr, "user_id", userID)
		return
	}
	if m.hub == nil {
		return
	}
	for _, channelID := range channelIDs {
		if !m.hub.BroadcastToUserContext(ctx, userUUID, websocket.OutgoingMessage{
			Type: "channel_access_revoked",
			Data: map[string]interface{}{
				"channel_id": channelID,
				"server_id":  serverID,
				"reason":     revokeReason,
			},
		}) {
			m.log.Error("temp revoke directed delivery failed", "failure_class", "channel_access_revoked_delivery")
		}
	}
}

// temporaryGrantRevokedChannelIDs returns channelID, then the channel of every
// other rotation: the linked chat whose key the revocation also took (#467, L8).
func temporaryGrantRevokedChannelIDs(channelID string, rotations []keyrotation.Rotation) []string {
	revoked := make([]string, 0, len(rotations)+1)
	revoked = append(revoked, channelID)
	for _, rotation := range rotations {
		if rotation.ChannelID != channelID {
			revoked = append(revoked, rotation.ChannelID)
		}
	}
	return revoked
}

// deleteTemporaryGrantWithCapture runs the is_temporary DELETE atomically with
// the pre-mutation Server Voice visibility capture, under the per-server
// advisory lock, so the captured set is the exact pre-write authorized audience
// (#2445). Phase 1 runs before BeginTx; phase 2 runs under the lock. When the
// target holds a soft-disconnected voice_participants row (no live SFU socket),
// it also removes that row and records the durable activepresence/outbox
// obligations in the same transaction under the canonical composite lock order.
func (m *tempGrantManager) deleteTemporaryGrantWithCapture(
	ctx context.Context,
	serverID, channelID, userID string, authorization temporaryGrantAuthorization,
) (plan rbac.PresenceRecheckPlan, rotations []keyrotation.Rotation, removed bool, returnErr error) {
	plan, rotations, removed, _, returnErr = m.deleteTemporaryGrantWithCaptureSoftCleanup(
		ctx, serverID, channelID, userID, authorization,
	)
	return plan, rotations, removed, returnErr
}

func parseTemporaryGrantTargetIDs(serverID, channelID, userID string) (uuid.UUID, uuid.UUID, uuid.UUID, error) {
	parsedServerID, err := uuid.Parse(serverID)
	if err != nil || parsedServerID == uuid.Nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, errors.New("invalid temporary grant server")
	}
	parsedChannelID, err := uuid.Parse(channelID)
	if err != nil || parsedChannelID == uuid.Nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, errors.New("invalid temporary grant channel")
	}
	parsedUserID, err := uuid.Parse(userID)
	if err != nil || parsedUserID == uuid.Nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, errors.New("invalid temporary grant user")
	}
	return parsedServerID, parsedChannelID, parsedUserID, nil
}

func runTemporaryGrantAuthorityGuardTx(
	ctx context.Context,
	tx *sql.Tx,
	authorization temporaryGrantAuthorization,
) error {
	if authorization.authority == nil {
		return nil
	}
	if err := authorization.authority(ctx, tx); err != nil {
		return fmt.Errorf("temp revoke authority guard: %w", err)
	}
	return nil
}

func deleteSoftDisconnectedParticipantForTempRevokeTx(
	ctx context.Context,
	tx *sql.Tx,
	userExists bool,
	channelID, userID uuid.UUID,
) (bool, error) {
	if !userExists {
		return false, nil
	}
	var softDisconnectedAt time.Time
	err := tx.QueryRowContext(ctx, `
		DELETE FROM voice_participants
		WHERE channel_id = $1 AND user_id = $2
		  AND disconnected_at IS NOT NULL
		RETURNING disconnected_at
	`, channelID, userID).Scan(&softDisconnectedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("temp revoke delete soft-disconnected participant: %w", err)
	}
	return true, nil
}

func (m *tempGrantManager) deleteTemporaryGrantWithCaptureSoftCleanup(
	ctx context.Context,
	serverID, channelID, userID string, authorization temporaryGrantAuthorization,
) (plan rbac.PresenceRecheckPlan, rotations []keyrotation.Rotation, removed bool, softTerminalOpID uuid.UUID, returnErr error) {
	parsedServerID, parsedChannelID, parsedUserID, err := parseTemporaryGrantTargetIDs(serverID, channelID, userID)
	if err != nil {
		return nil, nil, false, uuid.Nil, err
	}
	plan, err = m.prepareTemporaryGrantCapture(ctx, serverID, channelID, userID)
	if err != nil {
		return nil, nil, false, uuid.Nil, err
	}

	defer m.hub.BeginAudienceRevocation()()

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, uuid.Nil, fmt.Errorf("temp revoke begin: %w", err)
	}
	defer func() {
		returnErr = joinRollbackErr(returnErr, tx.Rollback(), "temp revoke rollback")
	}()

	if err := rbac.LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		return nil, nil, false, uuid.Nil, fmt.Errorf("temp revoke lock: %w", err)
	}
	if err := LockServerVoiceLifecycleTx(ctx, tx, parsedUserID); err != nil {
		return nil, nil, false, uuid.Nil, fmt.Errorf("temp revoke lifecycle lock: %w", firstNonNilErr(ctx.Err(), err))
	}
	// Run credential/authority guards after visibility and lifecycle locks so all
	// server-voice terminal/revoke paths follow one acyclic lock order:
	// LockServerVisibilityCapture -> LockServerVoiceLifecycleTx -> users -> overrides/channels.
	if authorization.guardCredential {
		if err := credepoch.GuardFamilyTx(ctx, tx, authorization.actorID, authorization.credentialEpoch); err != nil {
			return nil, nil, false, uuid.Nil, fmt.Errorf("temp revoke credential guard: %w", err)
		}
	}
	if err := runTemporaryGrantAuthorityGuardTx(ctx, tx, authorization); err != nil {
		return nil, nil, false, uuid.Nil, err
	}
	userExists, err := lockExistingServerVoiceUserTx(ctx, tx, parsedUserID)
	if err != nil {
		return nil, nil, false, uuid.Nil, fmt.Errorf("temp revoke lock target user: %w", err)
	}
	if err := m.captureTemporaryGrantVisibility(ctx, tx, plan); err != nil {
		return nil, nil, false, uuid.Nil, err
	}
	var hasTempGrant int
	lockErr := tx.QueryRowContext(ctx, `
		SELECT 1 FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
		  AND is_temporary = true AND temporary_reason = $3
		FOR UPDATE
	`, channelID, userID, tempGrantReason).Scan(&hasTempGrant)
	if errors.Is(lockErr, sql.ErrNoRows) {
		return plan, nil, false, uuid.Nil, commitTerminalNoOpTx(tx, "temp revoke no-op commit")
	}
	if lockErr != nil {
		return nil, nil, false, uuid.Nil, fmt.Errorf("temp revoke lock override: %w", lockErr)
	}

	softRemoved, err := deleteSoftDisconnectedParticipantForTempRevokeTx(ctx, tx, userExists, parsedChannelID, parsedUserID)
	if err != nil {
		return nil, nil, false, uuid.Nil, err
	}
	rotations, removed, err = m.deleteTemporaryGrantAlreadyLocked(
		ctx, tx, channelID, userID, authorization.actorID,
	)
	if err != nil {
		return nil, nil, false, uuid.Nil, err
	}
	if removed && softRemoved {
		softTerminalOpID, err = captureSoftPresenceServerVoiceObligationsTx(
			ctx, tx,
			staleServerVoiceParticipant{channelID: parsedChannelID, userID: parsedUserID, serverID: parsedServerID},
			time.Now(),
		)
		if err != nil {
			return nil, nil, false, uuid.Nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		if removed {
			m.completeAmbiguousTemporaryGrantRevocation(ctx, serverID, channelID, userID, plan)
		}
		return nil, nil, false, uuid.Nil, fmt.Errorf("temp revoke commit: %w", err)
	}
	return plan, rotations, removed, softTerminalOpID, nil
}

// prepareTemporaryGrantCapture builds the pre-mutation visibility plan outside
// a transaction. Both the standalone moderator/sweeper wrapper and terminal
// voice cleanup use this exact phase-one preparation.
func (m *tempGrantManager) prepareTemporaryGrantCapture(
	ctx context.Context,
	serverID, channelID, userID string,
) (rbac.PresenceRecheckPlan, error) {
	if m.presenceRecheck == nil {
		return nil, nil
	}
	plan, err := m.presenceRecheck.PrepareCapture(ctx, serverID, []string{channelID}, &userID)
	if err != nil {
		return nil, fmt.Errorf("temp revoke prepare capture: %w", err)
	}
	return plan, nil
}

// captureTemporaryGrantVisibility is phase two of the presence capture and
// must run after the visibility advisory lock but before a temporary override
// changes.
func (m *tempGrantManager) captureTemporaryGrantVisibility(
	ctx context.Context,
	tx *sql.Tx,
	plan rbac.PresenceRecheckPlan,
) error {
	if m.presenceRecheck == nil || plan == nil {
		return nil
	}
	if err := m.presenceRecheck.CaptureVisibility(ctx, tx, plan); err != nil {
		return fmt.Errorf("temp revoke capture: %w", err)
	}
	return nil
}

// deleteTemporaryGrantAlreadyLocked performs the durable half of every
// temporary-grant revocation. Callers must already hold the server visibility
// lock and, for terminal voice cleanup, the exact user lifecycle lock. The
// keyrotation record takes the channel lock last, preserving the global order:
// visibility -> lifecycle -> channel -> linked chat. It returns the voice
// channel's rotation first, then the linked chat's, if any (#467, L8).
func (m *tempGrantManager) deleteTemporaryGrantAlreadyLocked(
	ctx context.Context,
	tx *sql.Tx,
	channelID, userID, actorID string,
) ([]keyrotation.Rotation, bool, error) {
	res, err := tx.ExecContext(ctx,
		`DELETE FROM channel_permission_overrides
		 WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
		   AND is_temporary = true AND temporary_reason = $3`,
		channelID, userID, tempGrantReason)
	if err != nil {
		return nil, false, fmt.Errorf("temp revoke delete: %w", err)
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return nil, false, fmt.Errorf("temp revoke rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return nil, false, nil
	}
	rotation, err := m.rotator.RecordKeyRevocationAndPurgeUserTx(
		ctx, tx, channelID, revokeReason, actorID, userID,
	)
	if err != nil {
		return nil, false, fmt.Errorf("temp revoke record key revocation and purge: %w", err)
	}
	rotations, err := m.appendLinkedChatRotationTx(ctx, tx, channelID, actorID, userID, rotation)
	if err != nil {
		return nil, false, fmt.Errorf("temp revoke linked chat key: %w", err)
	}
	return rotations, true, nil
}

// appendLinkedChatRotationTx follows a temporary grant's voice key revocation
// with its linked chat's, when the user no longer sees the chat (#467, L8).
// The voice revocation already holds the voice channel's row, so the chat is
// locked after it (D16, §6.12 rule b). The voice rotation comes first.
func (m *tempGrantManager) appendLinkedChatRotationTx(
	ctx context.Context,
	tx *sql.Tx,
	channelID, actorID, userID string,
	voiceRotation *keyrotation.Rotation,
) ([]keyrotation.Rotation, error) {
	rotations := make([]keyrotation.Rotation, 0, 2)
	if voiceRotation != nil {
		rotations = append(rotations, *voiceRotation)
	}
	chatRotation, err := m.resolver.RevokeLinkedChatKeyIfDeniedTx(ctx, tx, channelID, revokeReason, actorID, userID)
	if err != nil {
		return nil, err
	}
	if chatRotation != nil {
		rotations = append(rotations, *chatRotation)
	}
	return rotations, nil
}

// deleteTemporaryGrantFenceAlreadyLocked is the ambiguous-grant recovery
// variant. It preserves the normal cleanup's durable atomicity while making a
// later refresh or permanent override a strict no-op. Its rotations are in the
// same order as deleteTemporaryGrantAlreadyLocked's.
func (m *tempGrantManager) deleteTemporaryGrantFenceAlreadyLocked(
	ctx context.Context,
	tx *sql.Tx,
	channelID, userID, grantXmin string,
) ([]keyrotation.Rotation, bool, error) {
	res, err := tx.ExecContext(ctx,
		`DELETE FROM channel_permission_overrides
		 WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
		   AND is_temporary = true AND temporary_reason = $3 AND xmin::text = $4`,
		channelID, userID, tempGrantReason, grantXmin,
	)
	if err != nil {
		return nil, false, fmt.Errorf("temp grant fenced revoke delete: %w", err)
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return nil, false, fmt.Errorf("temp grant fenced revoke rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return nil, false, nil
	}
	rotation, err := m.rotator.RecordKeyRevocationAndPurgeUserTx(
		ctx, tx, channelID, revokeReason, "", userID,
	)
	if err != nil {
		return nil, false, fmt.Errorf("temp grant fenced revoke record key revocation and purge: %w", err)
	}
	rotations, err := m.appendLinkedChatRotationTx(ctx, tx, channelID, "", userID, rotation)
	if err != nil {
		return nil, false, fmt.Errorf("temp grant fenced revoke linked chat key: %w", err)
	}
	return rotations, true, nil
}

func (m *tempGrantManager) presenceExecute(plan rbac.PresenceRecheckPlan) {
	if m.presenceRecheck == nil || plan == nil || !plan.HasWork() {
		return
	}
	m.presenceRecheck.Execute(plan)
}

func (m *tempGrantManager) presenceAbandon(plan rbac.PresenceRecheckPlan, cause string) {
	if m.presenceRecheck == nil || plan == nil || !plan.HasWork() {
		return
	}
	m.presenceRecheck.Abandon(plan, cause)
}

// publishForceDisconnect publishes a voice.enforce.disconnect command so the media
// plane closes that peer's transports and removes it from the room (#487 P3).
// Mirrors the voice.enforce.mute plumbing; the payload is {channelId, userId}.
func (m *tempGrantManager) publishForceDisconnect(channelID, userID string) {
	if m.nats == nil {
		return
	}
	if err := m.nats.Publish(natsSubjectEnforceDisconnect, map[string]interface{}{
		"channelId": channelID, "userId": userID,
	}); err != nil {
		m.log.Error("Failed to publish force-disconnect", "error", err,
			"subject", natsSubjectEnforceDisconnect, "channel_id", channelID, "user_id", userID)
	}
}

// hasTemporaryGrant reports whether the user holds a temporary override on the
// channel. Cleanup triggers (voice.left, moderator revoke) use it to skip the
// revoke convergence path for users with no temp grant (the common case).
func (m *tempGrantManager) hasTemporaryGrant(ctx context.Context, channelID, userID string) (bool, error) {
	var exists bool
	err := m.db.QueryRowContext(ctx,
		`SELECT EXISTS(
		   SELECT 1 FROM channel_permission_overrides
		   WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
		     AND is_temporary = true AND temporary_reason = $3
		 )`, channelID, userID, tempGrantReason).Scan(&exists)
	return exists, err
}
