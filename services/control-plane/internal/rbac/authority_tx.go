package rbac

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// errAmbiguousAuthorityCommit marks the only failure class where the authority
// write may have committed. Callers must not report success or execute the
// captured presence plan, but must run their bounded fail-closed recovery.
var errAmbiguousAuthorityCommit = errors.New("ambiguous authority commit")

const authorityLifecyclePrincipalPrefix = "lifecycle-principal:"

// authorityLifecyclePrincipal marks a user whose Server Voice lifecycle
// advisory lock must precede the ordinary user/FK lock set. It is deliberately
// private to the coordinator package; callers cannot accidentally reorder
// lifecycle locking through an arbitrary callback.
func authorityLifecyclePrincipal(userID string) string {
	return authorityLifecyclePrincipalPrefix + userID
}

// IsAmbiguousAuthorityCommit identifies the acknowledgement-lost failure
// class. Callers must apply only idempotent fail-closed post-commit effects.
func IsAmbiguousAuthorityCommit(err error) bool {
	return errors.Is(err, errAmbiguousAuthorityCommit)
}

// ServerVisibilityCaptureAdvisoryKey derives the per-server PostgreSQL advisory
// key that totally orders concurrent RBAC/SBAC visibility mutations on one
// server (#2445).
//
// The domain string is load-bearing: it keeps this key disjoint from the
// voice-lifecycle and settings-cleanup advisory key spaces, so no new lock edge
// exists against those transaction families. The lock is always the
// transaction's FIRST statement and the only advisory key these transactions
// take, so no deadlock cycle is constructible.
//
// A per-CHANNEL key was considered and rejected: it cannot order a
// server-scoped role edit against a channel-scoped override edit, which is the
// exact race the determinism acceptance criterion names.
func ServerVisibilityCaptureAdvisoryKey(serverID string) (int64, error) {
	parsed, err := uuid.Parse(serverID)
	if err != nil {
		return 0, fmt.Errorf("invalid visibility capture lock server: %w", err)
	}
	if parsed == uuid.Nil {
		return 0, errors.New("invalid visibility capture lock server")
	}
	digest := sha256.Sum256([]byte("rbac_visibility_capture\x00" + parsed.String()))
	// PostgreSQL advisory locks accept signed int64 keys; preserve all digest bits.
	return int64(binary.BigEndian.Uint64(digest[:8])), nil //nolint:gosec // bit-preserving conversion into the signed advisory key space
}

// LockServerVisibilityCapture takes the per-server advisory transaction lock.
// It MUST be the transaction's first statement: capture and the authority write
// then commit atomically under it, so the captured set is the exact pre-write
// authorized audience.
//
// Exported because internal/voice's temporary-SBAC revoke takes the same lock
// on the same domain; a second derivation would silently diverge.
func LockServerVisibilityCapture(ctx context.Context, tx *sql.Tx, serverID string) error {
	if tx == nil {
		return errors.New("visibility capture transaction unavailable")
	}
	lockKey, err := ServerVisibilityCaptureAdvisoryKey(serverID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return fmt.Errorf("lock server visibility capture: %w", err)
	}
	return nil
}

// LockServerVisibilityCaptureShared takes the per-server advisory transaction
// lock in SHARED mode. It conflicts only with exclusive LockServerVisibilityCapture
// holders, so concurrent membership writes do not block each other while still
// serializing against exclusive-lock revokers. Never upgrade to exclusive in
// the same transaction.
func LockServerVisibilityCaptureShared(ctx context.Context, tx *sql.Tx, serverID string) error {
	if tx == nil {
		return errors.New("visibility capture transaction unavailable")
	}
	lockKey, err := ServerVisibilityCaptureAdvisoryKey(serverID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, lockKey); err != nil {
		return fmt.Errorf("lock server visibility capture shared: %w", err)
	}
	return nil
}

// ServerVoiceLifecycleAdvisoryKey derives the Server Voice participant
// lifecycle key. It is defined here because RBAC permanent overrides must
// serialize with temporary voice-grant lifecycle mutations without importing
// internal/voice.
func ServerVoiceLifecycleAdvisoryKey(userID uuid.UUID) (int64, error) {
	if userID == uuid.Nil {
		return 0, errors.New("invalid voice lifecycle lock sender")
	}
	digest := sha256.Sum256([]byte("server_voice\x00" + userID.String()))
	return int64(binary.BigEndian.Uint64(digest[:8])), nil //nolint:gosec // bit-preserving conversion into the signed advisory key space
}

// LockServerVoiceLifecycleTx takes the exact Server Voice lifecycle lock after
// the server visibility lock and before the channel/key lock.
func LockServerVoiceLifecycleTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	if tx == nil {
		return errors.New("server voice lifecycle transaction unavailable")
	}
	lockKey, err := ServerVoiceLifecycleAdvisoryKey(userID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return fmt.Errorf("lock voice lifecycle mutation: %w", err)
	}
	return nil
}

// withAuthorityCapture runs one RBAC authority write atomically with its
// pre-mutation Rich Presence visibility capture. The ordering is EXACT:
//
//	PrepareCapture (pre-tx, outside the lock)
//	  -> BeginTx -> pg_advisory_xact_lock(server)
//	  -> CaptureVisibility -> authority write -> Commit
//	  -> Execute / Abandon
//
// Phase 1 runs BEFORE BeginTx on purpose. pg_advisory_xact_lock is held from
// the moment it executes until COMMIT, so anything between the lock and the
// write runs under the lock regardless of which connection it uses. Keeping
// the O(#senders) candidate resolution in phase 1 is what makes advisory-lock
// hold time O(#affected channels). Do NOT move PrepareCapture inside the
// transaction — the ordering regression tests lock this.
//
// channelIDs nil means "every active voice channel in the server". onlyUserID
// non-nil bounds the phase-2 visibility-filter input to that one affected user.
//
// This is precisely the structure epic #2555 / issue #2635 later wraps: #2635
// adds the per-(channel,user) enforcement-head advance and the SHARED outbox
// INSERT inside this same transaction and converts the post-commit dispatch
// into an outbox row. Do NOT introduce a second outbox, table, stream,
// dispatcher, or consumer family ahead of it.
//
// Failure classification (spec section 8):
//   - PrepareCapture failure -> return BEFORE BeginTx; no transaction is ever
//     opened and the advisory lock is never taken (500, class 1).
//   - BeginTx / advisory lock / CaptureVisibility / write failure -> rollback,
//     error returned, nothing changed, nothing disclosed, retryable (500,
//     class 2).
//   - Commit() error is AMBIGUOUS (it may have committed): the plan is
//     abandoned fail-closed before the error is returned (class 4).
//
// On success the returned plan is dispatched by the caller AFTER its existing
// cache invalidation and recheckVoice* calls, so call-site ordering stays:
// withAuthorityCapture -> cache invalidate -> recheckVoice* -> presenceExecute
// -> revalidate*Subscribers.
func (h *Handler) withAuthorityCapture(
	ctx context.Context,
	serverID string,
	channelIDs []string,
	onlyUserID *string,
	write func(context.Context, *sql.Tx) error,
	principalIDs ...string,
) (plan PresenceRecheckPlan, err error) {
	// PHASE 1 - pre-transaction, outside the advisory lock.
	plan, err = h.preparePresenceCapture(ctx, serverID, channelIDs, onlyUserID)
	if err != nil {
		// The capture fan-out bound is a DETERMINISTIC, configuration-reachable
		// failure, not a transient one: a server whose active voice channel count
		// exceeds presenceCaptureMaxChannels disables UpdateRole, DeleteRole,
		// AssignRole and UnassignRole for as long as that holds — including the
		// two revocations an operator most needs during an incident. Its caller
		// returns the same generic 500 as any other capture failure, which is
		// correct for the CLIENT (design §8 disclosure invariant: an error body
		// must not reveal whether a channel had active senders) but leaves an
		// operator with nothing to diagnose. Classify it here so the two are
		// distinguishable in logs while staying identical on the wire.
		//
		// Deliberately NOT promoted to a distinct status code. The four handlers
		// that can reach the bound resolve their channel set from channels WITH
		// active senders, so a distinct response would disclose aggregate voice
		// occupancy — the exact class of signal this issue exists to contain.
		// Raising or removing the bound is a design decision for #2635, not a
		// response-shape change here.
		if errors.Is(err, ErrPresenceCaptureLimited) {
			h.log.Error("Authority write refused: presence capture fan-out bound exceeded",
				"failure_class", "capture_channel_limit", "error", err)
		}
		return nil, err
	}

	defer h.hub.BeginAudienceRevocation()()

	// READ COMMITTED is pinned so the first post-lock read observes the prior
	// lock holder's committed authority state. Under REPEATABLE READ, the
	// advisory-lock statement would establish a stale snapshot before waiting.
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("begin authority transaction: %w", err)
	}
	// See discardOutcome. Every error return below already returns a nil plan.
	defer func() { err = discardOutcome(tx.Rollback(), "authority transaction", err) }()

	if err := LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		return nil, err
	}
	var lifecyclePrincipalIDs []string
	principalIDs, lifecyclePrincipalIDs = splitAuthorityLifecyclePrincipals(principalIDs)
	if err := lockAuthorityLifecyclePrincipalsTx(ctx, tx, lifecyclePrincipalIDs); err != nil {
		return nil, err
	}
	// #2272 lock contract amendment 7: the shared writer barrier precedes every
	// users lock; the write callback's credepoch.GuardFamilyTx then reuses it.
	if _, err := loginfamily.AcquireWriterBarrierTx(ctx, tx); err != nil {
		return nil, err
	}
	// Users precede domain parents. Authority writes can insert revoked_by and
	// assigned_by FKs, while CaptureVisibility itself deliberately takes no user
	// lock; lock every supplied actor/FK principal in one canonical query first.
	if err := LockAuthorityPrincipalsTx(ctx, tx, principalIDs); err != nil {
		return nil, principalLockError(ctx, tx, serverID, err)
	}
	// This parent fence serializes CreateChannel's server FK lock. It must be
	// taken before the capture's domain reads, after all user/FK principals.
	//
	// Nothing above holds the servers row, so a server deleted after this
	// request was admitted — by DeleteServer, or by the owner's erasure through
	// servers.owner_id's ON DELETE CASCADE — reaches this lock with no row. The
	// actor is not a member of a server that no longer exists: ErrNotMember, the
	// denial every caller already maps (see ownerReadError). ONLY sql.ErrNoRows
	// is reclassified; any other error is a real fault and stays one.
	var lockedServerID string
	err = tx.QueryRowContext(ctx, `SELECT id FROM servers WHERE id = $1 FOR UPDATE`, serverID).Scan(&lockedServerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotMember
	}
	if err != nil {
		return nil, fmt.Errorf("lock authority server parent: %w", err)
	}
	// PHASE 2 - under the advisory and parent fences, before the write.
	if err := h.capturePresenceVisibility(ctx, tx, plan); err != nil {
		return nil, err
	}
	if err := write(ctx, tx); err != nil {
		return nil, err
	}
	commit := h.authorityCommit
	if commit == nil {
		commit = func(commitTx *sql.Tx) error { return commitTx.Commit() }
	}
	if err := commit(tx); err != nil {
		h.presenceAbandon(plan, "ambiguous_commit")
		return nil, fmt.Errorf("%w: %v", errAmbiguousAuthorityCommit, err)
	}
	return plan, nil
}

// GuardActorGoneWithServer reports whether a credepoch.GuardTx failure is the
// acting user's row gone together with the server. An owner's erasure deletes
// both, through servers.owner_id's ON DELETE CASCADE, so an owner acting
// mid-erasure fails the guard's users read before any servers lock can see the
// server is gone; the caller then gives its own vanished-server answer. Only a
// missing row is considered, and only once the server is confirmed absent: a
// missing actor on a server that still exists reports false and stays the
// caller's fault. A failed server read is returned as the error, never folded
// into false, so the cause of the failed authorization read reaches the
// caller's log (#3508).
func GuardActorGoneWithServer(ctx context.Context, tx *sql.Tx, serverID string, guardErr error) (bool, error) {
	if !errors.Is(guardErr, sql.ErrNoRows) {
		return false, nil
	}
	gone, err := serverGoneTx(ctx, tx, serverID)
	if err != nil {
		return false, fmt.Errorf("confirm server after a missing epoch-guard row: %w", err)
	}
	return gone, nil
}

// serverGoneTx reports whether the servers row is absent, read in the caller's
// transaction. An error is the caller's fault to report: it confirms nothing.
func serverGoneTx(ctx context.Context, tx *sql.Tx, serverID string) (bool, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM servers WHERE id = $1)`, serverID,
	).Scan(&exists); err != nil {
		return false, err
	}
	return !exists, nil
}

// discardOutcome folds a deferred Rollback's result into a transaction's
// outcome. A failed discard replaces the work's own outcome, as it does for
// every gated graph mutation (graphpresence.runInTx): the work's error survives
// only as quoted text, so a denial sentinel such as ErrNotMember cannot match,
// and a refusal after an unresolved rollback is reported as the fault it is.
// ErrTxDone is what Rollback returns after any Commit, successful or not, so a
// committed transaction's outcome — including an ambiguous-commit error — is
// never replaced.
func discardOutcome(rbErr error, what string, err error) error {
	if rbErr == nil || errors.Is(rbErr, sql.ErrTxDone) {
		return err
	}
	if err != nil {
		return fmt.Errorf("discard %s after %q: %w", what, err.Error(), rbErr)
	}
	return fmt.Errorf("discard %s: %w", what, rbErr)
}

// errAuthorityPrincipalGone is LockAuthorityPrincipalsTx's answer when a
// principal's users row no longer exists.
var errAuthorityPrincipalGone = errors.New("authority principal no longer exists")

// principalLockError keeps a vanished server's answer when the principal lock
// comes up short. An owner's erasure deletes their users row and, through
// servers.owner_id's ON DELETE CASCADE, the server, so an owner acting
// mid-erasure finds their own row gone at the principal lock, before the parent
// lock below can see the server is. That lock answers ErrNotMember for a missing
// server, so this does too once the server is confirmed gone. A principal
// missing from a server that still exists stays a fault, and so does a failed
// read.
func principalLockError(ctx context.Context, tx *sql.Tx, serverID string, err error) error {
	if !errors.Is(err, errAuthorityPrincipalGone) {
		return err
	}
	var exists bool
	if probeErr := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM servers WHERE id = $1)`, serverID,
	).Scan(&exists); probeErr != nil {
		return fmt.Errorf("check authority server after principal lock: %w", probeErr)
	}
	if !exists {
		return ErrNotMember
	}
	return err
}

func splitAuthorityLifecyclePrincipals(principalIDs []string) ([]string, []string) {
	users := make([]string, 0, len(principalIDs))
	lifecycle := make([]string, 0, 1)
	for _, principalID := range principalIDs {
		if strings.HasPrefix(principalID, authorityLifecyclePrincipalPrefix) {
			lifecycle = append(lifecycle, strings.TrimPrefix(principalID, authorityLifecyclePrincipalPrefix))
			continue
		}
		users = append(users, principalID)
	}
	return users, lifecycle
}

func lockAuthorityLifecyclePrincipalsTx(ctx context.Context, tx *sql.Tx, principalIDs []string) error {
	seen := make(map[string]struct{}, len(principalIDs))
	ids := make([]string, 0, len(principalIDs))
	for _, id := range principalIDs {
		if id == "" {
			continue
		}
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("invalid authority lifecycle principal: %w", err)
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		principalID, err := uuid.Parse(id)
		if err != nil {
			return fmt.Errorf("parse authority lifecycle principal: %w", err)
		}
		if err := LockServerVoiceLifecycleTx(ctx, tx, principalID); err != nil {
			return fmt.Errorf("lock authority lifecycle principal: %w", err)
		}
	}
	return nil
}

// LockAuthorityPrincipalsTx locks every actor or user referenced by an
// authority write before its server/channel parents. The sorted exact set
// prevents a pair of multi-user mutations from taking opposite user locks.
func LockAuthorityPrincipalsTx(ctx context.Context, tx *sql.Tx, principalIDs []string) (returnErr error) {
	seen := make(map[string]struct{}, len(principalIDs))
	ids := make([]string, 0, len(principalIDs))
	for _, id := range principalIDs {
		if id == "" {
			continue
		}
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("invalid authority principal: %w", err)
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	rows, err := tx.QueryContext(ctx, `
		SELECT id FROM users WHERE id = ANY($1::uuid[])
		ORDER BY id FOR NO KEY UPDATE`, pq.Array(ids))
	if err != nil {
		return fmt.Errorf("lock authority principals: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close authority principals: %w", closeErr))
		}
	}()
	count := 0
	for rows.Next() {
		count++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate authority principals: %w", err)
	}
	if count != len(ids) {
		return errAuthorityPrincipalGone
	}
	return nil
}

// RunChannelAuthorityMutation gives channel topology writers the same
// visibility-capture transaction used by RBAC override writers. The supplied
// write must lock and revalidate its exact preflight child set before changing
// it; a set mismatch must abort rather than applying a stale capture.
func (h *Handler) RunChannelAuthorityMutation(
	ctx context.Context,
	serverID string,
	voiceChannelIDs []string,
	write func(context.Context, *sql.Tx) error,
	principalIDs ...string,
) (PresenceRecheckPlan, error) {
	return h.withAuthorityCapture(ctx, serverID, voiceChannelIDs, nil, write, principalIDs...)
}

// ErrChannelAuthorityChannelLimit refuses a server-wide authority mutation
// whose exact affected channel set cannot be locked and reconciled in one
// bounded transaction.
var ErrChannelAuthorityChannelLimit = errors.New("channel authority channel limit exceeded")

// MaxChannelAuthorityChannels is the maximum number of channels a server
// authority mutation may span (aligned with the per-server channel cap).
const MaxChannelAuthorityChannels = 500

const maxChannelAuthorityChannels = MaxChannelAuthorityChannels

// ChannelAuthorityMutation is the confirmed transaction result used by every
// VIEW-capable writer. The IDs are the exact rows locked under the server
// visibility lock; callers must use them for both completion and ambiguity
// recovery rather than re-querying a topology that may have changed.
type ChannelAuthorityMutation struct {
	Plan            PresenceRecheckPlan
	ChannelIDs      []string
	Rotations       []keyrotation.Rotation
	DeniedByChannel map[string][]string
	Noop            bool
}

type channelAuthorityTarget struct {
	all   []string
	voice []string
}

func sameAuthorityChannelTarget(left, right channelAuthorityTarget) bool {
	return sameChannelIDs(left.all, right.all) && sameChannelIDs(left.voice, right.voice)
}

// serverChannelAuthorityTarget lists a bounded, canonical server channel set
// for role mutations. It is deliberately read before capture only; the locked
// transaction re-reads and compares the same set before any DML. Canonical is
// the one channel lock order (#467, D16): the channels that are not chats
// first, then the chats, each by id. It matches serverChannelAuthorityTargetTx
// because the comparison is order-sensitive.
func (h *Handler) serverChannelAuthorityTarget(ctx context.Context, serverID string) (channelAuthorityTarget, error) {
	rows, err := h.db.QueryContext(ctx, `
		SELECT id, type = 'voice' FROM channels
		WHERE server_id = $1
		ORDER BY (linked_voice_channel_id IS NOT NULL), id
		LIMIT $2`, serverID, maxChannelAuthorityChannels+1)
	if err != nil {
		return channelAuthorityTarget{}, fmt.Errorf("list server authority channels: %w", err)
	}
	target := channelAuthorityTarget{all: []string{}, voice: []string{}}
	for rows.Next() {
		var (
			channelID string
			isVoice   bool
		)
		if err := rows.Scan(&channelID, &isVoice); err != nil {
			return channelAuthorityTarget{}, fmt.Errorf("scan server authority channel: %w", errors.Join(err, rows.Close()))
		}
		target.all = append(target.all, channelID)
		if isVoice {
			target.voice = append(target.voice, channelID)
		}
	}
	if err := rows.Err(); err != nil {
		return channelAuthorityTarget{}, fmt.Errorf("iterate server authority channels: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return channelAuthorityTarget{}, fmt.Errorf("close server authority channels: %w", err)
	}
	if len(target.all) > maxChannelAuthorityChannels {
		return channelAuthorityTarget{}, ErrChannelAuthorityChannelLimit
	}
	return target, nil
}

// serverChannelAuthorityTargetTx locks the server channel set in the D16
// order, so the account erasure, which locks a voice channel before its chat,
// cannot close a cycle with it (#467, §6.12).
func serverChannelAuthorityTargetTx(ctx context.Context, tx *sql.Tx, serverID string) (channelAuthorityTarget, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, type = 'voice' FROM channels
		WHERE server_id = $1
		ORDER BY (linked_voice_channel_id IS NOT NULL), id
		LIMIT $2
		FOR UPDATE`, serverID, maxChannelAuthorityChannels+1)
	if err != nil {
		return channelAuthorityTarget{}, fmt.Errorf("lock server authority channels: %w", err)
	}
	target := channelAuthorityTarget{all: []string{}, voice: []string{}}
	for rows.Next() {
		var (
			channelID string
			isVoice   bool
		)
		if err := rows.Scan(&channelID, &isVoice); err != nil {
			return channelAuthorityTarget{}, fmt.Errorf("scan locked server authority channel: %w", errors.Join(err, rows.Close()))
		}
		target.all = append(target.all, channelID)
		if isVoice {
			target.voice = append(target.voice, channelID)
		}
	}
	if err := rows.Err(); err != nil {
		return channelAuthorityTarget{}, fmt.Errorf("iterate locked server authority channels: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return channelAuthorityTarget{}, fmt.Errorf("close locked server authority channels: %w", err)
	}
	if len(target.all) > maxChannelAuthorityChannels {
		return channelAuthorityTarget{}, ErrChannelAuthorityChannelLimit
	}
	return target, nil
}

// LockServerAuthorityChannelsTx locks the complete bounded server channel set
// in canonical order. Multi-consumer revocation writers call it after taking
// the server visibility lock and before their membership/ownership DML, so
// message writers holding channels FOR SHARE serialize with the epoch fence.
func (h *Handler) LockServerAuthorityChannelsTx(ctx context.Context, tx *sql.Tx, serverID string) ([]string, error) {
	target, err := serverChannelAuthorityTargetTx(ctx, tx, serverID)
	if err != nil {
		return nil, err
	}
	return target.all, nil
}

var errChannelAuthoritySetChanged = errors.New("channel authority set changed")
var errChannelAuthorityMutationNoop = errors.New("channel authority mutation noop")

// withServerChannelKeyAuthorityMutation is the bounded coordinator for role
// writes that can change effective VIEW on every channel in a server. It holds
// the visibility lock through channel locking, raw durable-recipient capture,
// caller DML, fresh VIEW filtering, purge, and the one successor epoch per
// channel. The callback performs only the role/member write after the exact
// channel set is locked and before reconciliation.
//
// I-RETRY (#3454): errChannelAuthoritySetChanged is returned only before write
// runs (runServerChannelKeyAuthorityWrite's set comparison). Nothing that runs
// after write starts may return it, because the role gates live inside write:
// a sentinel after the gate would re-run the gate on the retry and ask the
// actor's factor twice. Since every factor is spent on this transaction a
// rollback restores it (A-1), so a breach costs a second verification, not a
// refusal; the forced-retry test pins the single verification.
//
// strips, when not nil, is where write stores the bit-62 rows its role writer
// stripped (stripRoleAdministratorOnServerTx). Each stripped channel and its
// linked chat are fenced for every user, not only onlyCandidateUserID
// (fenceAdministratorStrips).
func (h *Handler) withServerChannelKeyAuthorityMutation(
	ctx context.Context,
	serverID, actorID, tokenEpoch string,
	onlyCandidateUserID *string,
	strips *[]administratorOverrideStrip,
	write func(context.Context, *sql.Tx) error,
) (ChannelAuthorityMutation, error) {
	for attempt := 0; attempt < 2; attempt++ {
		preflight, err := h.serverChannelAuthorityTarget(ctx, serverID)
		if err != nil {
			return ChannelAuthorityMutation{}, err
		}
		if h.channelKeyAuthorityPreflight != nil {
			h.channelKeyAuthorityPreflight()
		}
		result := ChannelAuthorityMutation{ChannelIDs: preflight.all}
		principalIDs := []string{actorID}
		if onlyCandidateUserID != nil {
			principalIDs = append(principalIDs, *onlyCandidateUserID)
		}
		plan, err := h.withAuthorityCapture(ctx, serverID, preflight.voice, nil,
			func(ctx context.Context, tx *sql.Tx) error {
				if err := credepoch.GuardFamilyTx(ctx, tx, actorID, tokenEpoch); err != nil {
					return err
				}
				var writeErr error
				result, writeErr = h.runServerChannelKeyAuthorityWrite(
					ctx, tx, serverID, actorID,
					authorityCandidateScope{onlyUserID: onlyCandidateUserID, strips: strips},
					preflight, write,
				)
				return writeErr
			}, principalIDs...,
		)
		result.Plan = plan
		if !errors.Is(err, errChannelAuthoritySetChanged) {
			return result, err
		}
	}
	return ChannelAuthorityMutation{}, errChannelAuthoritySetChanged
}

// authorityCandidateScope is whose key candidates a server-wide authority
// write captures: onlyUserID (nil means every user), widened to every user on
// each channel in strips and its linked chat (fenceAdministratorStrips).
type authorityCandidateScope struct {
	onlyUserID *string
	strips     *[]administratorOverrideStrip
}

func (h *Handler) runServerChannelKeyAuthorityWrite(
	ctx context.Context,
	tx *sql.Tx,
	serverID, actorID string,
	scope authorityCandidateScope,
	preflight channelAuthorityTarget,
	write func(context.Context, *sql.Tx) error,
) (ChannelAuthorityMutation, error) {
	onlyCandidateUserID, strips := scope.onlyUserID, scope.strips
	result := ChannelAuthorityMutation{ChannelIDs: preflight.all}
	locked, err := serverChannelAuthorityTargetTx(ctx, tx, serverID)
	if err != nil {
		return result, err
	}
	if !sameAuthorityChannelTarget(preflight, locked) {
		return result, errChannelAuthoritySetChanged
	}
	result.ChannelIDs = locked.all
	candidates, err := captureAuthorityCandidates(ctx, tx, locked.all, onlyCandidateUserID)
	if err != nil {
		return result, err
	}
	connectedBefore, err := h.CaptureConnectedChannelViewersTx(ctx, tx, serverID, locked.all)
	if err != nil {
		return result, err
	}
	fenceChannelIDs := locked.all
	writeErr := write(ctx, tx)
	if writeErr != nil && !errors.Is(writeErr, errChannelAuthorityMutationNoop) {
		return result, writeErr
	}
	// A stripped voice channel's chat loses view with it (#467), so the strip
	// fence covers the chats too. Every channel row is already locked, so
	// this adds no lock.
	stripFence, err := LockLinkedChatsTx(ctx, tx, serverID, administratorStripChannelIDs(strips))
	if err != nil {
		return result, err
	}
	if writeErr != nil {
		// The role DML changed nothing, but a strip that ran before it did:
		// only the stripped channels and their chats are fenced.
		result.Noop = true
		if fenceChannelIDs = stripFence; len(fenceChannelIDs) == 0 {
			return result, nil
		}
	}
	if candidates, err = fenceAdministratorStrips(ctx, tx, candidates, onlyCandidateUserID, stripFence); err != nil {
		return result, err
	}
	result.Rotations, result.DeniedByChannel, err = h.RevokeDeniedChannelKeyCandidatesTx(
		ctx, tx, serverID, actorID, fenceChannelIDs, candidates,
	)
	if err != nil {
		return result, err
	}
	result.DeniedByChannel, err = h.MergeLostConnectedViewersTx(ctx, tx, serverID, connectedBefore, result.DeniedByChannel)
	return result, err
}

// administratorStripChannelIDs returns the sorted, distinct channel IDs of the
// bit-62 rows a role writer stripped. It returns nil for a nil strips.
func administratorStripChannelIDs(strips *[]administratorOverrideStrip) []string {
	if strips == nil || len(*strips) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(*strips))
	channelIDs := make([]string, 0, len(*strips))
	for _, s := range *strips {
		if _, duplicate := seen[s.channelID]; duplicate {
			continue
		}
		seen[s.channelID] = struct{}{}
		channelIDs = append(channelIDs, s.channelID)
	}
	sort.Strings(channelIDs)
	return channelIDs
}

// fenceAdministratorStrips widens a targeted capture to every user on each
// channel a role writer's bit-62 strip changed (#452 §7.1 "Role writers",
// Phase 8 S1). The strip can remove VIEW from any member whose only VIEW was
// the stripped bit-62 allow, not only from the role's target user, and the
// stripped channel holds no bit-62 row afterwards, so the cleanup runner
// never visits it to purge their key rows. It runs after the role DML in the
// same transaction: neither the strip nor the role DML writes channel_keys or
// pending_key_requests, and every channel row is still locked, so the capture
// sees the rows a pre-DML capture would have seen. A full capture
// (onlyCandidateUserID nil) already holds every user and is returned as is.
// channelIDs is the stripped channels and their linked chats (#467).
func fenceAdministratorStrips(
	ctx context.Context,
	tx *sql.Tx,
	candidates ChannelKeyCandidates,
	onlyCandidateUserID *string,
	channelIDs []string,
) (ChannelKeyCandidates, error) {
	if onlyCandidateUserID == nil || len(channelIDs) == 0 {
		return candidates, nil
	}
	all, err := CaptureChannelKeyCandidatesTx(ctx, tx, channelIDs, maxChannelAuthorityChannels)
	if err != nil {
		return nil, err
	}
	for channelID, userIDs := range all {
		candidates[channelID] = dedupeAuthorityCandidateIDs(append(candidates[channelID], userIDs...))
	}
	return candidates, nil
}

func captureAuthorityCandidates(ctx context.Context, tx *sql.Tx, channelIDs []string, onlyUserID *string) (ChannelKeyCandidates, error) {
	if onlyUserID == nil {
		return CaptureChannelKeyCandidatesTx(ctx, tx, channelIDs, maxChannelAuthorityChannels)
	}
	candidates := make(ChannelKeyCandidates, len(channelIDs))
	if len(channelIDs) == 0 {
		return candidates, nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT channel_id FROM channel_keys
		WHERE user_id = $1 AND channel_id = ANY($2::uuid[])
		UNION
		SELECT channel_id FROM pending_key_requests
		WHERE user_id = $1 AND channel_id = ANY($2::uuid[])`,
		*onlyUserID, pq.Array(channelIDs),
	)
	if err != nil {
		return nil, fmt.Errorf("list targeted durable channel key candidates: %w", err)
	}
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return nil, fmt.Errorf("scan targeted durable channel key candidate: %w", errors.Join(err, rows.Close()))
		}
		candidates[channelID] = []string{*onlyUserID}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate targeted durable channel key candidates: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close targeted durable channel key candidates: %w", err)
	}
	return candidates, nil
}

// FencePostStateLossTx is the tx-local half of the shared VIEW-revocation
// coordinator. Callers hold the server visibility lock and every channel row
// in channelIDs in canonical order, reject any lifecycle-owned temporary row,
// then pass their authority DML as write. The helper captures the bounded
// durable cleanup scope before DML, filters it against the fresh post-write
// VIEW state, purges losses, and always writes one successor epoch per channel.
func (h *Handler) FencePostStateLossTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID, actorID string,
	channelIDs []string,
	write func() error,
) ([]keyrotation.Rotation, map[string][]string, error) {
	return h.fencePostStateLossTx(ctx, tx, serverID, revocationActor{id: actorID}, channelIDs, write)
}

// FencePostStateLossAsSystemTx is FencePostStateLossTx for a background job
// that has no human initiator. The caller contract is the same. The
// revocations it records have revoked_by NULL and reason
// permission_revocation. Its one caller today is the administrator override
// cleanup runner in this package; it stays exported, as the #452 spec asks,
// for background VIEW-loss jobs in other packages (final review Minor 11).
func (h *Handler) FencePostStateLossAsSystemTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	channelIDs []string,
	write func() error,
) ([]keyrotation.Rotation, map[string][]string, error) {
	return h.fencePostStateLossTx(ctx, tx, serverID, revocationActor{system: true}, channelIDs, write)
}

// fencePostStateLossTx is the body of FencePostStateLossTx and
// FencePostStateLossAsSystemTx. It first locks the linked chat of every voice
// channel given and adds it to the fenced set, since a chat's audience is its
// voice channel's (#467, D6). It captures the set's durable key candidates
// before write runs, runs write (the caller's authority DML), then revokes the
// keys of every candidate who lost VIEW through
// revokeDeniedChannelKeyCandidatesTx, attributed to actor, all in tx (I3).
func (h *Handler) fencePostStateLossTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	actor revocationActor,
	channelIDs []string,
	write func() error,
) ([]keyrotation.Rotation, map[string][]string, error) {
	fenceChannelIDs, err := LockLinkedChatsTx(ctx, tx, serverID, channelIDs)
	if err != nil {
		return nil, nil, err
	}
	candidates, err := CaptureChannelKeyCandidatesTx(ctx, tx, fenceChannelIDs, maxChannelAuthorityChannels)
	if err != nil {
		return nil, nil, err
	}
	connectedBefore, err := h.CaptureConnectedChannelViewersTx(ctx, tx, serverID, fenceChannelIDs)
	if err != nil {
		return nil, nil, err
	}
	if err := write(); err != nil {
		return nil, nil, err
	}
	rotations, deniedByChannel, err := h.revokeDeniedChannelKeyCandidatesTx(ctx, tx, serverID, actor, fenceChannelIDs, candidates)
	if err != nil {
		return nil, nil, err
	}
	deniedByChannel, err = h.MergeLostConnectedViewersTx(ctx, tx, serverID, connectedBefore, deniedByChannel)
	if err != nil {
		return nil, nil, err
	}
	return rotations, deniedByChannel, nil
}

// FenceKnownLossTx is the tx-local coordinator for a caller that already
// knows a subject lost channel VIEW (for example member removal). It does not
// enumerate server members: it purges only the named bounded subject and still
// advances one epoch per channel to fence retained local CSKs.
func (h *Handler) FenceKnownLossTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID, actorID, deniedUserID string,
	channelIDs []string,
) ([]keyrotation.Rotation, map[string][]string, error) {
	candidates := make(ChannelKeyCandidates, len(channelIDs))
	for _, channelID := range channelIDs {
		candidates[channelID] = []string{deniedUserID}
	}
	serverID, actorID, err := canonicalRevocationScope(serverID, revocationActor{id: actorID})
	if err != nil {
		return nil, nil, err
	}
	canonicalChannelIDs, canonicalCandidates, err := canonicalChannelKeyCandidates(channelIDs, candidates)
	if err != nil {
		return nil, nil, err
	}
	if len(canonicalChannelIDs) == 0 {
		return []keyrotation.Rotation{}, map[string][]string{}, nil
	}
	canonicalDeniedUserID := canonicalCandidates[canonicalChannelIDs[0]][0]
	member, err := serverMemberTx(ctx, tx, serverID, canonicalDeniedUserID)
	if err != nil {
		return nil, nil, err
	}
	if member {
		return h.revokeDeniedChannelKeyCandidatesTx(
			ctx, tx, serverID, revocationActor{id: actorID}, canonicalChannelIDs, canonicalCandidates,
		)
	}
	return h.fenceDepartedNonMemberTx(ctx, tx, serverID, actorID, canonicalDeniedUserID, canonicalChannelIDs)
}

// serverMemberTx reports whether userID holds a server_members row of
// serverID as tx sees it.
func serverMemberTx(ctx context.Context, tx *sql.Tx, serverID, userID string) (bool, error) {
	var member bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID,
	).Scan(&member); err != nil {
		return false, fmt.Errorf("check departed user membership: %w", err)
	}
	return member, nil
}

// fenceDepartedNonMemberTx is FenceKnownLossTx for a departed user who no
// longer holds a server_members row. The channel visibility filter admits only
// server members (every arm of filterVisibleUserIDsForChannel joins
// server_members), so the user is denied on every channel: the answer is
// decided once for the whole set instead of once per channel. The rotation is
// set-based (keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx) and writes
// the same rows, epochs and purges as the per-channel walk, including the D13
// skip of a chat deleted with its voice channel.
//
// This path skips the per-channel visibility filter, so it passes serverID,
// the canonical server FenceKnownLossTx fences for, to the batch: a channel of
// another server refuses the whole fence (keyrotation.ErrChannelServerMismatch)
// before any write.
func (h *Handler) fenceDepartedNonMemberTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID, actorID, deniedUserID string,
	channelIDs []string,
) ([]keyrotation.Rotation, map[string][]string, error) {
	revocations := make([]keyrotation.BatchRevocation, len(channelIDs))
	for i, channelID := range channelIDs {
		revocations[i] = keyrotation.BatchRevocation{ChannelID: channelID, PurgeUserIDs: []string{deniedUserID}}
	}
	result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(
		ctx, tx, h.resolver.CanDistributeChannelKeyTx, serverID, revocations, "permission_revocation", actorID,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("revoke topology channel key candidates: %w", err)
	}
	deniedByChannel := make(map[string][]string, len(channelIDs))
	for _, channelID := range channelIDs {
		if _, skipped := result.Skipped[channelID]; !skipped {
			deniedByChannel[channelID] = []string{deniedUserID}
		}
	}
	return result.Rotations, deniedByChannel, nil
}

// ChannelKeyCandidates is the bounded durable-recipient set captured after
// the caller locks every affected channel row. It is cleanup scope, not the
// confidentiality boundary: unconditional epoch rotation fences every old CSK
// even if a legacy pending-enrollment writer races this snapshot, and fresh
// VIEW checks fence every successor-key distribution.
type ChannelKeyCandidates map[string][]string

// CaptureChannelKeyCandidatesTx probes each affected channel's indexed durable
// rows in canonical order. The physical-row budget bounds opportunistic
// cleanup only; rotation remains unconditional for every affected channel,
// so an oversized legacy key history cannot turn into a write-refusal DoS.
func CaptureChannelKeyCandidatesTx(
	ctx context.Context,
	tx *sql.Tx,
	channelIDs []string,
	maxCandidates int,
) (ChannelKeyCandidates, error) {
	candidates := make(ChannelKeyCandidates, len(channelIDs))
	if len(channelIDs) == 0 {
		return candidates, nil
	}
	orderedChannelIDs := append([]string(nil), channelIDs...)
	sort.Strings(orderedChannelIDs)
	remaining := maxCandidates
	queries := []string{
		`SELECT user_id FROM channel_keys WHERE channel_id = $1 LIMIT $2`,
		`SELECT user_id FROM pending_key_requests WHERE channel_id = $1 LIMIT $2`,
	}
	for _, channelID := range orderedChannelIDs {
		rawUserIDs := make([]string, 0)
		for _, query := range queries {
			if remaining == 0 {
				break
			}
			userIDs, physicalRows, err := captureChannelKeyCandidateRows(ctx, tx, query, channelID, remaining)
			if err != nil {
				return nil, err
			}
			rawUserIDs = append(rawUserIDs, userIDs...)
			remaining -= physicalRows
		}
		candidates[channelID] = dedupeAuthorityCandidateIDs(rawUserIDs)
	}
	return candidates, nil
}

func captureChannelKeyCandidateRows(ctx context.Context, tx *sql.Tx, query, channelID string, remaining int) ([]string, int, error) {
	rows, err := tx.QueryContext(ctx, query, channelID, remaining)
	if err != nil {
		return nil, 0, fmt.Errorf("list durable channel key candidates: %w", err)
	}
	userIDs := make([]string, 0)
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err != nil {
			return nil, 0, fmt.Errorf("scan durable channel key candidate: %w", errors.Join(err, rows.Close()))
		}
		userIDs = append(userIDs, userID)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate durable channel key candidates: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, 0, fmt.Errorf("close durable channel key candidates: %w", err)
	}
	return userIDs, len(userIDs), nil
}

func dedupeAuthorityCandidateIDs(userIDs []string) []string {
	seen := make(map[string]struct{}, len(userIDs))
	unique := make([]string, 0, len(userIDs))
	for _, userID := range userIDs {
		if _, duplicate := seen[userID]; duplicate {
			continue
		}
		seen[userID] = struct{}{}
		unique = append(unique, userID)
	}
	return unique
}

func canonicalChannelKeyCandidates(channelIDs []string, candidates ChannelKeyCandidates) ([]string, ChannelKeyCandidates, error) {
	canonicalCandidates := make(ChannelKeyCandidates, len(candidates))
	for channelID, userIDs := range candidates {
		canonicalChannelID, err := requestid.Canonical(channelID)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid candidate channel ID: %w", err)
		}
		for _, userID := range userIDs {
			canonicalUserID, err := requestid.Canonical(userID)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid candidate user ID: %w", err)
			}
			canonicalCandidates[canonicalChannelID] = append(canonicalCandidates[canonicalChannelID], canonicalUserID)
		}
		canonicalCandidates[canonicalChannelID] = dedupeAuthorityCandidateIDs(canonicalCandidates[canonicalChannelID])
	}
	canonicalChannelIDs := make([]string, 0, len(channelIDs))
	seenChannels := make(map[string]struct{}, len(channelIDs))
	for _, channelID := range channelIDs {
		canonicalChannelID, err := requestid.Canonical(channelID)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid channel ID: %w", err)
		}
		if _, duplicate := seenChannels[canonicalChannelID]; !duplicate {
			seenChannels[canonicalChannelID] = struct{}{}
			canonicalChannelIDs = append(canonicalChannelIDs, canonicalChannelID)
		}
	}
	return canonicalChannelIDs, canonicalCandidates, nil
}

func deniedChannelKeyCandidates(candidateUserIDs, visibleUserIDs []string) ([]string, error) {
	visible := make(map[uuid.UUID]struct{}, len(visibleUserIDs))
	for _, userID := range visibleUserIDs {
		parsed, err := uuid.Parse(userID)
		if err != nil {
			return nil, fmt.Errorf("invalid visible user ID: %w", err)
		}
		visible[parsed] = struct{}{}
	}
	deniedUserIDs := make([]string, 0, len(candidateUserIDs))
	for _, userID := range candidateUserIDs {
		parsed, err := uuid.Parse(userID)
		if err != nil {
			return nil, fmt.Errorf("invalid candidate user ID: %w", err)
		}
		if _, canView := visible[parsed]; !canView {
			deniedUserIDs = append(deniedUserIDs, userID)
		}
	}
	return deniedUserIDs, nil
}

// RevokeDeniedChannelKeyCandidatesTx rotates every changed synchronized
// channel exactly once, and purges only the bounded durable recipients that
// fail a fresh post-mutation VIEW check.
func (h *Handler) RevokeDeniedChannelKeyCandidatesTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID, actorID string,
	channelIDs []string,
	candidates ChannelKeyCandidates,
) ([]keyrotation.Rotation, map[string][]string, error) {
	return h.revokeDeniedChannelKeyCandidatesTx(
		ctx, tx, serverID, revocationActor{id: actorID}, channelIDs, candidates,
	)
}

// revocationActor attributes a permission-loss key revocation. A user actor
// must be a valid user ID, and it is written to key_revocations.revoked_by.
// The system actor is a background job with no human initiator. It writes
// revoked_by NULL, so its id is ignored.
type revocationActor struct {
	id     string
	system bool
}

// canonicalRevocationScope canonicalizes the server and, for a user actor,
// the actor. canonicalPermissionIDs stays strict and still rejects an empty
// user, so the system actor canonicalizes only the server and returns an
// empty actor ID, which keyrotation inserts as SQL NULL.
func canonicalRevocationScope(serverID string, actor revocationActor) (string, string, error) {
	if !actor.system {
		canonicalServerID, canonicalActorID, _, err := canonicalPermissionIDs(serverID, actor.id, "")
		return canonicalServerID, canonicalActorID, err
	}
	canonicalServerID, err := requestid.Canonical(serverID)
	if err != nil {
		return "", "", fmt.Errorf("invalid server ID: %w", err)
	}
	return canonicalServerID, "", nil
}

// revokeDeniedChannelKeyCandidatesTx is the body of
// RevokeDeniedChannelKeyCandidatesTx and of the fence, for a user or the
// system actor. For each channel it filters the captured key candidates
// against the channel's VIEW as this transaction now sees it, then records one
// key revocation (the successor epoch) and purges the wrapped and pending key
// material of every candidate who lost VIEW, attributed to actor (I3). It
// returns the rotations and, per channel, the users it purged.
//
// A rotation can delete a channel whose initial key distribution can no
// longer finish, and its linked chat with it. A channel an earlier rotation
// in this call deleted is skipped: it has no key left to revoke (#467, D13).
// channelIDs is walked in the order given, never re-sorted, so a caller that
// passes LockLinkedChatsTx's union has each voice channel rotated before its
// chat.
func (h *Handler) revokeDeniedChannelKeyCandidatesTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	actor revocationActor,
	channelIDs []string,
	candidates ChannelKeyCandidates,
) ([]keyrotation.Rotation, map[string][]string, error) {
	serverID, actorID, err := canonicalRevocationScope(serverID, actor)
	if err != nil {
		return nil, nil, err
	}
	canonicalChannelIDs, canonicalCandidates, err := canonicalChannelKeyCandidates(channelIDs, candidates)
	if err != nil {
		return nil, nil, err
	}
	rotations := make([]keyrotation.Rotation, 0, len(canonicalChannelIDs))
	deniedByChannel := make(map[string][]string)
	deleted := make(map[string]struct{})
	for _, channelID := range canonicalChannelIDs {
		if _, gone := deleted[channelID]; gone {
			continue
		}
		candidateUserIDs := canonicalCandidates[channelID]
		visibleUserIDs, err := h.resolver.FilterVisibleUserIDsForChannelTx(
			ctx, tx, serverID, channelID, candidateUserIDs,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("filter durable channel key candidates: %w", err)
		}
		deniedUserIDs, err := deniedChannelKeyCandidates(candidateUserIDs, visibleUserIDs)
		if err != nil {
			return nil, nil, err
		}
		rotation, err := keyrotation.RecordKeyRevocationAndPurgeUsersTx(
			ctx, tx, h.resolver.CanDistributeChannelKeyTx, channelID,
			"permission_revocation", actorID, deniedUserIDs,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("revoke topology channel key candidates: %w", err)
		}
		if rotation != nil {
			rotations = append(rotations, *rotation)
			for _, deletedID := range rotation.DeletedChannelIDs {
				deleted[deletedID] = struct{}{}
			}
		}
		recordDeniedChannelKeyCandidates(deniedByChannel, channelID, deniedUserIDs)
	}
	return rotations, deniedByChannel, nil
}

func recordDeniedChannelKeyCandidates(deniedByChannel map[string][]string, channelID string, deniedUserIDs []string) {
	if len(deniedUserIDs) > 0 {
		deniedByChannel[channelID] = deniedUserIDs
	}
}

// CompleteChannelAuthorityMutationWithRotations publishes only confirmed
// topology commits, after cache, subscription, voice, and presence effects.
func (h *Handler) CompleteChannelAuthorityMutationWithRotations(
	ctx context.Context,
	serverID string,
	channelIDs []string,
	plan PresenceRecheckPlan,
	rotations []keyrotation.Rotation,
	deniedByChannel map[string][]string,
) {
	safeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	h.invalidateSyncedChannelCaches(safeCtx, serverID, channelIDs)
	h.presenceExecute(plan)
	if len(rotations) > 0 {
		rotator := keyrotation.NewContextRotator(
			h.db, h.log, h.resolver.CanDistributeChannelKeyTx,
			websocket.KeyRevocationContextBroadcaster(h.hub),
		)
		for _, rotation := range rotations {
			if err := rotator.BroadcastContext(safeCtx, rotation); err != nil {
				h.log.Error("topology key revocation delivery failed", "failure_class", "key_revocation_delivery")
			}
		}
	}
	if h.hub == nil || len(deniedByChannel) == 0 {
		return
	}
	for channelID, userIDs := range deniedByChannel {
		for _, userID := range userIDs {
			userUUID, err := uuid.Parse(userID)
			if err != nil {
				continue
			}
			if !h.hub.BroadcastToUserContext(safeCtx, userUUID, websocket.OutgoingMessage{
				Type: "channel_access_revoked",
				Data: map[string]interface{}{
					"channel_id": channelID,
					"server_id":  serverID,
					"reason":     "permission_revocation",
				},
			}) {
				h.log.Error("topology channel access revocation delivery failed", "failure_class", "channel_access_revoked_delivery")
			}
		}
	}
}
