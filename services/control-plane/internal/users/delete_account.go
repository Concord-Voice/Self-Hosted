// services/control-plane/internal/users/delete_account.go

package users

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasureclear"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/google/uuid"
)

// ErrUserNotFound is returned when DeleteAccount targets a user row that no
// longer exists. Callers should map this to HTTP 404; the endpoint remains
// idempotent (retry after a successful delete is harmless) while still
// distinguishing "already gone" from "just deleted" in operational logs.
var ErrUserNotFound = errors.New("user not found")

// ErrErasureCandidateSetDrifted means the private-call audience changed after
// it was gated and before the erasure transaction locked its evidence.
var ErrErasureCandidateSetDrifted = errors.New(
	"account erasure active-call candidate set changed under lock",
)

// ErrErasureOwnedServerSetDrifted reports the canonical protected server set
// the actor must acknowledge before account erasure can proceed.
type ErrErasureOwnedServerSetDrifted struct {
	RequiredOwnedServerIDs []string
}

func (e *ErrErasureOwnedServerSetDrifted) Error() string {
	return "account erasure owned-server confirmation set changed under lock"
}

// AccountErasureRequest is the closed service input for account erasure. The
// handler charges MFA and reserves PasswordAttempt before opening the service
// transaction; this request carries that admitted work to its transaction owner.
type AccountErasureRequest struct {
	Actor           loginfamily.AccessIdentity
	Password        string
	MFACode         string
	PasswordAttempt *stepup.PasswordAttempt
	// MFACharge is the shared budget charge PrepareAccountErasure took, so a
	// busy backup-code check can give it back once the transaction has ended.
	MFACharge               stepup.Charged
	ConfirmedOwnedServerIDs []uuid.UUID
	// testBypassProof is only set by DeleteAccountForTest in a _test.go file,
	// preserving legacy data-cleanup test coverage without a proofless exported
	// production entry point.
	testBypassProof bool
	// job marks the final transaction of a committed erasure job, which the
	// request-time transaction already authorized.
	job bool
}

// EmailErasureConfirmation is the authority snapshot bound to an unverified
// account's emailed intent after fresh proof has committed.
type EmailErasureConfirmation struct {
	Recipient       string
	FamilyID        string
	CredentialEpoch string
	OwnedServerIDs  []string
}

// maxErasurePrivateCallSubjects bounds the other people in active calls of the
// conversations an erased account created, all of them together. It holds two
// full group DMs, and activepresence.maxActiveSubjects must not be lower.
const maxErasurePrivateCallSubjects = 2 * dmlimits.MaxGroupParticipants

type erasureCandidateQuerier interface {
	QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error)
}

// AccountDeleter is the narrow interface the privacy handler depends on.
// Declared here so privacy can import it without pulling the concrete
// service (and its database handle) into the handler's test surface.
type AccountDeleter interface {
	PrepareAccountErasure(ctx context.Context, userID, password, mfaCode string) (*stepup.PasswordAttempt, stepup.Charged, *stepup.Error)
	EmailVerified(ctx context.Context, userID string) (bool, error)
	EmailErasureConfirmationBinding(ctx context.Context, request AccountErasureRequest) (EmailErasureConfirmation, error)
	PrepareEmailErasureConfirmation(ctx context.Context, request AccountErasureRequest) (EmailErasureConfirmation, error)
	DeleteAccount(ctx context.Context, request AccountErasureRequest) error
}

// ChannelDeletedBroadcaster notifies connected server members who could view
// an incomplete channel when account erasure removed it.
type ChannelDeletedBroadcaster func(serverID, channelID string, viewerIDs []string)

// ErasedMediaReclaimer hands captured unique-key refs to the purge rail after
// an erasure commits. Production passes no fixed-key Tier-1 refs here.
type ErasedMediaReclaimer func(ctx context.Context, tier1, tier2 []media.BlobRef)

// erasedMedia holds unique-key refs captured before `DELETE FROM users`.
type erasedMedia struct {
	tier1 []media.BlobRef
	tier2 []media.BlobRef
}

// erasedMediaReclaimTimeout bounds the detached reclamation. It covers a
// handful of object DELETEs, so exceeding it means the backend is unhealthy,
// not that the budget was tight.
const erasedMediaReclaimTimeout = 30 * time.Second

// erasedMediaQuery captures live unique-key attachments and feedback screenshots
// before the user cascade drops their rows. Soft-deleted or historically
// stranded objects are recovered by the backend-pair-keyed orphan reaper.
const erasedMediaQuery = `SELECT storage_key, storage_backend
	         FROM media_files
	         WHERE uploader_id = $1
	           AND (media_tier = 2 OR (media_tier = 1 AND storage_key LIKE 'feedback-screenshots/%'))
	           AND deleted_at IS NULL`

const insertTier1ErasureObligationsQuery = `INSERT INTO tier1_erasure_delete_obligations (storage_key)
	SELECT storage_key
	FROM unnest($1::text[]) AS keys(storage_key)
	ON CONFLICT (storage_key) DO NOTHING`

// ActivePlanDrain is the #2448 durable active-category rail's erasure seam,
// implemented by *activepresence.Rail.
//
// Declared HERE, at the consumer, so this package depends on the two methods it
// uses rather than on the whole rail -- the same shape dm.ActivePlanRail uses,
// and what keeps internal/users free of an internal/activepresence import.
//
// Both methods are the ...AlreadyGated flavour by necessity, not preference.
// DeleteAccount already holds this user's presencehistory sender gate; the
// gated flavours (Rail.WithGatedTx) would take the same buffered-1 channel a
// second time and block forever, with no timeout and no deadlock detector,
// because half the cycle is a Go channel rather than a database lock.
type ActivePlanDrain interface {
	// DrainAlreadyGated removes every outstanding obligation for one subject
	// inside the caller's transaction and reports which categories it removed.
	DrainAlreadyGated(
		ctx context.Context, tx *sql.Tx, subjectID uuid.UUID,
	) ([]presence.Category, error)

	// ClearDrained transfers the drained obligation to one proportional clear
	// frame per category. It returns nothing DELIBERATELY: it runs after the
	// erasure has committed, and a presence delivery failure must never fail an
	// erasure that already happened.
	ClearDrained(ctx context.Context, subjectID uuid.UUID, categories []presence.Category)

	CapturePrivateCallPlansAlreadyGated(
		ctx context.Context, tx *sql.Tx, subjects []uuid.UUID,
	) error
	CompletePrivateCallPlansAlreadyGated(
		ctx context.Context, subjects []uuid.UUID,
	) error
}

// drainedObligation is deleteAccountTx's transferable output: the subject whose
// plans were drained, and the categories it now owes a clear frame for.
//
// It carries the PARSED subject rather than leaving deleteAccount to re-parse
// the caller's string post-commit, where a parse failure would have nowhere to
// go but a log line on a path that has already succeeded.
type drainedObligation struct {
	subject            uuid.UUID
	categories         []presence.Category
	customTextAudience map[uuid.UUID]bool
}

// ErasedSeat is one Wing seat (#2033 PR-5) the erasure's cascade removes,
// with the surviving party the erasure owes a push.
type ErasedSeat struct {
	SeatID     uuid.UUID
	Survivor   uuid.UUID
	Holder     bool
	SourcePlan string
	GraceUntil time.Time
}

// ErasedSeatNotifier tells the survivors of erased Wing seats after the
// erasure commits. Best effort: it returns nothing.
type ErasedSeatNotifier func(ctx context.Context, seats []ErasedSeat)

// ErasedBoostSlot names a server whose bundle boost slot was detached by account
// erasure, together with the tier it held before detachment.
type ErasedBoostSlot struct {
	ServerID uuid.UUID
	OldTier  string
}

// ErasedBoostSlotNotifier pushes server tier updates after account erasure.
type ErasedBoostSlotNotifier func(ctx context.Context, slots []ErasedBoostSlot)

// erasedSeatsQuery reads, before the cascade, the active seats the user pays
// for (their holders) and the open seats the user holds or was invited to
// (their payers). Read-only: the cascade deletes the rows (spec §10 step 2).
const erasedSeatsQuery = `SELECT s.id, s.holder_user_id, TRUE, COALESCE(p.plan, '')
	FROM subscription_seats s
	JOIN subscriptions p ON p.id = s.subscription_id
	WHERE s.payer_user_id = $1 AND s.state IN ('active', 'leaving')
	UNION ALL
	SELECT id, payer_user_id, FALSE, '' FROM subscription_seats
	WHERE holder_user_id = $1 AND state IN ('pending', 'active', 'leaving')`

type committedAccountDeletion struct {
	seats            []ErasedSeat
	boostSlots       []ErasedBoostSlot
	channelIDs       pq.StringArray
	serverIDs        pq.StringArray
	channelViewers   map[string][]string
	drained          drainedObligation
	stranded         erasedMedia
	survivorSubjects []uuid.UUID
	commitUnresolved bool
	// familyOwners locate the login families the erasure made terminal.
	familyOwners []loginfamily.DeliveryOwner
	// serverFences are the channel key fences of the non-owned servers the
	// account left, delivered after commit.
	serverFences []erasureServerFence
	// dmFences are the conversation key fences of the conversations the
	// account took part in, announced after commit.
	dmFences []erasureDMFence
}

// DMKeyRevocationBroadcaster announces a committed DM key fence to the
// conversation's remaining participants.
type DMKeyRevocationBroadcaster func(ctx context.Context, conversationID string, revokedEpoch int, reason string)

// ChannelKeyFencer is the part of the RBAC authority coordinator that fences
// a departing member's server channel keys, as member removal does.
type ChannelKeyFencer interface {
	LockServerAuthorityChannelsTx(context.Context, *sql.Tx, string) ([]string, error)
	FenceKnownLossTx(context.Context, *sql.Tx, string, string, string, []string) ([]keyrotation.Rotation, map[string][]string, error)
	CompleteChannelAuthorityMutationWithRotations(context.Context, string, []string, rbac.PresenceRecheckPlan, []keyrotation.Rotation, map[string][]string)
}

// ErrChannelKeyFencerUnavailable refuses an erasure that would leave a
// non-owned server's channel keys unfenced because no fencer is wired.
var ErrChannelKeyFencerUnavailable = errors.New("delete account: channel key fencer unavailable")

// erasureServerFence is one non-owned server's committed channel key fence.
type erasureServerFence struct {
	serverID        string
	channelIDs      []string
	rotations       []keyrotation.Rotation
	deniedByChannel map[string][]string
}

// AccountService is the concrete AccountDeleter backed by the primary
// Postgres pool. Its erasure transaction starts only after sender-gated
// activity cleanup has completed.
type AccountService struct {
	db              *sql.DB
	redis           *redis.Client
	log             *logger.Logger
	mfaVerifier     stepup.MFATxCodeVerifier
	activityCleanup *Handler
	channelDeleted  ChannelDeletedBroadcaster
	// channelKeyFencer advances the key epoch of every channel of a server
	// the account belongs to but does not own. nil refuses such an erasure.
	channelKeyFencer ChannelKeyFencer
	// dmKeyRevoked announces each committed DM key fence after commit.
	dmKeyRevoked DMKeyRevocationBroadcaster

	// reclaimMedia wakes durable Tier-1 retry processing and enqueues Tier-2
	// refs after commit. A nil callback delays Tier-1 until the fixed worker
	// interval and leaves Tier-2 without its queue handoff.
	reclaimMedia ErasedMediaReclaimer

	// graphPresence is the #2447 erasure presence capture. nil means unwired.
	graphPresence presencecapture.GraphPresenceCapture

	// activePlans is the #2448 durable active-category drain. nil means
	// unwired, in which case an erasure of a user holding an outstanding plan
	// fails on migration 000111's ON DELETE RESTRICT with an undiagnosable
	// 23503 -- which is why the boot guard refuses to start without it.
	activePlans ActivePlanDrain

	// audienceFence brackets the erasure transaction so an in-flight presence
	// audience computed against the pre-erasure graph cannot be delivered
	// (#2992). nil means unwired: the erasure still runs and still dispatches
	// its post-commit signal, but that signal is bounded by dispatchQueueDepth
	// times dispatchTimeout rather than ordered against the write. The boot
	// guard in router.go refuses to start unwired.
	//
	// This path cannot use graphpresence's choke point: it already holds the
	// same sender-gate stripe (see the comment on the erasure capture below) and
	// re-entering WithGatedTx would self-deadlock.
	audienceFence *websocket.Hub
	// familyCloser fences the erased user's login-family sockets after commit.
	// It is the audience-fence hub; nil skips the fast path, never the durable
	// auth owner the reconciler retries.
	familyCloser loginfamily.FamilyCloser

	// nats fans the erasure clear out to every replica (#2447). The Hub closes
	// only LOCAL clients, so without this a viewer on another replica keeps the
	// erased principal's Custom Status indefinitely -- it carries no TTL and is
	// not republished on a heartbeat. nil leaves that gap open, so the boot path
	// must wire it.
	nats *natsclient.Client
	// erasureClearKey protects the audience carried over the shared NATS
	// bus. It is derived from the deployment secret with a dedicated context.
	erasureClearKey []byte

	// seatsErased pushes the survivors of erased Wing seats. nil (billing not
	// configured) skips the push; the cascade still frees every seat.
	seatsErased      ErasedSeatNotifier
	boostSlotsErased ErasedBoostSlotNotifier
}

// NewAccountService constructs an AccountService. The logger is optional;
// a nil value is tolerated so tests that do not exercise the failure path
// can construct a service without one. Production callers must always
// pass a non-nil logger.
func NewAccountService(db *sql.DB, log *logger.Logger) *AccountService {
	return &AccountService{db: db, log: log}
}

// SetRedis wires the fail-closed shared dangerous-action budget.
func (s *AccountService) SetRedis(client *redis.Client) { s.redis = client }

// SetMFAVerifier wires transactional MFA verification for erasure proofs.
func (s *AccountService) SetMFAVerifier(verifier stepup.MFATxCodeVerifier) { s.mfaVerifier = verifier }

// PrepareAccountErasure performs all Redis work required before the erasure
// transaction: shared MFA attempt charge and password-lockout reservation.
func (s *AccountService) PrepareAccountErasure(
	ctx context.Context, userID, password, mfaCode string,
) (*stepup.PasswordAttempt, stepup.Charged, *stepup.Error) {
	charged, err := stepup.ChargeAttempt(ctx, stepup.DangerousActionBudget(s.redis), userID, mfaCode)
	if err != nil {
		return nil, stepup.Charged{}, err
	}
	attempt, err := stepup.ReserveUserPasswordAttempt(ctx, s.db, s.redis, userID, password)
	return attempt, charged, err
}

// refundBusyErasure gives back the MFA charge when err is a busy backup-code
// check. Callers run it only after the erasure transaction has ended, so its
// Redis call holds no lock.
func (s *AccountService) refundBusyErasure(ctx context.Context, err error, charged stepup.Charged) {
	if rErr := stepup.RefundIfBusy(ctx, err, charged); rErr != nil && s.log != nil {
		s.log.Warn("Could not refund a busy account-erasure MFA attempt", "error", rErr)
	}
}

// EmailVerified reports whether erasure needs no email confirmation: the address
// is verified, or the account has none. It is an advisory branch selector. The
// authoritative unverified preparation re-reads the value inside its proof transaction.
func (s *AccountService) EmailVerified(ctx context.Context, userID string) (bool, error) {
	var verified bool
	if err := s.db.QueryRowContext(ctx, `SELECT email_verified OR email IS NULL FROM users WHERE id = $1`, userID).Scan(&verified); err != nil {
		return false, fmt.Errorf("read erasure email verification: %w", err)
	}
	return verified, nil
}

// EmailErasureConfirmationBinding reads the live binding used to claim a
// second-cycle confirmation before the final deletion transaction. The final
// transaction repeats the protected-set comparison; a race therefore releases
// the claim on its proven rollback rather than deleting with stale authority.
func (s *AccountService) EmailErasureConfirmationBinding(
	ctx context.Context, request AccountErasureRequest,
) (EmailErasureConfirmation, error) {
	if !requestIsErasureActor(ctx, request) {
		return EmailErasureConfirmation{}, errErasureActorMismatch()
	}
	var result EmailErasureConfirmation
	var recipient sql.NullString
	var verified bool
	if err := s.db.QueryRowContext(ctx, `SELECT email, email_verified FROM users WHERE id = $1`, request.Actor.UserID).Scan(&recipient, &verified); err != nil {
		return EmailErasureConfirmation{}, fmt.Errorf("read erasure email-confirmation binding: %w", err)
	}
	if !recipient.Valid || recipient.String == "" {
		return EmailErasureConfirmation{}, ErrErasureEmailAlreadyVerified
	}
	result.Recipient = recipient.String
	if verified {
		return EmailErasureConfirmation{}, ErrErasureEmailAlreadyVerified
	}
	if err := s.db.QueryRowContext(ctx, `SELECT family_id FROM login_family_sids WHERE user_id = $1 AND sid = $2`, request.Actor.UserID, request.Actor.SID).Scan(&result.FamilyID); err != nil {
		return EmailErasureConfirmation{}, fmt.Errorf("read erasure email-confirmation family: %w", err)
	}
	result.CredentialEpoch = request.Actor.CredentialEpoch
	result.OwnedServerIDs = stringifyUUIDs(request.ConfirmedOwnedServerIDs)
	return result, nil
}

// PrepareEmailErasureConfirmation verifies an unverified account's first
// fresh proof and binds the resulting intent to the same locked authority and
// protected owned-server set. It changes no deletion state.
func (s *AccountService) PrepareEmailErasureConfirmation(
	ctx context.Context, request AccountErasureRequest,
) (prepared EmailErasureConfirmation, returnErr error) {
	if !requestIsErasureActor(ctx, request) {
		return EmailErasureConfirmation{}, errErasureActorMismatch()
	}
	defer s.settleErasurePasswordAttempt(request.PasswordAttempt, "Could not settle account-erasure email-confirmation password attempt")
	// Deferred before the rollback below, so it runs after the transaction ends.
	defer func() { s.refundBusyErasure(ctx, returnErr, request.MFACharge) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EmailErasureConfirmation{}, fmt.Errorf("prepare erasure email confirmation: begin tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("prepare erasure email confirmation: rollback: %w", rbErr))
		}
	}()
	actorID, _, err := lockErasureSubjects(ctx, tx, request.Actor.UserID.String(), nil)
	if err != nil {
		return EmailErasureConfirmation{}, err
	}
	if err := guardErasureActorTx(ctx, tx, actorID); err != nil {
		return EmailErasureConfirmation{}, err
	}
	protected, err := lockProtectedErasureOwnedServersTx(ctx, tx, actorID)
	if err != nil {
		return EmailErasureConfirmation{}, err
	}
	if err := s.verifyErasureStepUpTx(ctx, tx, actorID, request); err != nil {
		return EmailErasureConfirmation{}, err
	}
	if !equalUUIDSets(request.ConfirmedOwnedServerIDs, protected) {
		return EmailErasureConfirmation{}, &ErrErasureOwnedServerSetDrifted{RequiredOwnedServerIDs: stringifyUUIDs(protected)}
	}
	var recipient sql.NullString
	var verified bool
	if err := tx.QueryRowContext(ctx, `SELECT email, email_verified FROM users WHERE id = $1`, actorID).Scan(&recipient, &verified); err != nil {
		return EmailErasureConfirmation{}, fmt.Errorf("prepare erasure email confirmation: read locked email: %w", err)
	}
	if !recipient.Valid || recipient.String == "" {
		return EmailErasureConfirmation{}, ErrErasureEmailAlreadyVerified
	}
	prepared.Recipient = recipient.String
	if verified {
		return EmailErasureConfirmation{}, ErrErasureEmailAlreadyVerified
	}
	if err := tx.QueryRowContext(ctx, `SELECT family_id FROM login_family_sids WHERE user_id = $1 AND sid = $2`, actorID, request.Actor.SID).Scan(&prepared.FamilyID); err != nil {
		return EmailErasureConfirmation{}, fmt.Errorf("prepare erasure email confirmation: read actor family: %w", err)
	}
	prepared.CredentialEpoch = request.Actor.CredentialEpoch
	prepared.OwnedServerIDs = stringifyUUIDs(protected)
	if err := tx.Commit(); err != nil {
		return EmailErasureConfirmation{}, fmt.Errorf("prepare erasure email confirmation: commit: %w", err)
	}
	if request.MFACode != "" {
		if err := stepup.DangerousActionBudget(s.redis).Clear(context.WithoutCancel(ctx), actorID.String()); err != nil && s.log != nil {
			s.log.Warn("Could not clear account-erasure email-confirmation MFA attempt budget", "error", err)
		}
	}
	return prepared, nil
}

// ErrErasureEmailAlreadyVerified is returned when an account switched to a
// verified address while preparing its confirmation. The caller must restart
// with a fresh proof rather than silently changing the proof flow.
var ErrErasureEmailAlreadyVerified = errors.New("account erasure email is already verified")

// SetActivitySettingsCleanupHandler binds the same sender coordinator and
// suppression service used by presence-settings writers.
func (s *AccountService) SetActivitySettingsCleanupHandler(handler *Handler) {
	s.activityCleanup = handler
}

// SetErasedSeatNotifier binds the post-commit Wing seat pushes (#2033 PR-5).
func (s *AccountService) SetErasedSeatNotifier(notify ErasedSeatNotifier) {
	s.seatsErased = notify
}

// SetErasedBoostSlotNotifier binds post-commit bundle boost slot server tier pushes.
func (s *AccountService) SetErasedBoostSlotNotifier(notify ErasedBoostSlotNotifier) {
	s.boostSlotsErased = notify
}

// SetChannelKeyFencer binds the server channel key fence the erasure runs for
// every non-owned server membership.
func (s *AccountService) SetChannelKeyFencer(fencer ChannelKeyFencer) { s.channelKeyFencer = fencer }

// SetDMKeyRevocationBroadcaster wires the post-commit cue for the DM key
// fences an erasure writes.
func (s *AccountService) SetDMKeyRevocationBroadcaster(broadcast DMKeyRevocationBroadcaster) {
	s.dmKeyRevoked = broadcast
}

// HasChannelKeyFencer reports whether SetChannelKeyFencer was called.
func (s *AccountService) HasChannelKeyFencer() bool { return s.channelKeyFencer != nil }

// SetChannelDeletedBroadcaster binds the post-commit incomplete-channel event.
func (s *AccountService) SetChannelDeletedBroadcaster(broadcaster ChannelDeletedBroadcaster) {
	s.channelDeleted = broadcaster
}

// SetErasedMediaReclaimer binds the post-commit object-storage reclamation.
func (s *AccountService) SetErasedMediaReclaimer(reclaimer ErasedMediaReclaimer) {
	s.reclaimMedia = reclaimer
}

// SetAudienceFence binds the presence-audience revocation fence (#2992).
func (s *AccountService) SetAudienceFence(hub *websocket.Hub) {
	s.audienceFence = hub
	if hub != nil {
		s.familyCloser = hub
	}
}

// AudienceFenceWired reports whether the fence is bound, so the router's boot
// guard can interrogate the service itself rather than trusting that the setter
// call in buildPrivacyHandler still exists.
func (s *AccountService) AudienceFenceWired() bool {
	return s != nil && s.audienceFence != nil
}

// DeleteAccount erases the requesting account through the erasure job
// (delete_account_job.go). It refuses, before any write, an erasure the job
// could not finish, then commits the request transaction
// (enqueueAccountErasure): it checks the fresh proof, disables the account
// and enqueues the job. A failure up to that commit rolls the request back,
// so the account stays enabled and the caller may retry.
//
// The request then runs the job for at most erasureRequestBudget. The job's
// final step resumes any durable activity-policy cleanup while holding the
// sender gate, then in one transaction deletes the account row (cascading
// through every user_id-FK table configured with ON DELETE CASCADE, the job
// included) and writes the account_deletions audit row with user_id = NULL. When the job does not finish, through a
// failure or the budget, the account stays disabled with the fences already
// committed, the request releases the job's lease, and DeleteAccount returns
// ErrErasureQueued; the worker resumes the job. A request for an account
// already erased returns ErrUserNotFound.
func (s *AccountService) DeleteAccount(ctx context.Context, request AccountErasureRequest) error {
	return s.deleteAccountWithin(ctx, request, erasureBudgetUntil(time.Now().Add(erasureRequestBudget)))
}

// deleteAccountWithin is DeleteAccount with the request's job run bounded by
// budget.
func (s *AccountService) deleteAccountWithin(ctx context.Context, request AccountErasureRequest, budget erasureBudget) error {
	if !requestIsErasureActor(ctx, request) {
		return errErasureActorMismatch()
	}
	creatorID := request.Actor.UserID
	// Refuse a private-call fan-out or wiring the final step cannot complete
	// before the request commits the job.
	candidates, err := s.erasurePrivateCallCandidates(ctx, creatorID)
	if err != nil {
		return err
	}
	if err := s.requireChannelFencerForErasure(ctx, creatorID); err != nil {
		return err
	}
	enqueueErr := s.enqueueAccountErasure(ctx, request, candidates)
	s.settleErasurePasswordAttempt(request.PasswordAttempt, "Could not settle account-erasure password attempt")
	s.refundBusyErasure(ctx, enqueueErr, request.MFACharge)
	if enqueueErr != nil {
		return enqueueErr
	}
	if _, err = s.runErasureJob(ctx, creatorID, request.MFACode, budget); err != nil {
		s.releaseErasureJobLease(ctx, creatorID)
	}
	return err
}

// requestIsErasureActor reports whether the request's actor is the verified
// identity this request authenticated as.
func requestIsErasureActor(ctx context.Context, request AccountErasureRequest) bool {
	identity, ok := loginfamily.AccessIdentityFromContext(ctx)
	return ok && sameErasureActor(identity, request.Actor)
}

func errErasureActorMismatch() error {
	return errors.Join(credepoch.ErrEpochMismatch, loginfamily.NewError(loginfamily.ReasonAccessIdentity, nil))
}

// erasurePrivateCallCandidates reads the private-call subjects erasure must
// reconcile, refusing a fan-out over the bound or a set the service is not
// wired to clean up.
func (s *AccountService) erasurePrivateCallCandidates(ctx context.Context, creatorID uuid.UUID) ([]uuid.UUID, error) {
	candidates, overflow, err := readErasurePrivateCallCandidates(ctx, s.db, creatorID)
	if err != nil {
		return nil, fmt.Errorf("delete account: read private-call candidates: %w", err)
	}
	if overflow {
		return nil, fmt.Errorf("private-call candidate fan-out exceeds %d subjects", maxErasurePrivateCallSubjects)
	}
	if len(candidates) > 0 && (s.activityCleanup == nil || s.activePlans == nil) {
		return nil, errors.New("delete account: private-call erasure wiring unavailable")
	}
	return candidates, nil
}

// requireChannelFencerForErasure refuses, before any write, an erasure the job
// could not finish: one with a non-owned server membership and no channel
// fencer. The account then stays enabled and no job is queued. The job keeps
// its own check for a membership added after this read.
func (s *AccountService) requireChannelFencerForErasure(ctx context.Context, creatorID uuid.UUID) error {
	if s.channelKeyFencer != nil {
		return nil
	}
	var nonOwned bool
	if err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM server_members sm
		JOIN servers sv ON sv.id = sm.server_id
		WHERE sm.user_id = $1 AND sv.owner_id <> $1)`, creatorID).Scan(&nonOwned); err != nil {
		return fmt.Errorf("delete account: read non-owned servers: %w", err)
	}
	if nonOwned {
		return ErrChannelKeyFencerUnavailable
	}
	return nil
}

// settleErasurePasswordAttempt settles the reserved password attempt on a
// context detached from the request, logging a failure instead of returning it.
func (s *AccountService) settleErasurePasswordAttempt(attempt *stepup.PasswordAttempt, failure string) {
	if err := attempt.Settle(context.Background()); err != nil && s.log != nil {
		s.log.Warn(failure, "error", err)
	}
}

// finishCommittedErasure runs the obligations a committed (or possibly
// committed) erasure owes: socket closure, post-commit delivery, seat release
// and, on a definite commit that verified a code, the shared MFA budget clear.
func (s *AccountService) finishCommittedErasure(
	ctx context.Context, userID, mfaCode string, committed *committedAccountDeletion,
) {
	if committed == nil {
		return
	}
	s.closeErasedFamilies(ctx, committed.familyOwners)
	s.runPostCommitObligations(ctx, userID, committed)
	if committed.commitUnresolved {
		return
	}
	s.deliverErasureServerFences(ctx, committed.serverFences)
	s.deliverErasureDMFences(ctx, committed.dmFences)
	if s.seatsErased != nil && len(committed.seats) > 0 {
		s.seatsErased(ctx, committed.seats)
	}
	if s.boostSlotsErased != nil && len(committed.boostSlots) > 0 {
		s.boostSlotsErased(ctx, committed.boostSlots)
	}
	if mfaCode == "" {
		return
	}
	if err := stepup.DangerousActionBudget(s.redis).Clear(context.WithoutCancel(ctx), userID); err != nil && s.log != nil {
		s.log.Warn("Could not clear account-erasure MFA attempt budget", "error", err)
	}
}

func sameErasureActor(a, b loginfamily.AccessIdentity) bool {
	return a.UserID == b.UserID && a.SID == b.SID && a.CredentialEpoch == b.CredentialEpoch
}

// closeErasedFamilies fences the erased user's sockets before the request
// answers. The owner query reads committed terminal rows only, so an
// unresolved commit that rolled back closes nothing; a failed close stays with
// the durable auth owner's reconciler and never fails the erasure.
func (s *AccountService) closeErasedFamilies(ctx context.Context, owners []loginfamily.DeliveryOwner) {
	if s.familyCloser == nil || len(owners) == 0 {
		return
	}
	if err := loginfamily.CloseCommittedFamilies(ctx, s.db, s.familyCloser, owners); err != nil && s.log != nil {
		s.log.Warn("Erased account socket close deferred to reconciliation")
	}
}

func (s *AccountService) deleteAccountWithActivityCleanup(
	ctx context.Context, request AccountErasureRequest,
	creatorID uuid.UUID,
	candidates []uuid.UUID,
	survivorSubjects *[]uuid.UUID,
) (*committedAccountDeletion, error) {
	var committed *committedAccountDeletion
	work := func() error {
		// The transaction and its post-commit private-call completion form one
		// audience revocation interval. The sender gate remains held outside this
		// closure until the fence has closed.
		defer s.audienceFence.BeginAudienceRevocation()()
		var err error
		committed, err = s.deleteAccount(ctx, request, candidates, survivorSubjects)
		return s.completeErasurePrivateCallPlans(ctx, committed, err)
	}
	if s.activityCleanup == nil {
		err := work()
		return committed, err
	}
	if s.activityCleanup.presenceHistory == nil {
		return nil, errors.New("delete account: activity cleanup coordinator unavailable")
	}
	if s.activityCleanup.activitySuppressor == nil {
		return nil, errors.New("delete account: full activity suppression unavailable")
	}
	err := s.activityCleanup.presenceHistory.WithSenders(ctx,
		append([]uuid.UUID{creatorID}, candidates...), func() error {
			if _, err := s.activityCleanup.resumePendingActivitySettingsCleanup(ctx, creatorID); err != nil {
				return fmt.Errorf("delete account: resume activity cleanup: %w", err)
			}
			if err := s.activityCleanup.activitySuppressor.SuppressAllActivityAlreadyGated(ctx, creatorID); err != nil {
				return fmt.Errorf("delete account: suppress active activity: %w", err)
			}
			return work()
		})
	return committed, err
}

func (s *AccountService) completeErasurePrivateCallPlans(
	ctx context.Context,
	committed *committedAccountDeletion,
	operationErr error,
) error {
	if committed == nil || s.activePlans == nil || len(committed.survivorSubjects) == 0 {
		return operationErr
	}
	if err := s.activePlans.CompletePrivateCallPlansAlreadyGated(ctx, committed.survivorSubjects); err != nil {
		deliveryErr := fmt.Errorf("%w: %w", presencecapture.ErrPostCommitDelivery, err)
		if operationErr == nil {
			return deliveryErr
		}
		return errors.Join(operationErr, deliveryErr)
	}
	return operationErr
}

func readErasurePrivateCallCandidates(
	ctx context.Context, querier erasureCandidateQuerier, creatorID uuid.UUID,
) (candidates []uuid.UUID, overflow bool, returnErr error) {
	rows, err := querier.QueryContext(ctx, `
		SELECT DISTINCT dvp.user_id
		FROM dm_conversations c
		JOIN dm_voice_participants dvp ON dvp.conversation_id = c.id
		WHERE c.created_by = $1 AND dvp.user_id <> $1
		ORDER BY dvp.user_id
		LIMIT $2`, creatorID, maxErasurePrivateCallSubjects+1)
	if err != nil {
		return nil, false, fmt.Errorf("query candidates: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close candidate rows: %w", closeErr))
		}
	}()
	candidates = make([]uuid.UUID, 0, maxErasurePrivateCallSubjects)
	for rows.Next() {
		var subject uuid.UUID
		if err := rows.Scan(&subject); err != nil {
			return nil, false, fmt.Errorf("scan candidate: %w", err)
		}
		candidates = append(candidates, subject)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate candidates: %w", err)
	}
	return candidates, len(candidates) > maxErasurePrivateCallSubjects, nil
}

func (s *AccountService) deleteAccount(
	ctx context.Context, request AccountErasureRequest, candidates []uuid.UUID, survivorSubjects *[]uuid.UUID,
) (*committedAccountDeletion, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("delete account: begin tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			if s.log != nil {
				s.log.Error("delete account: rollback failed", "error", rbErr)
			}
		}
	}()
	// deleteAccountTx fills the seats, familyOwners, serverFences and dmFences
	// of committed as it captures them.
	committed := &committedAccountDeletion{}
	channelIDs, serverIDs, plan, drained, stranded, err := s.deleteAccountTx(ctx, tx, request, candidates, survivorSubjects, committed)
	if err != nil {
		// CauseWriteFailed and friends prove no commit happened, so Abandon does
		// NOT disconnect anyone on those causes -- the deferred rollback discards
		// the plan along with the transaction.
		presencehook.Abandon(s.graphPresence, plan, presencecapture.CauseWriteFailed)
		return nil, err
	}
	// Complete owns the commit. A bare tx.Commit() here would leave the captured
	// plan undispatched, so the surviving senders' audiences would never be
	// reconciled even though the erasure landed.
	//
	// ErrPostCommitDelivery is a DURABLE outcome: the users row is gone and only
	// presence delivery failed. Returning early on it would skip the
	// cross-replica clear and the channel-deleted fan-out below — leaving the
	// erased principal's Custom Status resident on every other replica, which is
	// the precise gap publishErasureCleared exists to close. So record it and
	// fall through (rbac review, PR #2840).
	committed.channelIDs, committed.serverIDs, committed.drained = channelIDs, serverIDs, drained
	committed.stranded = stranded
	committed.survivorSubjects = append([]uuid.UUID(nil), (*survivorSubjects)...)
	if err := presencehook.Complete(ctx, s.graphPresence, tx, plan); err != nil {
		switch {
		case errors.Is(err, presencecapture.ErrCommitUnresolved):
			// The durable output was captured before the commit terminal. Keep it
			// so idempotent privacy clearing still runs; media gets a separate
			// absence proof before its destructive handoff below.
			committed.commitUnresolved = true
			return committed, fmt.Errorf("delete account: commit outcome unresolved: %w", err)
		case errors.Is(err, presencecapture.ErrPostCommitDelivery):
			return committed, fmt.Errorf("delete account: presence delivery: %w", err)
		default:
			return nil, fmt.Errorf("delete account: commit: %w", err)
		}
	}
	return committed, nil
}

// fenceErasedServerChannelsTx is the final transaction's OQ-8 fallback for a
// non-owned membership the job recorded no channel for, so no fence batch left
// that server; its work is bounded by such servers. The job's fence batches do
// the normal fencing before the final transaction runs.
//
// It removes the account from every server it belongs to but does not own and
// fences each such server's channel keys in tx, as member removal does.
// Servers are visited in ID order; each channel set is locked FOR UPDATE in the
// D16 order before the membership row is deleted. No server visibility lock is
// taken: it must be a transaction's first statement, and the erasure already
// orders users before channels without it.
func (s *AccountService) fenceErasedServerChannelsTx(ctx context.Context, tx *sql.Tx, userID string) ([]erasureServerFence, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT sm.server_id FROM server_members sm
		JOIN servers sv ON sv.id = sm.server_id
		WHERE sm.user_id = $1 AND sv.owner_id <> $1
		ORDER BY sm.server_id`, userID)
	if err != nil {
		return nil, fmt.Errorf("delete account: read non-owned servers: %w", err)
	}
	var serverIDs []string
	for rows.Next() {
		var serverID string
		if err := rows.Scan(&serverID); err != nil {
			return nil, errors.Join(fmt.Errorf("delete account: scan non-owned server: %w", err), rows.Close())
		}
		serverIDs = append(serverIDs, serverID)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("delete account: iterate non-owned servers: %w", err)
	}
	if len(serverIDs) == 0 {
		return nil, nil
	}
	if s.channelKeyFencer == nil {
		return nil, ErrChannelKeyFencerUnavailable
	}
	fences := make([]erasureServerFence, 0, len(serverIDs))
	for _, serverID := range serverIDs {
		channelIDs, err := s.channelKeyFencer.LockServerAuthorityChannelsTx(ctx, tx, serverID)
		if err != nil {
			return nil, fmt.Errorf("delete account: lock server channels: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, userID); err != nil {
			return nil, fmt.Errorf("delete account: leave server: %w", err)
		}
		rotations, denied, err := s.channelKeyFencer.FenceKnownLossTx(ctx, tx, serverID, userID, userID, channelIDs)
		if err != nil {
			return nil, fmt.Errorf("delete account: fence server channel keys: %w", err)
		}
		fences = append(fences, erasureServerFence{serverID: serverID, channelIDs: channelIDs, rotations: rotations, deniedByChannel: denied})
	}
	return fences, nil
}

// appendFenceDeletedChannels adds the channels the server fences deleted to
// the erasure's channel_deleted fan-out, once each.
func appendFenceDeletedChannels(channelIDs, serverIDs pq.StringArray, fences []erasureServerFence) (pq.StringArray, pq.StringArray) {
	seen := make(map[string]bool, len(channelIDs))
	for _, channelID := range channelIDs {
		seen[channelID] = true
	}
	for _, fence := range fences {
		for _, rotation := range fence.rotations {
			for _, channelID := range rotation.DeletedChannelIDs {
				if seen[channelID] {
					continue
				}
				seen[channelID] = true
				channelIDs = append(channelIDs, channelID)
				serverIDs = append(serverIDs, fence.serverID)
			}
		}
	}
	return channelIDs, serverIDs
}

func mergeFenceDeletedChannelViewers(dst map[string][]string, fences []erasureServerFence) map[string][]string {
	for _, fence := range fences {
		for _, rotation := range fence.rotations {
			for channelID, viewers := range rotation.DeletedChannelViewers {
				if dst == nil {
					dst = make(map[string][]string)
				}
				if _, exists := dst[channelID]; !exists && len(viewers) > 0 {
					dst[channelID] = viewers
				}
			}
		}
	}
	return dst
}

// deliverErasureServerFences sends each committed server fence's key
// revocation cues, as member removal does after its commit. Best effort: the
// ledger is authoritative.
func (s *AccountService) deliverErasureServerFences(ctx context.Context, fences []erasureServerFence) {
	if s.channelKeyFencer == nil {
		return
	}
	for _, fence := range fences {
		s.channelKeyFencer.CompleteChannelAuthorityMutationWithRotations(ctx, fence.serverID, fence.channelIDs, nil, fence.rotations, fence.deniedByChannel)
	}
}

func (s *AccountService) deliverErasureDMFences(ctx context.Context, fences []erasureDMFence) {
	if s.dmKeyRevoked == nil {
		return
	}
	for _, fence := range fences {
		s.dmKeyRevoked(ctx, fence.conversationID, fence.revokedEpoch, "account_erased")
	}
}

// runPostCommitObligations discharges everything the erasure owes AFTER its
// commit. Every member is best effort by design: the users row is gone, so
// failing the request would invite a retry against state that no longer exists.
func (s *AccountService) runPostCommitObligations(
	ctx context.Context,
	userID string,
	committed *committedAccountDeletion,
) {
	// Cross-replica Custom Status clear (#2447). It follows the commit terminal;
	// an unresolved outcome clears fail-closed because stale disclosure is worse
	// than a proportional reset for an account that may still exist.
	s.publishErasureCleared(userID, committed.drained.customTextAudience)
	s.transferDrainedActivePlans(ctx, committed.drained)
	s.reclaimErasedMedia(ctx, userID, committed.commitUnresolved, committed.stranded)
	if s.channelDeleted == nil {
		return
	}
	for index, channelID := range committed.channelIDs {
		s.channelDeleted(committed.serverIDs[index], channelID, committed.channelViewers[channelID])
	}
}

// reclaimErasedMedia invokes the post-commit wake and Tier-2 queue handoff on
// a detached bounded context. An unresolved commit must prove the user is gone
// before it can hand objects to a destructive rail.
func (s *AccountService) reclaimErasedMedia(
	ctx context.Context,
	userID string,
	commitUnresolved bool,
	stranded erasedMedia,
) {
	if s.reclaimMedia == nil {
		if s.log != nil {
			s.log.Error("delete account: no media reclaimer is wired; unique-key objects are not queued",
				"objects", len(stranded.tier2))
		}
		return
	}
	if commitUnresolved {
		var userAbsent bool
		proofCtx, cancelProof := context.WithTimeout(
			context.WithoutCancel(ctx), erasedMediaReclaimTimeout)
		var proofErr error
		if s.db != nil {
			proofErr = s.db.QueryRowContext(proofCtx,
				`SELECT NOT EXISTS (SELECT 1 FROM users WHERE id = $1)`, userID,
			).Scan(&userAbsent)
		}
		cancelProof()
		if proofErr != nil || !userAbsent {
			if s.log != nil {
				s.log.Error("delete account: unresolved commit media handoff skipped",
					"failure_class", "absence_unproven")
			}
			return
		}
	}
	detached, cancel := context.WithTimeout(
		context.WithoutCancel(ctx), erasedMediaReclaimTimeout)
	defer cancel()
	s.reclaimMedia(detached, nil, stranded.tier2)
}

// transferDrainedActivePlans is the post-commit half of the erasure drain
// (#2448): one proportional clear frame per category the drain removed, at most
// two for one user.
//
// The obligation is TRANSFERRED, not discarded. Deleting the plan row without
// this would discharge a durable privacy repair on paper and leave the erased
// principal's Server Voice / Private Call activity resident on every viewer
// that already received it -- the exact residue the rail exists to retract.
//
// It must run after the commit, never inside deleteAccountTx: the reconciler's
// terminal is a WebSocket fan-out, and emitting it from inside the transaction
// would tell viewers about an erasure that can still roll back.
func (s *AccountService) transferDrainedActivePlans(
	ctx context.Context,
	drained drainedObligation,
) {
	if s.activePlans == nil || len(drained.categories) == 0 {
		return
	}
	s.activePlans.ClearDrained(ctx, drained.subject, drained.categories)
}

func (s *AccountService) deleteAccountTx(
	ctx context.Context,
	tx *sql.Tx,
	request AccountErasureRequest,
	candidates []uuid.UUID,
	survivorSubjects *[]uuid.UUID,
	out *committedAccountDeletion,
) (pq.StringArray, pq.StringArray, presencecapture.Plan, drainedObligation, erasedMedia, error) {
	squadronSurvivors, err := readErasureSquadronSurvivors(ctx, tx, request.Actor.UserID)
	if err != nil {
		return nil, nil, nil, drainedObligation{}, erasedMedia{}, err
	}
	lockSubjects := append(append([]uuid.UUID(nil), candidates...), squadronSurvivors...)
	creatorID, userAuthority, err := lockErasureSubjects(ctx, tx, request.Actor.UserID.String(), lockSubjects)
	if err != nil {
		return nil, nil, nil, drainedObligation{}, erasedMedia{}, err
	}
	// A job's final transaction was authorized by the request's transaction;
	// it runs only once every recorded channel is fenced, and clears the
	// audience the request stored with the live one.
	var stored erasureJobState
	if request.job {
		if stored, err = erasureJobStateTx(ctx, tx, creatorID); err != nil {
			return nil, nil, nil, drainedObligation{}, erasedMedia{}, err
		}
	} else if err := s.authorizeErasureTx(ctx, tx, creatorID, request); err != nil {
		return nil, nil, nil, drainedObligation{}, erasedMedia{}, err
	}
	// Terminal evidence must precede conversations and every users cascade.
	targets, err := loginfamily.CaptureUserTargetsTx(ctx, tx, userAuthority, nil)
	if err != nil {
		return nil, nil, nil, drainedObligation{}, erasedMedia{}, err
	}
	revoked, err := loginfamily.RevokeFamiliesTx(ctx, tx, targets, loginfamily.AuthCause{Scope: loginfamily.ScopeUser, Reason: loginfamily.ReasonErasure})
	if err != nil {
		return nil, nil, nil, drainedObligation{}, erasedMedia{}, err
	}
	// A job's request transaction already terminated and closed these
	// families; closing them again here would repeat the socket fence.
	if !request.job {
		out.familyOwners = revoked.Owners
	}
	participatedConversations, err := lockErasureConversations(ctx, tx, creatorID)
	if err != nil {
		return nil, nil, nil, drainedObligation{}, erasedMedia{}, err
	}
	lockedUserID := creatorID.String()
	currentCandidates, err := readCurrentErasurePrivateCallCandidates(ctx, tx, creatorID, candidates)
	if err != nil {
		return nil, nil, nil, drainedObligation{}, erasedMedia{}, err
	}
	*survivorSubjects = append((*survivorSubjects)[:0], currentCandidates...)

	// Capture-before-cascade, under the user-row lock, with nothing between it
	// and the DELETE below that could change the audience. user_presence_settings
	// and presence_settings_pending_operations are both ON DELETE CASCADE, so the
	// rows defining this audience are destroyed by that DELETE.
	//
	// This reconciles the SURVIVING senders whose audiences shrink. The erased
	// principal's own state is handled separately and synchronously, by
	// SuppressAllActivityAlreadyGated before this transaction opens.
	plan, captureErr := s.captureErasureAlreadyGated(ctx, tx, lockedUserID, stored.graphPresenceAudience)
	if captureErr != nil {
		return nil, nil, nil, drainedObligation{}, erasedMedia{}, fmt.Errorf(
			"delete account: capture presence: %w", captureErr)
	}
	customTextAudience, audienceErr := presence.ComputeCustomTextAudience(ctx, tx, creatorID)
	if audienceErr != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, fmt.Errorf(
			"delete account: capture custom-text audience: %w", audienceErr)
	}
	if len(stored.customTextAudience) > 0 && customTextAudience == nil {
		customTextAudience = make(map[uuid.UUID]bool, len(stored.customTextAudience))
	}
	for viewer := range stored.customTextAudience {
		customTextAudience[viewer] = true
	}

	// Drain the durable active-category obligation under the user-row lock, and
	// BEFORE the DELETE below.
	//
	// presence_active_pending_plans is ON DELETE RESTRICT (migration 000111),
	// so without this the DELETE raises an opaque 23503 and a GDPR erasure
	// fails on a presence marker with no diagnosable operator symptom. Draining
	// first is migration 000110's fail-closed-with-a-diagnosable-error
	// precedent: if the drain itself fails, this returns a wrapped error naming
	// the drain rather than letting Postgres report a constraint nobody
	// interpreting the 500 would recognise.
	drained, drainErr := s.drainActivePlansAlreadyGated(ctx, tx, lockedUserID)
	if drainErr != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, drainErr
	}
	drained.customTextAudience = customTextAudience
	if err := s.captureErasurePrivateCallPlans(ctx, tx, currentCandidates); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}

	if err := retireErasureProfileTx(ctx, tx, lockedUserID); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}

	// Capture the object-storage half under the user-row lock, and BEFORE the
	// two deletes below -- both of which destroy rows that name objects.
	//
	// Ahead of deleteIncompleteChannelsTx, not merely ahead of the users
	// DELETE: media_files.channel_id is ON DELETE CASCADE (migration 000042),
	// so dropping this user's incomplete E2EE channels already removes the
	// attachment rows inside them. Capturing after that call would miss exactly
	// the rows it destroyed.
	//
	// A capture failure FAILS THE ERASURE, and it has no choice. A failed
	// statement poisons a PostgreSQL transaction (25P02), so "log it and carry
	// on" would not carry on -- the DELETE below would fail anyway, with an
	// opaque 25P02 in place of the real cause. The alternative is a SAVEPOINT
	// (graphpresence's FailConservativeDegrade shape), which buys a degrade this
	// path does not want: the erasure is retryable and idempotent, so a caller
	// that retries gets both the erasure and its reclamation, where a degrade
	// would silently leave Tier-2 objects without their queue handoff. Wrapping
	// the error names the capture, per migration 000110's precedent.
	stranded, mediaErr := s.captureErasedMedia(ctx, tx, lockedUserID)
	if mediaErr != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{},
			fmt.Errorf("delete account: capture media: %w", mediaErr)
	}
	if err := clearErasureFeedbackTx(ctx, tx, lockedUserID); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}

	// Erasure is a global revocation: advance the key epoch of every channel
	// the account could read in a server it does not own, before the users
	// delete. After the presence capture above, which has read the audience the
	// explicit membership delete removes, and before deleteIncompleteChannelsTx,
	// so each server's full channel set is locked in the D16 order before that
	// call locks a subset of it. Owned servers are deleted by the cascade.
	ownedServerIDs, err := lockBoostSlotServersForErasureTx(ctx, tx, lockedUserID)
	if err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}
	if out.dmFences, err = fenceErasedDMConversationsTx(ctx, tx, lockedUserID, participatedConversations); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}
	if out.serverFences, err = s.fenceErasedServerChannelsTx(ctx, tx, lockedUserID); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}

	channelIDs, serverIDs, channelViewers, err := deleteIncompleteChannelsTx(ctx, tx, lockedUserID, s.log)
	if err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}
	// A fence rotation deletes a channel whose initial key distribution can no
	// longer finish; announce it with the erasure's own deletions.
	channelIDs, serverIDs = appendFenceDeletedChannels(channelIDs, serverIDs, out.serverFences)
	out.channelViewers = mergeFenceDeletedChannelViewers(channelViewers, out.serverFences)
	if err := recordErasureObligationsTx(ctx, tx, lockedUserID); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}

	if out.seats, err = captureErasedSeats(ctx, tx, lockedUserID, squadronSurvivors); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}
	if out.boostSlots, err = detachErasedBoostSlotsTx(ctx, tx, lockedUserID, ownedServerIDs); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}
	if err = cleanupErasedUserAfterburnerTx(ctx, tx, lockedUserID, ownedServerIDs); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}

	if err := removeErasureSubjectTx(ctx, tx, lockedUserID); err != nil {
		return nil, nil, plan, drainedObligation{}, erasedMedia{}, err
	}

	return channelIDs, serverIDs, plan, drained, stranded, nil
}

// Shared account-only cleanup. Neither path delegates conversation or file
// ownership decisions to these helpers.
func retireErasureProfileTx(ctx context.Context, tx *sql.Tx, lockedUserID string) error {
	if _, err := tx.ExecContext(
		ctx,
		insertTier1ErasureObligationsQuery,
		pq.Array(media.ErasableTier1Keys(lockedUserID)),
	); err != nil {
		return fmt.Errorf("delete account: insert tier1 erasure obligations: %w", err)
	}
	for _, profileSlot := range []string{media.ProfileSlotAvatar, media.ProfileSlotBanner} {
		if err := media.TerminalizeProfileSlot(ctx, tx, lockedUserID, profileSlot); err != nil {
			return fmt.Errorf("delete account: terminalize %s profile slot: %w", profileSlot, err)
		}
	}
	return nil
}

func clearErasureFeedbackTx(ctx context.Context, tx *sql.Tx, lockedUserID string) error {
	// Clear staged plaintext before the user's FK is nulled; a later worker
	// must not offload bytes after account erasure.
	if _, err := tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads
		SET state='deleted',user_id=NULL,staged_data=NULL,content_type=NULL,
			published=FALSE,retained=FALSE,pin_attempts=0,pin_tokens='{}',
			retained_at=NULL,retry_at=NULL,updated_at=NOW()
		WHERE user_id=$1`, lockedUserID); err != nil {
		return fmt.Errorf("delete account: clear staged screenshots: %w", err)
	}
	return nil
}

func recordErasureObligationsTx(ctx context.Context, tx *sql.Tx, lockedUserID string) error {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM dm_block_reconciliations
		WHERE user_a_id = $1 OR user_b_id = $1`, lockedUserID); err != nil {
		return fmt.Errorf("delete account: drain DM block reconciliation: %w", err)
	}

	// #2033 spec §10 step 1: record the Stripe Customer's erasure obligation
	// before the users delete cascades its stripe_customers mapping away. The
	// outbox has no user_id and no FK, so the obligation outlives the user,
	// and the billing worker (PR-2) deletes the Customer, which cancels its
	// subscriptions. It ships in PR-1 so a rollback to this image still
	// records it. Erasure makes no Stripe call and is never blocked by billing
	// (spec C11); a user with no mapping inserts nothing. FOR UPDATE locks the
	// mapping row the cascade deletes anyway: a Checkout self-heal that
	// rewrites stripe_customer_id runs no FK check, so the users lock does not
	// order it, and without the row lock this read could enqueue the old
	// Customer while the cascade removes the new one (spec R31).
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO billing_erasure_outbox (stripe_customer_id)
		SELECT stripe_customer_id FROM stripe_customers WHERE user_id = $1
		FOR UPDATE
		ON CONFLICT (stripe_customer_id) DO NOTHING`, lockedUserID); err != nil {
		return fmt.Errorf("delete account: enqueue billing erasure: %w", err)
	}
	// The mapping is not the only record of a Customer: Reconcile can write a
	// user's Stripe row for a subscription on a Customer the mapping does not
	// name (the "already mapped to a different customer" path). Each such
	// Customer is queued as well, before the cascade deletes the rows. The
	// mapped Customer is already queued, so ON CONFLICT skips it here. A row
	// can also sit on a Customer another user is mapped to; the billing worker
	// skips any Customer still mapped when it runs, so that one is not deleted.
	// FOR UPDATE holds each row's Customer until the cascade, as for the mapping
	// above. It rules out DISTINCT; ON CONFLICT DO NOTHING drops the repeats.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO billing_erasure_outbox (stripe_customer_id)
		SELECT stripe_customer_id FROM subscriptions
		WHERE user_id = $1 AND source = 'stripe' AND stripe_customer_id IS NOT NULL
		FOR UPDATE
		ON CONFLICT (stripe_customer_id) DO NOTHING`, lockedUserID); err != nil {
		return fmt.Errorf("delete account: enqueue billing erasure of subscription customers: %w", err)
	}
	// A server subscription (000231) names its payer's Customer too. Its
	// payer_user_id is SET NULL by the cascade, so queue the Customer now or the
	// erased payer's billing would outlive them on a row nobody owns. The row
	// keeps the Customer ID (the 000231 CHECK requires it on Stripe rows); it
	// identifies nothing once the worker deletes that Customer. Locked and
	// deduplicated as above.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO billing_erasure_outbox (stripe_customer_id)
		SELECT stripe_customer_id FROM server_subscriptions
		WHERE payer_user_id = $1 AND source = 'stripe' AND stripe_customer_id IS NOT NULL
		FOR UPDATE
		ON CONFLICT (stripe_customer_id) DO NOTHING`, lockedUserID); err != nil {
		return fmt.Errorf("delete account: enqueue billing erasure of server subscription customers: %w", err)
	}

	// A linked chat override receipt (000210) copies the override row, so a
	// user target keeps this user's ID with no foreign key. Delete them here;
	// the 000210 down skips an erased user's row anyway. The cleanup runner
	// scrubs any receipt it writes for this user while this erasure is in flight.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM linked_chat_override_receipts
		WHERE target_type = 'user' AND target_id = $1`, lockedUserID); err != nil {
		return fmt.Errorf("delete account: scrub linked chat override receipts: %w", err)
	}
	return nil
}

func removeErasureSubjectTx(ctx context.Context, tx *sql.Tx, lockedUserID string) error {
	result, err := tx.ExecContext(ctx,
		`DELETE FROM users WHERE id = $1`,
		lockedUserID,
	)
	if err != nil {
		return fmt.Errorf("delete account: delete user: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete account: rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO account_deletions (user_id) VALUES (NULL)`,
	); err != nil {
		return fmt.Errorf("delete account: insert audit: %w", err)
	}
	return nil
}

// guardErasureActorTx revalidates the requesting login under the users lock.
// Session revocation rotates no credential epoch, so a login revoked while
// its request waited must not erase the account and its surviving sessions.
func guardErasureActorTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	identity, ok := loginfamily.AccessIdentityFromContext(ctx)
	if !ok || identity.UserID != userID {
		// Keep the reason readable: a broken identity middleware must not look
		// exactly like a revoked session.
		return errors.Join(credepoch.ErrEpochMismatch, loginfamily.NewError(loginfamily.ReasonAccessIdentity, nil))
	}
	if err := loginfamily.GuardLockedActorFamilyTx(ctx, tx, identity); err != nil {
		if errors.Is(err, loginfamily.ErrDenied) {
			return errors.Join(credepoch.ErrEpochMismatch, err)
		}
		return err
	}
	return nil
}

var accountErasureStepUpCopy = stepup.Copy{
	NoFactors:          "No authentication factor is available",
	CredentialRequired: "Current password is required",
}

// verifyErasureStepUpTx verifies the fresh proof against the actor row already
// locked by lockErasureSubjects. It must not call LockSubjectTx: that helper
// would attempt to establish a second users-lock authority after the erasure's
// complete canonical user set has been acquired.
func (s *AccountService) verifyErasureStepUpTx(
	ctx context.Context, tx *sql.Tx, actorID uuid.UUID, request AccountErasureRequest,
) error {
	if request.Password == "" && request.MFACode == "" {
		return &stepup.Error{Status: http.StatusForbidden, Body: gin.H{
			"error_code": "step_up_required", "password_required": true,
		}}
	}

	var subject stepup.Subject
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(password_hash, '') FROM users WHERE id = $1`, actorID,
	).Scan(&subject.PasswordHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return &stepup.Error{Status: http.StatusUnauthorized, Body: gin.H{"error": stepup.ErrMsgSessionNoLongerValid}}
		}
		return fmt.Errorf("delete account: read locked step-up subject: %w", err)
	}
	methods, err := stepup.InlineMFAMethods(ctx, tx, actorID.String())
	if err != nil {
		return fmt.Errorf("delete account: read locked step-up factors: %w", err)
	}
	subject.MFAMethods = methods
	subject.MFAEnabled = len(methods) > 0
	if e := stepup.VerifyPasswordFactor(request.PasswordAttempt, subject, request.Password, accountErasureStepUpCopy); e != nil {
		return e
	}
	if !subject.MFAEnabled {
		return nil
	}
	if s.mfaVerifier == nil {
		return &stepup.Error{
			Status: http.StatusInternalServerError,
			Body:   gin.H{"error": stepup.ErrMsgVerificationFailed},
			Cause:  errors.New("account-erasure MFA verifier is not configured"),
		}
	}
	if e := stepup.VerifyMFAFactorTx(ctx, tx, s.mfaVerifier, actorID.String(), stepup.PurposeAccountErase,
		request.MFACode, subject.MFAMethods); e != nil {
		return e
	}
	return nil
}

// lockProtectedErasureOwnedServersTx serializes ownership and membership
// changes with erasure. Locking each server first also blocks a concurrent
// membership insert through its foreign key before the member rows are read.
func lockProtectedErasureOwnedServersTx(
	ctx context.Context, tx *sql.Tx, actorID uuid.UUID,
) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id FROM servers WHERE owner_id = $1 ORDER BY id FOR UPDATE`, actorID)
	if err != nil {
		return nil, fmt.Errorf("delete account: lock owned servers: %w", err)
	}
	owned := make([]uuid.UUID, 0)
	for rows.Next() {
		var serverID uuid.UUID
		if err := rows.Scan(&serverID); err != nil {
			if closeErr := rows.Close(); closeErr != nil {
				return nil, errors.Join(fmt.Errorf("delete account: scan owned server: %w", err), closeErr)
			}
			return nil, fmt.Errorf("delete account: scan owned server: %w", err)
		}
		owned = append(owned, serverID)
	}
	if err := rows.Err(); err != nil {
		if closeErr := rows.Close(); closeErr != nil {
			return nil, errors.Join(fmt.Errorf("delete account: iterate owned servers: %w", err), closeErr)
		}
		return nil, fmt.Errorf("delete account: iterate owned servers: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("delete account: close owned servers: %w", err)
	}

	protected := make([]uuid.UUID, 0, len(owned))
	for _, serverID := range owned {
		memberRows, err := tx.QueryContext(ctx,
			`SELECT user_id FROM server_members WHERE server_id = $1 ORDER BY user_id FOR UPDATE`, serverID)
		if err != nil {
			return nil, fmt.Errorf("delete account: lock owned server members: %w", err)
		}
		hasOtherMember := false
		for memberRows.Next() {
			var memberID uuid.UUID
			if err := memberRows.Scan(&memberID); err != nil {
				if closeErr := memberRows.Close(); closeErr != nil {
					return nil, errors.Join(
						fmt.Errorf("delete account: scan owned server member: %w", err),
						fmt.Errorf("delete account: close owned server members: %w", closeErr),
					)
				}
				return nil, fmt.Errorf("delete account: scan owned server member: %w", err)
			}
			if memberID != actorID {
				hasOtherMember = true
			}
		}
		if err := memberRows.Err(); err != nil {
			if closeErr := memberRows.Close(); closeErr != nil {
				return nil, errors.Join(
					fmt.Errorf("delete account: iterate owned server members: %w", err),
					fmt.Errorf("delete account: close owned server members: %w", closeErr),
				)
			}
			return nil, fmt.Errorf("delete account: iterate owned server members: %w", err)
		}
		if err := memberRows.Close(); err != nil {
			return nil, fmt.Errorf("delete account: close owned server members: %w", err)
		}
		if hasOtherMember {
			protected = append(protected, serverID)
		}
	}
	return protected, nil
}

func equalUUIDSets(provided, required []uuid.UUID) bool {
	if len(provided) != len(required) {
		return false
	}
	for i := range provided {
		if provided[i] != required[i] {
			return false
		}
	}
	return true
}

func stringifyUUIDs(ids []uuid.UUID) []string {
	result := make([]string, len(ids))
	for i, id := range ids {
		result[i] = id.String()
	}
	return result
}

// lockErasureSubjects retains the sender/audience prefix held by the caller,
// then private-voice scopes, rollout and the complete strongest users set.
func lockErasureSubjects(ctx context.Context, tx *sql.Tx, userID string, candidates []uuid.UUID) (uuid.UUID, loginfamily.UserAuthority, error) {
	creatorID, err := uuid.Parse(userID)
	if err != nil {
		return uuid.Nil, loginfamily.UserAuthority{}, fmt.Errorf("delete account: parse user: %w", err)
	}
	subjects := append([]uuid.UUID{creatorID}, candidates...)
	if err := dm.LockPrivateVoiceScopesTx(ctx, tx, subjects); err != nil {
		return uuid.Nil, loginfamily.UserAuthority{}, fmt.Errorf("delete account: lock private voice scopes: %w", err)
	}
	barrier, err := loginfamily.AcquireWriterBarrierTx(ctx, tx)
	if err != nil {
		return uuid.Nil, loginfamily.UserAuthority{}, err
	}
	users, err := loginfamily.LockUsersTx(ctx, tx, barrier, subjects, loginfamily.UserUpdate)
	if errors.Is(err, loginfamily.ErrDenied) {
		// A vanished survivor is candidate drift, not proof the erased user vanished.
		var exists bool
		if readErr := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=$1)`, creatorID).Scan(&exists); readErr != nil {
			return uuid.Nil, loginfamily.UserAuthority{}, fmt.Errorf("delete account: check erased user: %w", readErr)
		}
		if !exists {
			return uuid.Nil, loginfamily.UserAuthority{}, ErrUserNotFound
		}
		return uuid.Nil, loginfamily.UserAuthority{}, ErrErasureCandidateSetDrifted
	}
	if err != nil {
		return uuid.Nil, loginfamily.UserAuthority{}, err
	}
	user, err := users.ForUser(creatorID)
	return creatorID, user, err
}

func lockErasureConversations(ctx context.Context, tx *sql.Tx, creatorID uuid.UUID) (participated []string, returnErr error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, COALESCE(created_by = $1, FALSE) FROM dm_conversations
		 WHERE created_by = $1 OR id IN (SELECT conversation_id FROM dm_participants WHERE user_id = $1)
		 ORDER BY id FOR UPDATE`, creatorID)
	if err != nil {
		return nil, fmt.Errorf("delete account: lock conversations: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("delete account: close locked conversations: %w", closeErr))
		}
	}()
	for rows.Next() {
		var conversationID uuid.UUID
		var created bool
		if err := rows.Scan(&conversationID, &created); err != nil {
			return nil, fmt.Errorf("delete account: scan locked conversation: %w", err)
		}
		if !created {
			participated = append(participated, conversationID.String())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("delete account: iterate locked conversations: %w", err)
	}
	return participated, nil
}

// erasureDMFence is one conversation the erased account took part in but did
// not create, fenced in the erasure transaction.
type erasureDMFence struct {
	conversationID string
	revokedEpoch   int
}

// fenceErasedDMConversationsTx advances the key epoch of every conversation
// the account took part in but did not create (created ones are deleted by
// the cascade). The caller holds each conversation row FOR UPDATE.
func fenceErasedDMConversationsTx(ctx context.Context, tx *sql.Tx, userID string, conversations []string) ([]erasureDMFence, error) {
	var fences []erasureDMFence
	for _, conversationID := range conversations {
		revoked, _, err := keyrotation.RecordDMFenceTx(ctx, tx, conversationID, []string{userID}, "account_erased", "")
		if err != nil {
			return nil, fmt.Errorf("delete account: fence conversation key: %w", err)
		}
		if revoked > 0 {
			fences = append(fences, erasureDMFence{conversationID: conversationID, revokedEpoch: revoked})
		}
	}
	return fences, nil
}

func readCurrentErasurePrivateCallCandidates(
	ctx context.Context,
	tx *sql.Tx,
	creatorID uuid.UUID,
	candidates []uuid.UUID,
) ([]uuid.UUID, error) {
	currentCandidates, overflow, err := readErasurePrivateCallCandidates(ctx, tx, creatorID)
	if err != nil {
		return nil, fmt.Errorf("delete account: reread private-call candidates: %w", err)
	}
	if overflow {
		return nil, ErrErasureCandidateSetDrifted
	}
	preGatedCandidates := make(map[uuid.UUID]struct{}, len(candidates))
	for _, candidate := range candidates {
		preGatedCandidates[candidate] = struct{}{}
	}
	for _, candidate := range currentCandidates {
		if _, ok := preGatedCandidates[candidate]; !ok {
			return nil, ErrErasureCandidateSetDrifted
		}
	}
	return currentCandidates, nil
}

func (s *AccountService) captureErasurePrivateCallPlans(
	ctx context.Context,
	tx *sql.Tx,
	candidates []uuid.UUID,
) error {
	if len(candidates) == 0 {
		return nil
	}
	if s.activePlans == nil {
		return errors.New("delete account: private-call erasure rail unavailable")
	}
	if err := s.activePlans.CapturePrivateCallPlansAlreadyGated(ctx, tx, candidates); err != nil {
		return fmt.Errorf("delete account: capture private-call plans: %w", err)
	}
	return nil
}

// captureErasedMedia reads the unique-key objects this erasure would strand.
func (s *AccountService) captureErasedMedia(
	ctx context.Context,
	tx *sql.Tx,
	lockedUserID string,
) (erasedMedia, error) {
	var out erasedMedia
	rows, err := tx.QueryContext(ctx, erasedMediaQuery, lockedUserID)
	if err != nil {
		return erasedMedia{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var key string
		var backend sql.NullString
		if err := rows.Scan(&key, &backend); err != nil {
			return erasedMedia{}, err
		}
		out.tier2 = append(out.tier2, media.NewBlobRef(key, backend))
	}
	if err := rows.Err(); err != nil {
		return erasedMedia{}, err
	}
	return out, nil
}

// deleteIncompleteChannelsTx removes the E2EE channels this user created but
// never finished distributing keys for, and reports them so the post-commit
// caller can notify their server members.
func deleteIncompleteChannelsTx(
	ctx context.Context,
	tx *sql.Tx,
	lockedUserID string,
	log *logger.Logger,
) (pq.StringArray, pq.StringArray, map[string][]string, error) {
	var channelIDs, serverIDs pq.StringArray
	if err := tx.QueryRowContext(ctx, `
		WITH incomplete AS (
			SELECT channel_id
			FROM channel_initial_key_distributions
			WHERE creator_id = $1
		)
		SELECT COALESCE(array_agg(c.id::text ORDER BY c.id), ARRAY[]::text[]),
		       COALESCE(array_agg(c.server_id::text ORDER BY c.id), ARRAY[]::text[])
		FROM channels c
		WHERE c.id IN (SELECT channel_id FROM incomplete)
		   OR c.linked_voice_channel_id IN (SELECT channel_id FROM incomplete)`, lockedUserID,
	).Scan(&channelIDs, &serverIDs); err != nil {
		return nil, nil, nil, fmt.Errorf("delete account: list incomplete channels: %w", err)
	}
	if len(channelIDs) == 0 {
		return channelIDs, serverIDs, nil, nil
	}
	if err := lockIncompleteChannelsTx(ctx, tx, channelIDs); err != nil {
		return nil, nil, nil, err
	}
	channelViewers := snapshotErasedChannelViewersBestEffort(ctx, tx, channelIDs, serverIDs, log)
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM channels WHERE id = ANY($1::uuid[])`, pq.Array(channelIDs),
	); err != nil {
		return nil, nil, nil, fmt.Errorf("delete account: delete incomplete channels: %w", err)
	}
	if len(serverIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `
			SELECT pg_advisory_xact_lock(hashtext('directory_nsfw_ratio:' || s::text))
			FROM (SELECT DISTINCT unnest($1::uuid[]) AS s ORDER BY s) locked
		`, pq.Array(serverIDs)); err != nil {
			return nil, nil, nil, fmt.Errorf("delete account: lock directory nsfw ratio: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE server_directory_listings sdl
			SET auto_nsfw = COALESCE((
				SELECT COUNT(*) > 0 AND (COUNT(*) FILTER (WHERE c.is_nsfw)) * 3 >= COUNT(*)
				FROM channels c
				WHERE c.server_id = sdl.server_id AND c.linked_voice_channel_id IS NULL
			), FALSE),
			updated_at = NOW()
			WHERE sdl.server_id = ANY($1::uuid[])
		`, pq.Array(serverIDs)); err != nil {
			return nil, nil, nil, fmt.Errorf("delete account: sync directory auto_nsfw: %w", err)
		}
	}
	return channelIDs, serverIDs, channelViewers, nil
}

func snapshotErasedChannelViewersBestEffort(
	ctx context.Context,
	tx *sql.Tx,
	channelIDs, serverIDs pq.StringArray,
	log *logger.Logger,
) map[string][]string {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT channel_viewer_snapshot`); err != nil {
		if log != nil {
			log.Warn("delete account: failed to create viewer snapshot savepoint", "error", err)
		}
		return nil
	}
	viewers := make(map[string][]string, len(channelIDs))
	for i, cid := range channelIDs {
		ids, err := channelperm.AllViewers(ctx, tx, serverIDs[i], cid)
		if err != nil {
			rollbackViewerSnapshotSavepoint(ctx, tx, log)
			if log != nil {
				log.Warn("delete account: channel viewer snapshot failed; continuing erasure", "channel_id", cid, "error", err)
			}
			return nil
		}
		viewers[cid] = ids
	}
	releaseViewerSnapshotSavepoint(ctx, tx, log)
	return viewers
}

func rollbackViewerSnapshotSavepoint(ctx context.Context, tx *sql.Tx, log *logger.Logger) {
	if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT channel_viewer_snapshot`); rbErr != nil && log != nil {
		log.Warn("delete account: rollback viewer snapshot savepoint failed", "error", rbErr)
	}
	releaseViewerSnapshotSavepoint(ctx, tx, log)
}

func releaseViewerSnapshotSavepoint(ctx context.Context, tx *sql.Tx, log *logger.Logger) {
	if _, relErr := tx.ExecContext(ctx, `RELEASE SAVEPOINT channel_viewer_snapshot`); relErr != nil && log != nil {
		log.Warn("delete account: release viewer snapshot savepoint failed", "error", relErr)
	}
}

// lockIncompleteChannelsQuery locks the channels deleteIncompleteChannelsTx
// deletes, and the voice channel of every chat among them, in the one channel
// lock order: every channel that is not a chat first, then the chats, each by
// id (#467, D16). A fenced writer locks a chat only after its voice channel,
// so the erasure must hold the voice row before the chat, even when the chat's
// id sorts first. The voice channel of a chat is locked even when it is not
// deleted: a chat's own initial distribution can be incomplete while its voice
// channel's is complete (§6.12, fix 1).
const lockIncompleteChannelsQuery = `
	SELECT id FROM channels
	WHERE id = ANY($1::uuid[])
	   OR id IN (SELECT linked_voice_channel_id FROM channels WHERE id = ANY($1::uuid[]))
	ORDER BY (linked_voice_channel_id IS NOT NULL), id
	FOR UPDATE`

// lockIncompleteChannelsTx runs lockIncompleteChannelsQuery. It takes no
// server visibility lock: the erasure already holds the users row and the
// rows of the servers the user owns, which fenced writers wait on after
// taking that lock, so taking it here would make a new cycle (§6.12). Exec
// runs the SELECT to completion, so every row is locked without being read.
func lockIncompleteChannelsTx(ctx context.Context, tx *sql.Tx, channelIDs pq.StringArray) error {
	if _, err := tx.ExecContext(ctx, lockIncompleteChannelsQuery, pq.Array(channelIDs)); err != nil {
		return fmt.Errorf("delete account: lock incomplete channels: %w", err)
	}
	return nil
}

// drainActivePlansAlreadyGated removes this user's outstanding #2448
// active-category obligations on a transaction whose sender gate the caller
// ALREADY holds.
//
// DrainAlreadyGated, never the rail's WithGatedTx, for the reason
// captureErasureAlreadyGated documents below: DeleteAccount already runs inside
// presenceHistory.WithSender, and the rail shares that same buffered-1 gate
// array, so the gated flavour would block on a stripe this goroutine holds --
// forever, with no timeout and no detector.
//
// An unwired drain returns no obligation rather than an error. That is a
// deliberate degrade to pre-#2448 behaviour for a replica whose wiring line was
// deleted, and it is safe ONLY because RESTRICT still fails the erasure loudly
// if such a replica meets a user who owes a plan; the boot guard is what stops
// it happening in production.
func (s *AccountService) drainActivePlansAlreadyGated(
	ctx context.Context,
	tx *sql.Tx,
	userID string,
) (drainedObligation, error) {
	if s.activePlans == nil {
		return drainedObligation{}, nil
	}
	parsed, err := uuid.Parse(userID)
	if err != nil {
		// Fail closed: draining uuid.Nil would delete nothing, report nothing,
		// and let the DELETE below fail on the 23503 this exists to prevent.
		return drainedObligation{}, fmt.Errorf(
			"delete account: drain presence plans: parse subject: %w", err)
	}
	categories, err := s.activePlans.DrainAlreadyGated(ctx, tx, parsed)
	if err != nil {
		return drainedObligation{}, fmt.Errorf(
			"delete account: drain presence plans: %w", err)
	}
	return drainedObligation{subject: parsed, categories: categories}, nil
}

// SetActivePlanRail wires the #2448 durable active-category rail so erasure can
// drain an outstanding obligation instead of hitting the FK RESTRICT.
func (s *AccountService) SetActivePlanRail(rail ActivePlanDrain) { s.activePlans = rail }

// HasActivePlanDrain reports whether the drain is wired. The router's boot guard
// interrogates the SERVICE through this, never the constructed rail, for the
// same reason HasGraphPresenceCapture does: activepresence.NewRail never returns
// nil, so a check on that value is a tautology that still boots with the
// SetActivePlanRail line deleted. Unwired, an erasure of a user with an
// outstanding plan fails with an undiagnosable 23503.
func (s *AccountService) HasActivePlanDrain() bool { return s.activePlans != nil }

// SetGraphPresenceCapture wires the #2447 erasure presence capture.
func (s *AccountService) SetGraphPresenceCapture(c presencecapture.GraphPresenceCapture) {
	s.graphPresence = c
}

// HasGraphPresenceCapture reports whether the capture was wired. The router's
// boot guard interrogates the SERVICE through this, never the constructed
// reconciler value, for the same reason the handler guards do.
func (s *AccountService) HasGraphPresenceCapture() bool { return s.graphPresence != nil }

// HasErasureClearPublisher reports whether the erasure-clear publisher is wired.
//
// The boot guard interrogates this because the publish is not a cross-replica
// nicety — it is the ONLY mechanism that retracts an erased user's already
// delivered Custom Status, including on the publishing replica. The durable C2
// rail provably cannot cover this sender: its marker path locks the sender's
// users row first, and after the erasure commits that row is gone, so delivery
// is skipped with no error at all.
//
// FAILING CLOSED HERE IS STILL RIGHT. #2854 finding A did not change that; it
// changed what a nil MEANS. Before `RetryOnFailedConnect` (pkg/nats.Connect) a
// nil could be a transient bus outage, and fataling on that took auth and
// health down with it and crash-looped self-hosted and dev deployments. It can
// no longer: an outage now yields a reconnecting client, so a nil arriving here
// is a DELETED WIRING LINE or an unparseable NATS_URL — both deterministic
// deploy defects that never fix themselves, which is exactly what a boot guard
// is for.
//
// DO NOT weaken this to a "was SetNATS called" flag to make some future
// outage-shaped crash-loop go away. That was built and rejected in #2854 stage
// A, for three reasons found by three separate reviewers: it boots on a
// misconfiguration too; a nil client silently disables the voice permission
// enforcer's dispatch (internal/voice/permission_enforcer.go), so a banned or
// permission-revoked member keeps talking in a live room; and it removes the
// only observer of `s.nats`'s assignment, after which deleting `s.nats = c`
// kills the erasure clear on every replica with every test still green. Fix the
// connection, not the guard.
func (s *AccountService) HasErasureClearPublisher() bool {
	return s.nats != nil && len(s.erasureClearKey) == 32
}

// SetNATS wires the cross-replica erasure-clear publisher.
func (s *AccountService) SetNATS(c *natsclient.Client) { s.nats = c }

// SetErasureClearKey wires the key used to authenticate cross-replica clears.
func (s *AccountService) SetErasureClearKey(key []byte) {
	s.erasureClearKey = append(s.erasureClearKey[:0], key...)
}

// NATSSubjectPresenceErasureCleared fans an account erasure out to every replica
// so viewers still holding the erased principal's Custom Status drop it.
//
// It is exported and lives here, beside its only publisher, because the
// subscriber is in another package: a second unexported copy of the literal
// would let the two drift and publish into a subject nothing listens on.
//
// Core NATS, so at-most-once. See publishErasureCleared for the residual.
const NATSSubjectPresenceErasureCleared = "presence.erasure.cleared.v2"

// captureErasureAlreadyGated captures the erased principal's pre-cascade
// audience on a transaction whose sender gate the caller ALREADY holds.
//
// Deliberately NOT presencehook.WithGatedTx. DeleteAccount already runs inside
// presenceHistory.WithSender, which takes a buffered-1 channel stripe keyed on
// this user; WithGatedTx would reach rail.WithSenders, hash to the same stripe
// and block on it forever. That deadlock has no timeout and no detector, because
// half the cycle is a Go channel rather than a database lock. The AlreadyGated
// naming convention exists for exactly this hazard.
//
// The family is FamilyMemberRemove: erasure revokes shared-server visibility and
// carries the Custom Status topology, which is precisely that family's policy. A
// dedicated erasure family would say the same two things while adding a fifth
// value to a positionally dense enum that two slices are already appending to.
//
// priorAudience is the graph-presence audience a job's request stored (nil
// outside a job). The capture adds it to the audience it reads, so the viewers
// of servers the job left in earlier batches are reconciled too.
func (s *AccountService) captureErasureAlreadyGated(
	ctx context.Context,
	tx *sql.Tx,
	userID string,
	priorAudience []uuid.UUID,
) (presencecapture.Plan, error) {
	if s.graphPresence == nil {
		return nil, nil
	}
	parsed, err := uuid.Parse(userID)
	if err != nil {
		// Fail closed: capturing against uuid.Nil would drop the principal from
		// the focal set silently and reconcile nothing.
		return nil, fmt.Errorf("parse erasure principal: %w", err)
	}
	return s.graphPresence.CaptureInTx(ctx, tx, presencecapture.Subject{
		Family:        presencecapture.FamilyMemberRemove,
		FailPosture:   presencecapture.FailClosedBlockWrite,
		Principal:     parsed,
		PriorAudience: priorAudience,
	})
}

// publishErasureCleared tells every replica to drop the erased principal's
// already-delivered Custom Status only for its captured authorized viewers.
//
// Why this exists at all: SuppressAllActivityAlreadyGated deletes only
// CategoryServerVoice and CategoryPrivateCall and never touches Custom Status,
// and the disconnect it falls back on is Hub.DisconnectAllRichPresenceClients,
// which closes every LOCAL client. The Hub holds no NATS connection and no Redis
// pub/sub, so without this a viewer on another replica keeps the erased user's
// status text indefinitely -- Custom Status carries no TTL and is not
// republished on a heartbeat.
//
// A push rather than a fence. presence_offline_fences cannot help here: its
// user_id is REFERENCES users(id) ON DELETE CASCADE, so a fence row for an
// erased user is destroyed by the very DELETE it would need to outlive. A fence
// is also the wrong shape -- it denies re-authorization on the emission path and
// never retracts what was already delivered.
//
// Best-effort by design: the error is logged, not returned. The account IS
// erased by this point, so failing the request would invite a retry against a
// user row that no longer exists.
//
// It takes NO context, deliberately. An earlier version guarded on
// ctx.Err() using the inbound REQUEST context, which meant a client that
// disconnected between the commit and this publish silently skipped the clear
// entirely (Gitar review, PR #2840). This runs AFTER the erasure has committed,
// so it is a compensating action: cancellation of the originating request must
// never be a reason to skip it. There is nothing to cancel anyway --
// Client.Publish is a non-blocking local buffer write with no context parameter.
//
// ponytail: core NATS, at-most-once. Named residual -- a replica that misses
// this publish AND holds a viewer connected continuously never re-derives. Every
// other path self-heals, because after erasure there is nothing left to
// re-derive against. internal/attestation accepts the same semantics for
// registry revocation. Upgrade path if that residual ever matters: JetStream, or
// a durable FK-free clear ledger the replicas replay on reconnect.
func (s *AccountService) publishErasureCleared(userID string, audience map[uuid.UUID]bool) {
	if s.nats == nil {
		return
	}
	viewerIDs := make([]string, 0, len(audience))
	for viewerID := range audience {
		viewerIDs = append(viewerIDs, viewerID.String())
	}
	deliveryFailed := false
	for chunk, viewers := range erasureclear.Batches(viewerIDs) {
		envelope, sealErr := erasureclear.Seal(s.erasureClearKey, userID, chunk, viewers)
		if sealErr != nil {
			if s.log != nil {
				s.log.Error("Cross-replica presence clear failed", "failure_class", "sealing")
			}
			return
		}
		if err := s.nats.Publish(NATSSubjectPresenceErasureCleared, map[string]interface{}{
			"user_id":  userID,
			"chunk":    chunk,
			"audience": envelope,
		}); err != nil {
			deliveryFailed = true
		}
	}
	if deliveryFailed && s.log != nil {
		s.log.Error("Cross-replica presence clear failed", "failure_class", "delivery")
	}
}

// readErasureSquadronSurvivors reads surviving active/leaving Squadron seat
// holders before lockErasureSubjects so all users rows lock in ascending ID
// order ahead of servers/subscriptions/user_conversion_graces.
func readErasureSquadronSurvivors(ctx context.Context, tx *sql.Tx, payerID uuid.UUID) (survivors []uuid.UUID, returnErr error) {
	rows, err := tx.QueryContext(ctx, `SELECT s.holder_user_id
		FROM subscription_seats s
		JOIN subscriptions p ON p.id = s.subscription_id
		WHERE s.payer_user_id = $1 AND s.state IN ('active', 'leaving') AND p.plan LIKE 'squadron%'`, payerID)
	if err != nil {
		return nil, fmt.Errorf("delete account: read squadron survivors: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("delete account: close squadron survivors: %w", closeErr))
		}
	}()
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("delete account: scan squadron survivor: %w", err)
		}
		survivors = append(survivors, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("delete account: read squadron survivors: %w", err)
	}
	return survivors, nil
}

// captureErasedSeats reads the user's Wing seats before the users delete
// cascades them away, so the survivors can be told after the commit.
func captureErasedSeats(ctx context.Context, tx *sql.Tx, userID string, prelockedSurvivors []uuid.UUID) (seats []ErasedSeat, returnErr error) {
	prelocked := make(map[uuid.UUID]struct{}, len(prelockedSurvivors))
	for _, id := range prelockedSurvivors {
		prelocked[id] = struct{}{}
	}
	rows, err := tx.QueryContext(ctx, erasedSeatsQuery, userID)
	if err != nil {
		return nil, fmt.Errorf("delete account: capture wing seats: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("delete account: close wing seats: %w", closeErr))
		}
	}()
	for rows.Next() {
		var seat ErasedSeat
		if err := rows.Scan(&seat.SeatID, &seat.Survivor, &seat.Holder, &seat.SourcePlan); err != nil {
			return nil, fmt.Errorf("delete account: scan wing seat: %w", err)
		}
		seats = append(seats, seat)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("delete account: capture wing seats: %w", err)
	}
	graceUntil := time.Now().UTC().Add(7 * 24 * time.Hour)
	for i := range seats {
		if !seats[i].Holder || !strings.HasPrefix(seats[i].SourcePlan, "squadron") {
			continue
		}
		if _, ok := prelocked[seats[i].Survivor]; !ok {
			return nil, ErrErasureCandidateSetDrifted
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_conversion_graces (user_id, source_plan, grace_until) VALUES ($1, $2, $3)`,
			seats[i].Survivor, seats[i].SourcePlan, graceUntil,
		); err != nil {
			return nil, fmt.Errorf("delete account: grant squadron grace: %w", err)
		}
		seats[i].GraceUntil = graceUntil
	}
	return seats, nil
}

// lockBoostSlotServersForErasureTx locks all servers owned by userID and any
// non-owned servers assigned to userID's bundle boost slots in a single ascending
// ID order before any channel or bundle_boost_slots locks are taken.
func lockBoostSlotServersForErasureTx(ctx context.Context, tx *sql.Tx, userID string) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, (owner_id = $1) AS is_owned
		FROM servers
		WHERE owner_id = $1
		   OR id IN (
		       SELECT assigned_server_id
		       FROM bundle_boost_slots
		       WHERE owner_user_id = $1 AND assigned_server_id IS NOT NULL
		   )
		ORDER BY id FOR UPDATE
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("delete account: lock boost slot servers: %w", err)
	}
	var ownedServerIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		var isOwned bool
		if scanErr := rows.Scan(&id, &isOwned); scanErr != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("delete account: scan boost slot server: %w", scanErr)
		}
		if isOwned {
			ownedServerIDs = append(ownedServerIDs, id)
		}
	}
	if iterErr := rows.Err(); iterErr != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("delete account: iterate boost slot servers: %w", iterErr)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("delete account: close boost slot servers: %w", closeErr)
	}
	return ownedServerIDs, nil
}

// detachErasedBoostSlotsTx detaches any bundle boost slots owned by userID
// before DELETE FROM users cascades bundle_boost_slots away, removing their
// linked bundle_slot server_subscriptions rows and arming vanity invite grace on
// affected servers. ownedServerIDs must already be locked via lockBoostSlotServersForErasureTx.
func detachErasedBoostSlotsTx(ctx context.Context, tx *sql.Tx, userID string, ownedServerIDs []uuid.UUID) (slots []ErasedBoostSlot, returnErr error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, assigned_server_id, tier
		FROM bundle_boost_slots
		WHERE owner_user_id = $1
		ORDER BY id FOR UPDATE
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("delete account: read bundle boost slots: %w", err)
	}
	var slotIDs []uuid.UUID
	var vanityServerIDs []uuid.UUID
	for rows.Next() {
		var slotID uuid.UUID
		var serverID uuid.NullUUID
		var tier string
		if scanErr := rows.Scan(&slotID, &serverID, &tier); scanErr != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("delete account: scan bundle boost slot: %w", scanErr)
		}
		slotIDs = append(slotIDs, slotID)
		if serverID.Valid {
			if tier == "mach2" || tier == "mach3" {
				vanityServerIDs = append(vanityServerIDs, serverID.UUID)
			}
			slots = append(slots, ErasedBoostSlot{ServerID: serverID.UUID, OldTier: tier})
		}
	}
	if iterErr := rows.Err(); iterErr != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("delete account: iterate bundle boost slots: %w", iterErr)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("delete account: close bundle boost slots: %w", closeErr)
	}
	if len(slotIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM server_subscriptions
			WHERE bundle_slot_id = ANY($1::uuid[]) AND source = 'bundle_slot'
		`, pq.Array(slotIDs)); err != nil {
			return nil, fmt.Errorf("delete account: delete bundle slot server subscriptions: %w", err)
		}
	}
	if len(vanityServerIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE server_vanity_invites
			SET grace_expires_at = NOW() + INTERVAL '30 days',
			    updated_at = NOW()
			WHERE server_id = ANY($1::uuid[])
			  AND slug IS NOT NULL
			  AND grace_expires_at IS NULL
			  AND NOT EXISTS (
				SELECT 1 FROM server_subscriptions ss
				WHERE ss.server_id = server_vanity_invites.server_id
				  AND ss.tier IN ('mach2', 'mach3')
				  AND ss.status IN ('active', 'trialing', 'past_due')
				  AND (
					(ss.source IN ('stripe', 'afterburner') AND ss.current_period_end > NOW() - INTERVAL '6 hours')
					OR (ss.source = 'bundle_slot' AND (ss.current_period_end IS NULL OR ss.current_period_end > NOW() - INTERVAL '6 hours'))
					OR (ss.source = 'code' AND (ss.current_period_end IS NULL OR ss.current_period_end > NOW()))
				  )
			  )
		`, pq.Array(vanityServerIDs)); err != nil {
			return nil, fmt.Errorf("delete account: arm vanity grace on detached servers: %w", err)
		}
	}
	if err := releaseOwnedServerBoostSlotsTx(ctx, tx, userID, ownedServerIDs); err != nil {
		return nil, err
	}
	return slots, nil
}

// releaseOwnedServerBoostSlotsTx detaches other subscribers' bundle boost slots
// assigned to servers owned by ownerUserID before DELETE FROM users cascades those
// servers away, canceling their linked server_subscriptions rows without cooldown.
// ownedServerIDs must already be locked FOR UPDATE in ascending ID order.
func releaseOwnedServerBoostSlotsTx(ctx context.Context, tx *sql.Tx, ownerUserID string, ownedServerIDs []uuid.UUID) error {
	if len(ownedServerIDs) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id
		FROM bundle_boost_slots
		WHERE assigned_server_id = ANY($1::uuid[]) AND owner_user_id <> $2
		ORDER BY id FOR UPDATE
	`, pq.Array(ownedServerIDs), ownerUserID)
	if err != nil {
		return fmt.Errorf("delete account: read member bundle boost slots: %w", err)
	}
	var memberSlotIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if scanErr := rows.Scan(&id); scanErr != nil {
			_ = rows.Close()
			return fmt.Errorf("delete account: scan member bundle boost slot: %w", scanErr)
		}
		memberSlotIDs = append(memberSlotIDs, id)
	}
	if iterErr := rows.Err(); iterErr != nil {
		_ = rows.Close()
		return fmt.Errorf("delete account: iterate member bundle boost slots: %w", iterErr)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return fmt.Errorf("delete account: close member bundle boost slots: %w", closeErr)
	}
	if len(memberSlotIDs) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE bundle_boost_slots
		SET assigned_server_id = NULL,
		    requested_by_user_id = NULL,
		    updated_at = NOW()
		WHERE id = ANY($1::uuid[])
	`, pq.Array(memberSlotIDs)); err != nil {
		return fmt.Errorf("delete account: detach member bundle boost slots: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET server_id = NULL,
		    status = 'canceled',
		    updated_at = NOW()
		WHERE bundle_slot_id = ANY($1::uuid[]) AND source = 'bundle_slot' AND status <> 'canceled'
	`, pq.Array(memberSlotIDs)); err != nil {
		return fmt.Errorf("delete account: cancel member bundle slot server subscriptions: %w", err)
	}
	return nil
}

func cleanupErasedUserAfterburnerTx(ctx context.Context, tx *sql.Tx, userID string, ownedServerIDs []uuid.UUID) error {
	// Lock afterburner_pools before afterburner_pledges to match the canonical pool->pledge lock order.
	if _, err := tx.ExecContext(ctx, `
		SELECT id FROM afterburner_pools
		WHERE id IN (
			SELECT pool_id FROM afterburner_pledges WHERE user_id = $1
			UNION
			SELECT id FROM afterburner_pools WHERE server_id = ANY($2::uuid[]) AND state IN ('pledging', 'activating', 'active', 'dissolving')
		)
		ORDER BY id
		FOR UPDATE
	`, userID, pq.Array(ownedServerIDs)); err != nil {
		return fmt.Errorf("delete account: lock afterburner pools: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO billing_erasure_outbox (stripe_customer_id)
		SELECT stripe_customer_id FROM afterburner_pledges
		WHERE id IN (
			SELECT id FROM afterburner_pledges
			WHERE user_id = $1 AND stripe_customer_id IS NOT NULL
			ORDER BY id
			FOR UPDATE
		)
		ON CONFLICT (stripe_customer_id) DO NOTHING
	`, userID); err != nil {
		return fmt.Errorf("delete account: enqueue afterburner customer erasure: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = 'canceled', cancel_at_period_end = TRUE, updated_at = NOW()
		WHERE id IN (
			SELECT id FROM afterburner_pledges
			WHERE user_id = $1 AND state IN ('setup_pending', 'pledged', 'queued_next_cycle', 'active', 'canceling', 'payment_failed')
			ORDER BY id
			FOR UPDATE
		)
	`, userID); err != nil {
		return fmt.Errorf("delete account: cancel erased user afterburner pledges: %w", err)
	}
	if len(ownedServerIDs) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		SELECT pl.pool_id, pl.id, 'cancel_sub_now', 'ab:srv_del:' || pl.pool_id::text || ':' || pl.id::text
		FROM afterburner_pledges pl
		JOIN afterburner_pools p ON p.id = pl.pool_id
		WHERE p.server_id = ANY($1::uuid[])
		  AND p.state IN ('pledging', 'activating', 'active', 'dissolving')
		  AND pl.state IN ('active', 'canceling', 'payment_failed')
		  AND pl.stripe_subscription_id IS NOT NULL
		ON CONFLICT (idempotency_key) DO NOTHING
	`, pq.Array(ownedServerIDs)); err != nil {
		return fmt.Errorf("delete account: enqueue owned server afterburner cancel: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = 'canceled', updated_at = NOW()
		WHERE id IN (
			SELECT pl.id FROM afterburner_pledges pl
			JOIN afterburner_pools p ON p.id = pl.pool_id
			WHERE p.server_id = ANY($1::uuid[])
			  AND p.state IN ('pledging', 'activating', 'active', 'dissolving')
			  AND pl.state IN ('setup_pending', 'pledged', 'queued_next_cycle', 'active', 'canceling', 'payment_failed')
			ORDER BY pl.id
			FOR UPDATE OF pl
		)
	`, pq.Array(ownedServerIDs)); err != nil {
		return fmt.Errorf("delete account: cancel owned server afterburner pledges: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pools
		SET state = CASE WHEN state = 'pledging' THEN 'canceled' ELSE 'dissolved' END,
		    dissolve_at_cycle_end = CASE WHEN state IN ('activating', 'active', 'dissolving') THEN TRUE ELSE dissolve_at_cycle_end END,
		    dissolve_reason = 'server_deleted',
		    updated_at = NOW()
		WHERE server_id = ANY($1::uuid[]) AND state IN ('pledging', 'activating', 'active', 'dissolving')
	`, pq.Array(ownedServerIDs)); err != nil {
		return fmt.Errorf("delete account: dissolve owned server afterburner pools: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET server_id = NULL, status = 'canceled', updated_at = NOW()
		WHERE server_id = ANY($1::uuid[]) AND source = 'afterburner' AND status <> 'canceled'
	`, pq.Array(ownedServerIDs)); err != nil {
		return fmt.Errorf("delete account: cancel owned server afterburner subscriptions: %w", err)
	}
	return nil
}
