package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// AgeReenableReason is the closed set of operator reasons for re-enabling an
// age-disabled account (#62). Free-form text is refused to preserve the
// identity-blind guarantee (ADR-0025).
type AgeReenableReason string

const (
	AgeReenableReasonMisflagged     AgeReenableReason = "misflagged"
	AgeReenableReasonAgedIn         AgeReenableReason = "aged_in"
	AgeReenableReasonClientBug      AgeReenableReason = "client_bug"
	AgeReenableReasonAppealApproved AgeReenableReason = "appeal_approved"
)

const (
	disabledReasonAgeVerification = "age_verification"
	ageReenableRedisCheckTimeout  = 2 * time.Second
	ageReenableRedisDelTimeout    = 5 * time.Second
	ageReenableSourceAdminHTTP    = "admin_http"
	ageReenableSourceAdminCtl     = "adminctl"
	denialReasonUserNotFound      = "user_not_found"
	denialReasonErasureQueued     = "erasure_queued"
	denialReasonNotAgeDisabled    = "not_age_disabled"
	denialReasonNotDisabled       = "not_disabled"
	denialReasonDenylistCheck     = "denylist_check_failed"
	actionStaleDenylistCleared    = "stale_denylist_cleared"
	detailTargetUserID            = "target_user_id"
	detailDenialReason            = "denial_reason"
	detailPreviousRecordCleared   = "previous_record_cleared"
	detailTicketRef               = "ticket_ref"
	detailAction                  = "action"
	detailSource                  = "source"
)

var (
	// ErrAgeReenableInvalidInput is returned for invalid user ID, reason, or ticket_ref.
	ErrAgeReenableInvalidInput = errors.New("age re-enable: invalid input")
	// ErrAgeReenableUserNotFound is returned when the target user UUID does not exist.
	ErrAgeReenableUserNotFound = errors.New("age re-enable: user not found")
	// ErrAgeReenableNotAgeDisabled is returned when the user is not age-disabled or has an erasure job.
	ErrAgeReenableNotAgeDisabled = errors.New("age re-enable: account is not age-disabled")
	// ErrAgeReenableRedisUnavailable is returned when Redis cannot be checked for a stale denylist key.
	ErrAgeReenableRedisUnavailable = errors.New("age re-enable: redis unavailable")
)

var (
	ageReenableTicketRefPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	validAgeReenableReasons     = map[AgeReenableReason]struct{}{
		AgeReenableReasonMisflagged:     {},
		AgeReenableReasonAgedIn:         {},
		AgeReenableReasonClientBug:      {},
		AgeReenableReasonAppealApproved: {},
	}
)

// AgeReenableRequest carries the validated operator intent for re-enabling an
// age-disabled account. No PII (email, DOB, IP, free-form appeal text) is accepted.
type AgeReenableRequest struct {
	UserID    uuid.UUID
	Reason    AgeReenableReason
	TicketRef string
	AdminID   *string
	Actor     string
	SourceRef string
}

// AgeReenableResult reports the outcome of a re-enablement call, including
// whether the Redis user_disabled:<id> denylist key was cleared post-commit.
type AgeReenableResult struct {
	UserID                uuid.UUID `json:"user_id"`
	Reenabled             bool      `json:"reenabled"`
	AlreadyEnabled        bool      `json:"already_enabled"`
	PreviousRecordCleared bool      `json:"previous_record_cleared"`
	DenylistCleared       bool      `json:"denylist_cleared"`
}

// IsValidAgeReenableReason reports whether r is in the closed operator reason enum.
func IsValidAgeReenableReason(r AgeReenableReason) bool {
	_, ok := validAgeReenableReasons[r]
	return ok
}

// ValidateAgeReenableTicketRef checks that an optional opaque ticket reference
// contains only safe bounded ASCII characters.
func ValidateAgeReenableTicketRef(ref string) bool {
	if ref == "" {
		return true
	}
	return ageReenableTicketRefPattern.MatchString(ref)
}

func validateAgeReenableRequest(req AgeReenableRequest, audit *AuditLog, rdb *redis.Client) error {
	if audit == nil || rdb == nil {
		return fmt.Errorf("%w: audit and redis are required", ErrAgeReenableInvalidInput)
	}
	if req.UserID == uuid.Nil {
		return fmt.Errorf("%w: user_id is required", ErrAgeReenableInvalidInput)
	}
	if !IsValidAgeReenableReason(req.Reason) {
		return fmt.Errorf("%w: invalid reason", ErrAgeReenableInvalidInput)
	}
	if !ValidateAgeReenableTicketRef(req.TicketRef) {
		return fmt.Errorf("%w: invalid ticket_ref", ErrAgeReenableInvalidInput)
	}
	return nil
}

func baseAgeReenableDetail(req AgeReenableRequest) map[string]any {
	detail := map[string]any{
		detailTargetUserID: req.UserID.String(),
		"reason":           string(req.Reason),
	}
	if req.SourceRef != "" {
		detail[detailSource] = req.SourceRef
	}
	if req.TicketRef != "" {
		detail[detailTicketRef] = req.TicketRef
	}
	return detail
}

func auditAgeReenableRefusal(
	ctx context.Context,
	audit *AuditLog,
	log *logger.Logger,
	req AgeReenableRequest,
	result string,
	reason string,
) {
	detail := baseAgeReenableDetail(req)
	detail[detailDenialReason] = reason
	if err := audit.Write(ctx, AuditEvent{
		AdminID:   req.AdminID,
		Actor:     req.Actor,
		EventType: EventAgeAccountReenabled,
		Result:    result,
		SourceRef: req.SourceRef,
		Detail:    detail,
	}); err != nil && log != nil {
		log.Warn("admin age re-enable refusal audit failed", "user_id", req.UserID.String(), "error", err)
	}
}

func checkUserDisabledKeyExists(ctx context.Context, rdb *redis.Client, userID uuid.UUID) (bool, error) {
	checkCtx, cancel := context.WithTimeout(ctx, ageReenableRedisCheckTimeout)
	defer cancel()
	n, err := rdb.Exists(checkCtx, middleware.UserDisabledKey(userID.String())).Result()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func clearUserDisabledKey(ctx context.Context, rdb *redis.Client, userID uuid.UUID) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ageReenableRedisDelTimeout)
	defer cancel()
	return rdb.Del(cleanupCtx, middleware.UserDisabledKey(userID.String())).Err()
}

type ageReenableRefusal struct {
	err         error
	auditResult string
	auditReason string
}

func (e *ageReenableRefusal) Error() string { return e.err.Error() }
func (e *ageReenableRefusal) Unwrap() error { return e.err }

func applyAgeReenableTx(
	ctx context.Context,
	tx *sql.Tx,
	rdb *redis.Client,
	req AgeReenableRequest,
	ev *AuditEvent,
) (bool, bool, error) {
	barrier, err := loginfamily.AcquireWriterBarrierTx(ctx, tx)
	if err != nil {
		return false, false, err
	}
	if _, err = loginfamily.LockUsersTx(ctx, tx, barrier, []uuid.UUID{req.UserID}, loginfamily.UserNoKeyUpdate); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, false, &ageReenableRefusal{
				err: ErrAgeReenableUserNotFound, auditResult: AuditDenied, auditReason: denialReasonUserNotFound,
			}
		}
		return false, false, err
	}

	var disabled bool
	var disabledReason sql.NullString
	if err = tx.QueryRowContext(ctx,
		`SELECT disabled, disabled_reason FROM users WHERE id = $1`,
		req.UserID,
	).Scan(&disabled, &disabledReason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, false, &ageReenableRefusal{
				err: ErrAgeReenableUserNotFound, auditResult: AuditDenied, auditReason: denialReasonUserNotFound,
			}
		}
		return false, false, err
	}

	var hasErasureJob bool
	if err = tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM account_erasure_jobs WHERE user_id = $1)`,
		req.UserID,
	).Scan(&hasErasureJob); err != nil {
		return false, false, err
	}
	if hasErasureJob {
		return false, false, &ageReenableRefusal{
			err: ErrAgeReenableNotAgeDisabled, auditResult: AuditDenied, auditReason: denialReasonErasureQueued,
		}
	}

	detail := baseAgeReenableDetail(req)
	if !disabled {
		exists, redisErr := checkUserDisabledKeyExists(ctx, rdb, req.UserID)
		if redisErr != nil {
			return false, false, &ageReenableRefusal{
				err: ErrAgeReenableRedisUnavailable, auditResult: AuditFailure, auditReason: denialReasonDenylistCheck,
			}
		}
		if !exists {
			return false, false, &ageReenableRefusal{
				err: ErrAgeReenableNotAgeDisabled, auditResult: AuditDenied, auditReason: denialReasonNotDisabled,
			}
		}
		detail[detailAction] = actionStaleDenylistCleared
		detail[detailPreviousRecordCleared] = false
		ev.Detail = detail
		return true, false, nil
	}

	if !disabledReason.Valid || disabledReason.String != disabledReasonAgeVerification {
		return false, false, &ageReenableRefusal{
			err: ErrAgeReenableNotAgeDisabled, auditResult: AuditDenied, auditReason: denialReasonNotAgeDisabled,
		}
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE users
		SET disabled = FALSE, disabled_reason = NULL, disabled_at = NULL
		WHERE id = $1
		  AND disabled = TRUE
		  AND disabled_reason = $2`,
		req.UserID, disabledReasonAgeVerification,
	)
	if err != nil {
		return false, false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, false, err
	}
	if affected != 1 {
		return false, false, &ageReenableRefusal{
			err: ErrAgeReenableNotAgeDisabled, auditResult: AuditDenied, auditReason: denialReasonNotAgeDisabled,
		}
	}

	delRes, err := tx.ExecContext(ctx,
		`DELETE FROM age_verification_records WHERE user_id = $1`,
		req.UserID,
	)
	if err != nil {
		return false, false, err
	}
	delRows, err := delRes.RowsAffected()
	if err != nil {
		return false, false, err
	}
	previousCleared := delRows > 0
	detail[detailPreviousRecordCleared] = previousCleared
	ev.Detail = detail
	return false, previousCleared, nil
}

// ReenableAgeAccount atomically clears users.disabled* (strictly when
// disabled_reason='age_verification' and no account_erasure_jobs row exists),
// deletes age_verification_records so the user returns to unverified, commits an
// append-only admin_audit_log entry via AuditLog.WriteWith, and synchronously
// removes user_disabled:<id> from Redis post-commit.
//
// If Redis DEL fails post-commit, DenylistCleared is false; retrying the call
// triggers the self-healing stale-denylist path.
func ReenableAgeAccount(
	ctx context.Context,
	audit *AuditLog,
	rdb *redis.Client,
	log *logger.Logger,
	req AgeReenableRequest,
) (AgeReenableResult, error) {
	req.TicketRef = strings.TrimSpace(req.TicketRef)
	req.Actor = sanitizeAuditString(req.Actor)
	if err := validateAgeReenableRequest(req, audit, rdb); err != nil {
		return AgeReenableResult{}, err
	}

	var alreadyEnabled bool
	var previousRecordCleared bool
	err := audit.WriteWith(ctx, AuditEvent{
		AdminID:   req.AdminID,
		Actor:     req.Actor,
		EventType: EventAgeAccountReenabled,
		Result:    AuditSuccess,
		SourceRef: req.SourceRef,
		Detail:    baseAgeReenableDetail(req),
	}, func(tx *sql.Tx, ev *AuditEvent) error {
		var txErr error
		alreadyEnabled, previousRecordCleared, txErr = applyAgeReenableTx(ctx, tx, rdb, req, ev)
		return txErr
	})
	if err != nil {
		var refusal *ageReenableRefusal
		if errors.As(err, &refusal) {
			auditAgeReenableRefusal(ctx, audit, log, req, refusal.auditResult, refusal.auditReason)
			return AgeReenableResult{}, refusal.err
		}
		return AgeReenableResult{}, err
	}

	out := AgeReenableResult{
		UserID:                req.UserID,
		Reenabled:             true,
		AlreadyEnabled:        alreadyEnabled,
		PreviousRecordCleared: previousRecordCleared,
	}
	if delErr := clearUserDisabledKey(ctx, rdb, req.UserID); delErr != nil {
		if log != nil {
			log.Warn("admin age re-enable denylist cleanup failed", "user_id", req.UserID.String(), "error", delErr)
		}
		out.DenylistCleared = false
		return out, nil
	}
	out.DenylistCleared = true
	return out, nil
}
