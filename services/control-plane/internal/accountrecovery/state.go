// Package accountrecovery implements the shared recovery lifecycle state machine,
// 24-hour credential snapshot store, risky-device MFA classifier, durable
// secondary-MFA / forgot-password challenge store, and single-use SSO re-auth
// proof store.
package accountrecovery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// RecoveryMailer sends the tokenless recovery notice email.
// Satisfied by *email.Service.
type RecoveryMailer interface {
	SendAccountChangeRecoveryNotice(to, changeKind, portalURL string) error
}

// State represents the account's recovery lifecycle state in account_recovery_states.
type State string

const (
	// StateNone means no active recovery window or post-recovery cooldown.
	StateNone State = "none"
	// StateRecoveryEligible means a 24-hour recovery window is open after a sensitive change.
	StateRecoveryEligible State = "recovery_eligible"
	// StateInRecovery means the account is contained in an active recovery flow.
	StateInRecovery State = "in_recovery"
	// StatePostRecovery means a 72-hour cooldown blocks sensitive credential mutations.
	StatePostRecovery State = "post_recovery"
)

// TriggerKind identifies the credential change that opened a recovery window.
type TriggerKind string

const (
	// TriggerEmailChange identifies a confirmed primary email change.
	TriggerEmailChange TriggerKind = "email_change"
	// TriggerPasswordChange identifies an authenticated password change.
	TriggerPasswordChange TriggerKind = "password_change"
	// TriggerForgotPasswordChange identifies an in-session forgot-password re-wrap.
	TriggerForgotPasswordChange TriggerKind = "forgot_password_change"
	// TriggerForgotPasswordReset identifies an in-session forgot-password E2EE reset.
	TriggerForgotPasswordReset TriggerKind = "forgot_password_reset"
)

// ValidTriggerKind reports whether k is one of the four closed TriggerKind values.
func ValidTriggerKind(k TriggerKind) bool {
	switch k {
	case TriggerEmailChange, TriggerPasswordChange, TriggerForgotPasswordChange, TriggerForgotPasswordReset:
		return true
	default:
		return false
	}
}

var (
	// ErrRecoveryInProgress is returned when a mutation is attempted while the
	// account is in StateInRecovery.
	ErrRecoveryInProgress = errors.New("account recovery in progress")
	// ErrInvalidInput is returned when caller-supplied arguments fail validation.
	ErrInvalidInput = errors.New("invalid account recovery input")
)

// PostRecoveryCooldownError is returned when a sensitive credential mutation is
// attempted during an active 72-hour post_recovery cooldown.
type PostRecoveryCooldownError struct {
	Until time.Time
}

// Error implements the error interface.
func (e *PostRecoveryCooldownError) Error() string {
	return fmt.Sprintf("account changes are temporarily blocked until %s", e.Until.UTC().Format(time.RFC3339))
}

// Service sends the notices that a recovery window has opened.
type Service struct {
	mailer    RecoveryMailer
	portalURL string
	log       *logger.Logger
}

// NewService constructs an accountrecovery Service.
func NewService(mailer RecoveryMailer, portalURL string, log *logger.Logger) *Service {
	return &Service{mailer: mailer, portalURL: strings.TrimSpace(portalURL), log: log}
}

// EnforceChangeAllowedTx checks account_recovery_states under the caller's
// existing users row lock.
//
// When canMutate is true (caller holds users FOR NO KEY UPDATE), it locks the
// state row FOR UPDATE and clears an expired post_recovery cooldown back to
// 'none'. When canMutate is false (caller holds users FOR SHARE), it performs
// a plain SELECT without FOR UPDATE or UPDATE to avoid lock-upgrade deadlocks.
func EnforceChangeAllowedTx(ctx context.Context, tx *sql.Tx, userID string, canMutate bool) error {
	if tx == nil || strings.TrimSpace(userID) == "" {
		return ErrInvalidInput
	}

	var (
		state          string
		until          sql.NullTime
		cooldownActive bool
	)

	query := `
		SELECT state,
		       post_recovery_until,
		       COALESCE(post_recovery_until > clock_timestamp(), FALSE)
		FROM account_recovery_states
		WHERE user_id = $1`
	if canMutate {
		query += ` FOR UPDATE`
	}

	err := tx.QueryRowContext(ctx, query, userID).Scan(&state, &until, &cooldownActive)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("accountrecovery: load recovery state: %w", err)
	}

	switch State(state) {
	case StateInRecovery:
		return ErrRecoveryInProgress
	case StatePostRecovery:
		if cooldownActive {
			return &PostRecoveryCooldownError{Until: until.Time.UTC()}
		}
		if canMutate {
			_, err = tx.ExecContext(ctx, `
				UPDATE account_recovery_states
				SET state = 'none',
				    post_recovery_until = NULL,
				    updated_at = clock_timestamp()
				WHERE user_id = $1`, userID)
			if err != nil {
				return fmt.Errorf("accountrecovery: clear expired post_recovery state: %w", err)
			}
		}
		return nil
	default:
		return nil
	}
}

// OpenWindowInput describes the post-change values recorded alongside the
// pre-change snapshot when opening or extending a 24-hour recovery window.
type OpenWindowInput struct {
	UserID              string
	TriggerKind         TriggerKind
	NewPrimaryEmail     string
	NewPrimaryEmailNorm string
	PreChangeEpoch      string
}

// OpenWindowResult returns the committed snapshot ID, the active window
// expiry, and the deduplicated verified recipients for the tokenless notice.
type OpenWindowResult struct {
	SnapshotID        string
	EligibleExpiresAt time.Time
	NoticeRecipients  []string
}

// maxSnapshotAge caps how long repeated changes can keep one snapshot of the
// user's old credentials and phone number.
const maxSnapshotAge = 7 * 24 * time.Hour

// PostRecoveryCooldownDuration is the 72-hour cooldown after completing recovery.
const PostRecoveryCooldownDuration = 72 * time.Hour

// OpenRecoveryWindowTx captures a pre-change credential/factor snapshot,
// appends it to account_recovery_snapshots (24-hour TTL), upserts
// account_recovery_states into StateRecoveryEligible (extending any existing
// eligible_expires_at via GREATEST), and returns the deduplicated notification
// recipients (old primary + verified backup emails).
//
// Callers must already hold the users row lock (FOR NO KEY UPDATE).
func OpenRecoveryWindowTx(ctx context.Context, tx *sql.Tx, in OpenWindowInput) (OpenWindowResult, error) {
	if tx == nil || strings.TrimSpace(in.UserID) == "" || !ValidTriggerKind(in.TriggerKind) {
		return OpenWindowResult{}, ErrInvalidInput
	}

	snap, err := CaptureSnapshotTx(ctx, tx, CaptureInput{
		UserID:      in.UserID,
		TriggerKind: in.TriggerKind,
	})
	if err != nil {
		return OpenWindowResult{}, err
	}

	newEmail := in.NewPrimaryEmail
	if newEmail == "" {
		newEmail = snap.OldPrimaryEmail
	}
	newEmailNorm := strings.ToLower(strings.TrimSpace(in.NewPrimaryEmailNorm))
	if newEmailNorm == "" {
		newEmailNorm = strings.ToLower(strings.TrimSpace(newEmail))
	}

	// Acquire ROW EXCLUSIVE on account_recovery_states before inserting into
	// account_recovery_snapshots so lock order matches mfa-rekey's SHARE locks
	// (states -> snapshots) and CompleteRecoveryAffirmationTx, preventing AB-BA
	// deadlocks while preserving the active_snapshot_id foreign-key write order.
	if _, err := tx.ExecContext(ctx, `LOCK TABLE account_recovery_states IN ROW EXCLUSIVE MODE`); err != nil {
		return OpenWindowResult{}, fmt.Errorf("accountrecovery: lock recovery states for window: %w", err)
	}

	snapID, err := insertSnapshotTx(ctx, tx, snap, newEmail, newEmailNorm)
	if err != nil {
		return OpenWindowResult{}, err
	}

	if _, err := CaptureSessionAnomaliesTx(ctx, tx, in.UserID, snapID, in.PreChangeEpoch, time.Now().UTC(), nil); err != nil {
		return OpenWindowResult{}, err
	}

	var eligibleExpiresAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO account_recovery_states (
			user_id, state, eligible_opened_at, eligible_expires_at,
			last_trigger_kind, active_snapshot_id, created_at, updated_at
		) VALUES (
			$1, 'recovery_eligible', clock_timestamp(), clock_timestamp() + interval '24 hours',
			$2, $3, clock_timestamp(), clock_timestamp()
		)
		ON CONFLICT (user_id) DO UPDATE SET
			state = 'recovery_eligible',
			eligible_opened_at = CASE
				WHEN account_recovery_states.state = 'recovery_eligible'
				     AND account_recovery_states.eligible_opened_at IS NOT NULL
				THEN account_recovery_states.eligible_opened_at
				ELSE clock_timestamp()
			END,
			eligible_expires_at = GREATEST(
				COALESCE(account_recovery_states.eligible_expires_at, clock_timestamp()),
				clock_timestamp() + interval '24 hours'
			),
			last_trigger_kind = EXCLUDED.last_trigger_kind,
			active_snapshot_id = EXCLUDED.active_snapshot_id,
			post_recovery_until = NULL,
			recovery_started_at = NULL,
			updated_at = clock_timestamp()
		RETURNING eligible_expires_at`,
		in.UserID, string(in.TriggerKind), snapID,
	).Scan(&eligibleExpiresAt)
	if err != nil {
		return OpenWindowResult{}, fmt.Errorf("accountrecovery: upsert recovery state: %w", err)
	}

	// A second change inside the window extends it. The earlier snapshots hold the
	// state the user may need to return to, so they stay as long as the window
	// does, up to maxSnapshotAge.
	if _, err := tx.ExecContext(ctx, `
		UPDATE account_recovery_snapshots
		SET expires_at = GREATEST(expires_at, LEAST($2::timestamptz, created_at + $3 * interval '1 second'))
		WHERE user_id = $1 AND consumed_at IS NULL AND expires_at > clock_timestamp()`,
		in.UserID, eligibleExpiresAt, int64(maxSnapshotAge/time.Second),
	); err != nil {
		return OpenWindowResult{}, fmt.Errorf("accountrecovery: extend earlier snapshots: %w", err)
	}

	rawRecipients := make([]string, 0, 1+len(snap.BackupEmails))
	rawRecipients = append(rawRecipients, snap.OldPrimaryEmail)
	for _, b := range snap.BackupEmails {
		rawRecipients = append(rawRecipients, b.Email)
	}

	return OpenWindowResult{
		SnapshotID:        snapID,
		EligibleExpiresAt: eligibleExpiresAt.UTC(),
		NoticeRecipients:  DeduplicateRecipients(rawRecipients),
	}, nil
}
