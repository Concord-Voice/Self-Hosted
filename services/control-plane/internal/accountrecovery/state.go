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

	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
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

// Service bundles shared dependencies for account recovery operations.
type Service struct {
	db        *sql.DB
	redis     *redis.Client
	mailer    RecoveryMailer
	portalURL string
	events    securityevent.Emitter
	log       *logger.Logger
}

// NewService constructs an accountrecovery Service.
func NewService(
	db *sql.DB,
	rdb *redis.Client,
	mailer RecoveryMailer,
	portalURL string,
	events securityevent.Emitter,
	log *logger.Logger,
) *Service {
	return &Service{
		db:        db,
		redis:     rdb,
		mailer:    mailer,
		portalURL: strings.TrimSpace(portalURL),
		events:    events,
		log:       log,
	}
}

// PortalURL returns the configured static recovery portal URL (may be empty).
func (s *Service) PortalURL() string {
	if s == nil {
		return ""
	}
	return s.portalURL
}

// DB returns the underlying database handle.
func (s *Service) DB() *sql.DB {
	if s == nil {
		return nil
	}
	return s.db
}

// Events returns the security event emitter (may be nil).
func (s *Service) Events() securityevent.Emitter {
	if s == nil {
		return nil
	}
	return s.events
}

// Logger returns the structured logger (may be nil).
func (s *Service) Logger() *logger.Logger {
	if s == nil {
		return nil
	}
	return s.log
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
	NewPasswordHash     string
	NewUsername         string
}

// OpenWindowResult returns the committed snapshot ID, the active window
// expiry, and the deduplicated verified recipients for the tokenless notice.
type OpenWindowResult struct {
	SnapshotID        string
	EligibleExpiresAt time.Time
	NoticeRecipients  []string
}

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

	newUsername := in.NewUsername
	if newUsername == "" {
		newUsername = snap.OldUsername
	}
	newEmail := in.NewPrimaryEmail
	if newEmail == "" {
		newEmail = snap.OldPrimaryEmail
	}
	newEmailNorm := strings.ToLower(strings.TrimSpace(in.NewPrimaryEmailNorm))
	if newEmailNorm == "" {
		newEmailNorm = strings.ToLower(strings.TrimSpace(newEmail))
	}
	newPasswordHash := in.NewPasswordHash
	if newPasswordHash == "" {
		newPasswordHash = snap.OldPasswordHash
	}

	snapID, err := insertSnapshotTx(ctx, tx, snap, newUsername, newEmail, newEmailNorm, newPasswordHash)
	if err != nil {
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
