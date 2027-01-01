package accountrecovery

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
)

// ActionKind identifies the closed account_change_challenges.action_kind vocabulary.
type ActionKind string

const (
	// ActionEmailChangeSecondary challenges a risky primary email change with a second factor.
	ActionEmailChangeSecondary ActionKind = "email_change_secondary"
	// ActionPasswordChangeSecondary challenges a risky password change with a second factor.
	ActionPasswordChangeSecondary ActionKind = "password_change_secondary"
	// ActionPasswordForgotEmail holds the primary-email OTP for inline forgot-password.
	ActionPasswordForgotEmail ActionKind = "password_forgot_email"
	// ActionPasswordForgotSecondary challenges a risky forgot-password flow with a second factor.
	ActionPasswordForgotSecondary ActionKind = "password_forgot_secondary"
)

// ValidActionKind reports whether k is one of the four closed ActionKind values.
func ValidActionKind(k ActionKind) bool {
	switch k {
	case ActionEmailChangeSecondary, ActionPasswordChangeSecondary, ActionPasswordForgotEmail, ActionPasswordForgotSecondary:
		return true
	default:
		return false
	}
}

const (
	// MaxChallengeSends caps OTP sends per challenge row.
	MaxChallengeSends = 3
	// MaxChallengeFailedAttempts caps wrong code guesses per challenge row.
	MaxChallengeFailedAttempts = 5
	// ChallengeSendCooldown is the minimum interval between sends on one challenge.
	ChallengeSendCooldown = 30 * time.Second
	// DefaultChallengeTTL is the default validity window for a newly created challenge.
	DefaultChallengeTTL = 10 * time.Minute
)

var (
	// ErrChallengeNotFound indicates no matching challenge row exists.
	ErrChallengeNotFound = errors.New("account change challenge not found")
	// ErrChallengeExpired indicates the challenge deadline has passed.
	ErrChallengeExpired = errors.New("account change challenge expired")
	// ErrChallengeConsumed indicates the challenge was already used.
	ErrChallengeConsumed = errors.New("account change challenge already consumed")
	// ErrChallengeExhausted indicates failed verification attempts reached MaxChallengeFailedAttempts.
	ErrChallengeExhausted = errors.New("account change challenge attempts exhausted")
	// ErrChallengeSendLimit indicates send_count reached MaxChallengeSends.
	ErrChallengeSendLimit = errors.New("account change challenge send limit reached")
	// ErrChallengeSendCooldown indicates a resend was attempted within ChallengeSendCooldown.
	ErrChallengeSendCooldown = errors.New("account change challenge send cooldown active")
	// ErrChallengeInvalidCode indicates the submitted code hash did not match.
	ErrChallengeInvalidCode = errors.New("invalid account change challenge code")
)

// EnrolledFactors describes which secondary-MFA factor families are available.
type EnrolledFactors struct {
	TOTPConfirmed bool
	WebAuthn      bool
	BackupEmail   bool
	Phone         bool
}

// ComputeUnusedSecondaryMethods returns available secondary MFA methods in
// deterministic priority order (totp, webauthn, backup_email, phone), excluding
// any factor family already consumed in the primary/supplemental step.
//
// backup_code maps to the totp family so a user cannot pair a TOTP code with a
// backup code from the same authenticator enrollment.
func ComputeUnusedSecondaryMethods(enrolled EnrolledFactors, consumed []string) []string {
	used := make(map[string]struct{}, len(consumed))
	for _, raw := range consumed {
		family := strings.ToLower(strings.TrimSpace(raw))
		if family == "" {
			continue
		}
		if family == "backup_code" {
			family = "totp"
		}
		used[family] = struct{}{}
	}

	out := make([]string, 0, 4)
	appendIfUnused := func(method string, available bool) {
		if !available {
			return
		}
		if _, exists := used[method]; exists {
			return
		}
		out = append(out, method)
	}

	appendIfUnused("totp", enrolled.TOTPConfirmed)
	appendIfUnused("webauthn", enrolled.WebAuthn)
	appendIfUnused("backup_email", enrolled.BackupEmail)
	appendIfUnused("phone", enrolled.Phone)
	return out
}

// Challenge mirrors a row in account_change_challenges.
type Challenge struct {
	ID                      string
	UserID                  string
	ActionKind              ActionKind
	CredentialEpoch         string
	LoginFamilyID           string
	TargetEmailNorm         sql.NullString
	PrimaryMethod           sql.NullString
	AllowedSecondaryMethods []string
	CodeHash                []byte
	DeliveryChannel         sql.NullString
	DeliveryTargetID        sql.NullString
	SendCount               int
	FailedAttempts          int
	PrimaryVerifiedAt       sql.NullTime
	ConsumedAt              sql.NullTime
	ExpiresAt               time.Time
	CreatedAt               time.Time
	UpdatedAt               time.Time
	Expired                 bool
}

// CreateChallengeInput defines the fields persisted by CreateChallengeTx.
type CreateChallengeInput struct {
	UserID                  string
	ActionKind              ActionKind
	CredentialEpoch         string
	LoginFamilyID           string
	TargetEmailNorm         string
	PrimaryMethod           string
	AllowedSecondaryMethods []string
	CodeHash                []byte
	DeliveryChannel         string
	SendCount               int
	PrimaryVerified         bool
}

// CreateChallengeTx inserts a durable account_change_challenges row.
func CreateChallengeTx(ctx context.Context, tx *sql.Tx, in CreateChallengeInput) (*Challenge, error) {
	if tx == nil || strings.TrimSpace(in.UserID) == "" || !ValidActionKind(in.ActionKind) || strings.TrimSpace(in.LoginFamilyID) == "" {
		return nil, ErrInvalidInput
	}
	if len(in.CodeHash) != 0 && len(in.CodeHash) != 32 {
		return nil, ErrInvalidInput
	}
	if in.SendCount < 0 || in.SendCount > MaxChallengeSends {
		return nil, ErrInvalidInput
	}

	allowed := in.AllowedSecondaryMethods
	if allowed == nil {
		allowed = []string{}
	}

	var targetEmail any
	if norm := strings.ToLower(strings.TrimSpace(in.TargetEmailNorm)); norm != "" {
		targetEmail = norm
	}
	var codeHash any
	if len(in.CodeHash) == 32 {
		codeHash = in.CodeHash
	}

	row := tx.QueryRowContext(ctx, `
		INSERT INTO account_change_challenges (
			user_id, action_kind, credential_epoch, login_family_id,
			target_email_norm, primary_method, allowed_secondary_methods,
			code_hash, delivery_channel,
			send_count, failed_attempts,
			primary_verified_at, expires_at, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4,
			$5, $6, $7,
			$8, $9,
			$10, 0,
			CASE WHEN $11 THEN clock_timestamp() ELSE NULL END,
			clock_timestamp() + ($12 * interval '1 millisecond'),
			clock_timestamp(), clock_timestamp()
		)
		RETURNING id, user_id, action_kind, credential_epoch, login_family_id,
		          target_email_norm, primary_method, COALESCE(allowed_secondary_methods, '{}'),
		          code_hash, delivery_channel, delivery_target_id,
		          send_count, failed_attempts, primary_verified_at, consumed_at,
		          expires_at, created_at, updated_at`,
		in.UserID, string(in.ActionKind), in.CredentialEpoch, in.LoginFamilyID,
		targetEmail, nullableTrimmed(in.PrimaryMethod), pq.Array(allowed),
		codeHash, nullableTrimmed(in.DeliveryChannel),
		in.SendCount, in.PrimaryVerified, DefaultChallengeTTL.Milliseconds(),
	)
	ch, err := scanChallengeRow(row, false)
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: create challenge: %w", err)
	}
	return ch, nil
}

func nullableTrimmed(s string) any {
	if trimmed := strings.TrimSpace(s); trimmed != "" {
		return trimmed
	}
	return nil
}

func scanChallengeRow(row *sql.Row, includeExpired bool) (*Challenge, error) {
	var ch Challenge
	var actionStr string
	dest := []any{
		&ch.ID, &ch.UserID, &actionStr, &ch.CredentialEpoch, &ch.LoginFamilyID,
		&ch.TargetEmailNorm, &ch.PrimaryMethod, pq.Array(&ch.AllowedSecondaryMethods),
		&ch.CodeHash, &ch.DeliveryChannel, &ch.DeliveryTargetID,
		&ch.SendCount, &ch.FailedAttempts, &ch.PrimaryVerifiedAt, &ch.ConsumedAt,
		&ch.ExpiresAt, &ch.CreatedAt, &ch.UpdatedAt,
	}
	if includeExpired {
		dest = append(dest, &ch.Expired)
	}
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	ch.ActionKind = ActionKind(actionStr)
	return &ch, nil
}

func loadChallengeForUpdateQueryTx(ctx context.Context, tx *sql.Tx, id, userID string, action ActionKind) (*Challenge, error) {
	row := tx.QueryRowContext(ctx, `
		SELECT id, user_id, action_kind, credential_epoch, login_family_id,
		       target_email_norm, primary_method, COALESCE(allowed_secondary_methods, '{}'),
		       code_hash, delivery_channel, delivery_target_id,
		       send_count, failed_attempts, primary_verified_at, consumed_at,
		       expires_at, created_at, updated_at,
		       (expires_at <= clock_timestamp()) AS expired
		FROM account_change_challenges
		WHERE id = $1 AND user_id = $2 AND ($3::text = '' OR action_kind = $3)
		FOR UPDATE`,
		id, userID, string(action),
	)
	ch, err := scanChallengeRow(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChallengeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: load challenge for update: %w", err)
	}
	return ch, nil
}

// LoadChallengeForUpdateTx locks and returns an account_change_challenges row
// scoped to userID and action. Expiry is evaluated against clock_timestamp().
func LoadChallengeForUpdateTx(ctx context.Context, tx *sql.Tx, id, userID string, action ActionKind) (*Challenge, error) {
	if tx == nil || strings.TrimSpace(id) == "" || strings.TrimSpace(userID) == "" || !ValidActionKind(action) {
		return nil, ErrInvalidInput
	}
	return loadChallengeForUpdateQueryTx(ctx, tx, id, userID, action)
}

// LoadChallengeAnyActionForUpdateTx locks and returns an
// account_change_challenges row scoped to userID across any action kind.
// Expiry is evaluated against clock_timestamp().
func LoadChallengeAnyActionForUpdateTx(ctx context.Context, tx *sql.Tx, id, userID string) (*Challenge, error) {
	if tx == nil || strings.TrimSpace(id) == "" || strings.TrimSpace(userID) == "" {
		return nil, ErrInvalidInput
	}
	return loadChallengeForUpdateQueryTx(ctx, tx, id, userID, "")
}

// challengeUsable refuses a challenge that is spent, past its deadline or out
// of attempts.
func challengeUsable(consumed, expired bool, failedAttempts int) error {
	switch {
	case consumed:
		return ErrChallengeConsumed
	case expired:
		return ErrChallengeExpired
	case failedAttempts >= MaxChallengeFailedAttempts:
		return ErrChallengeExhausted
	default:
		return nil
	}
}

// Usable returns the error that refuses this challenge, or nil.
func (ch *Challenge) Usable() error {
	return challengeUsable(ch.ConsumedAt.Valid, ch.Expired, ch.FailedAttempts)
}

func lockChallengeForSendTx(ctx context.Context, tx *sql.Tx, id, userID string) error {
	var (
		sendCount      int
		failedAttempts int
		consumedAt     sql.NullTime
		expired        bool
		cooldownActive bool
	)
	err := tx.QueryRowContext(ctx, `
		SELECT send_count,
		       failed_attempts,
		       consumed_at,
		       (expires_at <= clock_timestamp()) AS expired,
		       (send_count > 0 AND updated_at > clock_timestamp() - interval '30 seconds') AS cooldown_active
		FROM account_change_challenges
		WHERE id = $1 AND user_id = $2
		FOR UPDATE`,
		id, userID,
	).Scan(&sendCount, &failedAttempts, &consumedAt, &expired, &cooldownActive)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrChallengeNotFound
	}
	if err != nil {
		return fmt.Errorf("accountrecovery: lock challenge for send: %w", err)
	}
	if err := challengeUsable(consumedAt.Valid, expired, failedAttempts); err != nil {
		return err
	}
	if sendCount >= MaxChallengeSends {
		return ErrChallengeSendLimit
	}
	if cooldownActive {
		return ErrChallengeSendCooldown
	}
	return nil
}

// RecordChallengePhoneSendTx records a phone secondary-MFA dispatch on a
// challenge without requiring a code_hash, enforcing send_count < 3 and a
// 30-second resend cooldown.
func RecordChallengePhoneSendTx(ctx context.Context, tx *sql.Tx, id, userID, deliveryTargetID string) error {
	if tx == nil || strings.TrimSpace(id) == "" || strings.TrimSpace(userID) == "" {
		return ErrInvalidInput
	}
	if err := lockChallengeForSendTx(ctx, tx, id, userID); err != nil {
		return err
	}

	_, err := tx.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET delivery_channel = 'phone',
		    delivery_target_id = $1,
		    send_count = send_count + 1,
		    updated_at = clock_timestamp()
		WHERE id = $2 AND user_id = $3`,
		nullableTrimmed(deliveryTargetID), id, userID,
	)
	if err != nil {
		return fmt.Errorf("accountrecovery: record challenge phone send: %w", err)
	}
	return nil
}

// ConsumeChallengeTx locks and marks a challenge consumed after an out-of-band
// factor (TOTP, WebAuthn, or Phone) has already been verified.
func ConsumeChallengeTx(ctx context.Context, tx *sql.Tx, id, userID string, action ActionKind) error {
	ch, err := LoadChallengeForUpdateTx(ctx, tx, id, userID, action)
	if err != nil {
		return err
	}
	if err := ch.Usable(); err != nil {
		return err
	}
	return markChallengeConsumedTx(ctx, tx, id, userID)
}

// RecordChallengeCodeTx records a newly issued 32-byte SHA-256 code hash on a
// challenge, enforcing send_count < 3 and a 30-second cooldown between sends.
func RecordChallengeCodeTx(ctx context.Context, tx *sql.Tx, id, userID string, codeHash []byte, deliveryChannel, deliveryTargetID string) error {
	if tx == nil || strings.TrimSpace(id) == "" || strings.TrimSpace(userID) == "" || len(codeHash) != 32 {
		return ErrInvalidInput
	}
	if err := lockChallengeForSendTx(ctx, tx, id, userID); err != nil {
		return err
	}

	_, err := tx.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET code_hash = $1,
		    delivery_channel = $2,
		    delivery_target_id = $3,
		    send_count = send_count + 1,
		    updated_at = clock_timestamp()
		WHERE id = $4 AND user_id = $5`,
		codeHash, nullableTrimmed(deliveryChannel), nullableTrimmed(deliveryTargetID), id, userID,
	)
	if err != nil {
		return fmt.Errorf("accountrecovery: record challenge code: %w", err)
	}
	return nil
}

// VerifyAndConsumeChallengeTx checks candidateCodeHash in constant time against
// the stored 32-byte code_hash, increments failed_attempts up to 5 on mismatch,
// and marks consumed_at = clock_timestamp() on match.
func VerifyAndConsumeChallengeTx(ctx context.Context, tx *sql.Tx, id, userID string, action ActionKind, candidateCodeHash []byte) error {
	if len(candidateCodeHash) != 32 {
		return ErrInvalidInput
	}
	ch, err := LoadChallengeForUpdateTx(ctx, tx, id, userID, action)
	if err != nil {
		return err
	}
	if err := ch.Usable(); err != nil {
		return err
	}
	if len(ch.CodeHash) != 32 {
		return ErrChallengeInvalidCode
	}

	if subtle.ConstantTimeCompare(ch.CodeHash, candidateCodeHash) != 1 {
		if err := recordFailedAttemptTx(ctx, tx, ch); err != nil {
			return err
		}
		return ErrChallengeInvalidCode
	}

	return markChallengeConsumedTx(ctx, tx, id, userID)
}

func markChallengeConsumedTx(ctx context.Context, tx *sql.Tx, id, userID string) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET consumed_at = clock_timestamp(),
		    updated_at = clock_timestamp()
		WHERE id = $1 AND user_id = $2`,
		id, userID,
	); err != nil {
		return fmt.Errorf("accountrecovery: consume challenge: %w", err)
	}
	return nil
}

// recordFailedAttemptTx counts a wrong code on a locked challenge and returns
// ErrChallengeExhausted when that was the last allowed one.
func recordFailedAttemptTx(ctx context.Context, tx *sql.Tx, ch *Challenge) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET failed_attempts = failed_attempts + 1,
		    updated_at = clock_timestamp()
		WHERE id = $1 AND user_id = $2`,
		ch.ID, ch.UserID,
	); err != nil {
		return fmt.Errorf("accountrecovery: increment challenge failed attempts: %w", err)
	}
	if ch.FailedAttempts+1 >= MaxChallengeFailedAttempts {
		return ErrChallengeExhausted
	}
	return nil
}

// RecordChallengeFailedAttemptTx counts a refused factor that is not checked
// against the challenge's own code (TOTP, backup code, WebAuthn or phone). The
// caller must commit, or the count is lost. It returns ErrChallengeInvalidCode,
// or the reason that the challenge can take no more attempts.
func RecordChallengeFailedAttemptTx(ctx context.Context, tx *sql.Tx, id, userID string, action ActionKind) error {
	ch, err := LoadChallengeForUpdateTx(ctx, tx, id, userID, action)
	if err != nil {
		return err
	}
	if err := ch.Usable(); err != nil {
		return err
	}
	if err := recordFailedAttemptTx(ctx, tx, ch); err != nil {
		return err
	}
	return ErrChallengeInvalidCode
}

// MarkFactorsTx starts the part of a request that spends its proofs. A refusal
// or a new challenge gives them back (ReturnFactorsTx), so that the caller can
// send the same proofs again beside the missing one.
func MarkFactorsTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT account_change_factors`); err != nil {
		return fmt.Errorf("accountrecovery: mark factors: %w", err)
	}
	return nil
}

// ReturnFactorsTx undoes every write since MarkFactorsTx.
func ReturnFactorsTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT account_change_factors`); err != nil {
		return fmt.Errorf("accountrecovery: return factors: %w", err)
	}
	return nil
}

// RefuseFactorTx ends a request whose factor for the challenge was wrong. It
// returns the other proofs, counts the attempt and commits only that count: a
// rollback would leave the challenge without a limit. The result is always an
// error, ErrChallengeInvalidCode or ErrChallengeExhausted once the count is
// stored.
func RefuseFactorTx(ctx context.Context, tx *sql.Tx, id, userID string, action ActionKind) error {
	if err := ReturnFactorsTx(ctx, tx); err != nil {
		return err
	}
	refusal := RecordChallengeFailedAttemptTx(ctx, tx, id, userID, action)
	if !errors.Is(refusal, ErrChallengeInvalidCode) && !errors.Is(refusal, ErrChallengeExhausted) {
		return refusal
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("accountrecovery: commit failed attempt: %w", err)
	}
	return refusal
}

// IsChallengeRefusal reports whether err refuses the caller's challenge or code,
// and is not a fault.
func IsChallengeRefusal(err error) bool {
	for _, target := range []error{
		ErrChallengeNotFound, ErrChallengeExpired, ErrChallengeConsumed,
		ErrChallengeExhausted, ErrChallengeInvalidCode, ErrInvalidInput,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
