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
	DeliveryTargetID        string
	SendCount               int
	PrimaryVerified         bool
	TTL                     time.Duration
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

	ttl := in.TTL
	if ttl <= 0 {
		ttl = DefaultChallengeTTL
	}
	allowed := in.AllowedSecondaryMethods
	if allowed == nil {
		allowed = []string{}
	}

	var targetEmail any
	if norm := strings.ToLower(strings.TrimSpace(in.TargetEmailNorm)); norm != "" {
		targetEmail = norm
	}
	var primaryMethod any
	if pm := strings.TrimSpace(in.PrimaryMethod); pm != "" {
		primaryMethod = pm
	}
	var codeHash any
	if len(in.CodeHash) == 32 {
		codeHash = in.CodeHash
	}
	var deliveryChannel any
	if dc := strings.TrimSpace(in.DeliveryChannel); dc != "" {
		deliveryChannel = dc
	}
	var deliveryTargetID any
	if dt := strings.TrimSpace(in.DeliveryTargetID); dt != "" {
		deliveryTargetID = dt
	}

	var ch Challenge
	var action string
	err := tx.QueryRowContext(ctx, `
		INSERT INTO account_change_challenges (
			user_id, action_kind, credential_epoch, login_family_id,
			target_email_norm, primary_method, allowed_secondary_methods,
			code_hash, delivery_channel, delivery_target_id,
			send_count, failed_attempts,
			primary_verified_at, expires_at, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4,
			$5, $6, $7,
			$8, $9, $10,
			$11, 0,
			CASE WHEN $12 THEN clock_timestamp() ELSE NULL END,
			clock_timestamp() + ($13 * interval '1 millisecond'),
			clock_timestamp(), clock_timestamp()
		)
		RETURNING id, user_id, action_kind, credential_epoch, login_family_id,
		          target_email_norm, primary_method, COALESCE(allowed_secondary_methods, '{}'),
		          code_hash, delivery_channel, delivery_target_id,
		          send_count, failed_attempts, primary_verified_at, consumed_at,
		          expires_at, created_at, updated_at`,
		in.UserID, string(in.ActionKind), in.CredentialEpoch, in.LoginFamilyID,
		targetEmail, primaryMethod, pq.Array(allowed),
		codeHash, deliveryChannel, deliveryTargetID,
		in.SendCount, in.PrimaryVerified, ttl.Milliseconds(),
	).Scan(
		&ch.ID, &ch.UserID, &action, &ch.CredentialEpoch, &ch.LoginFamilyID,
		&ch.TargetEmailNorm, &ch.PrimaryMethod, pq.Array(&ch.AllowedSecondaryMethods),
		&ch.CodeHash, &ch.DeliveryChannel, &ch.DeliveryTargetID,
		&ch.SendCount, &ch.FailedAttempts, &ch.PrimaryVerifiedAt, &ch.ConsumedAt,
		&ch.ExpiresAt, &ch.CreatedAt, &ch.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: create challenge: %w", err)
	}
	ch.ActionKind = ActionKind(action)
	return &ch, nil
}

// LoadChallengeForUpdateTx locks and returns an account_change_challenges row
// scoped to userID and action. Expiry is evaluated against clock_timestamp().
func LoadChallengeForUpdateTx(ctx context.Context, tx *sql.Tx, id, userID string, action ActionKind) (*Challenge, error) {
	if tx == nil || strings.TrimSpace(id) == "" || strings.TrimSpace(userID) == "" || !ValidActionKind(action) {
		return nil, ErrInvalidInput
	}

	var ch Challenge
	var actionStr string
	err := tx.QueryRowContext(ctx, `
		SELECT id, user_id, action_kind, credential_epoch, login_family_id,
		       target_email_norm, primary_method, COALESCE(allowed_secondary_methods, '{}'),
		       code_hash, delivery_channel, delivery_target_id,
		       send_count, failed_attempts, primary_verified_at, consumed_at,
		       expires_at, created_at, updated_at,
		       (expires_at <= clock_timestamp()) AS expired
		FROM account_change_challenges
		WHERE id = $1 AND user_id = $2 AND action_kind = $3
		FOR UPDATE`,
		id, userID, string(action),
	).Scan(
		&ch.ID, &ch.UserID, &actionStr, &ch.CredentialEpoch, &ch.LoginFamilyID,
		&ch.TargetEmailNorm, &ch.PrimaryMethod, pq.Array(&ch.AllowedSecondaryMethods),
		&ch.CodeHash, &ch.DeliveryChannel, &ch.DeliveryTargetID,
		&ch.SendCount, &ch.FailedAttempts, &ch.PrimaryVerifiedAt, &ch.ConsumedAt,
		&ch.ExpiresAt, &ch.CreatedAt, &ch.UpdatedAt,
		&ch.Expired,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChallengeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: load challenge for update: %w", err)
	}
	ch.ActionKind = ActionKind(actionStr)
	return &ch, nil
}

// LoadChallengeAnyActionForUpdateTx locks and returns an
// account_change_challenges row scoped to userID across any action kind.
// Expiry is evaluated against clock_timestamp().
func LoadChallengeAnyActionForUpdateTx(ctx context.Context, tx *sql.Tx, id, userID string) (*Challenge, error) {
	if tx == nil || strings.TrimSpace(id) == "" || strings.TrimSpace(userID) == "" {
		return nil, ErrInvalidInput
	}

	var ch Challenge
	var actionStr string
	err := tx.QueryRowContext(ctx, `
		SELECT id, user_id, action_kind, credential_epoch, login_family_id,
		       target_email_norm, primary_method, COALESCE(allowed_secondary_methods, '{}'),
		       code_hash, delivery_channel, delivery_target_id,
		       send_count, failed_attempts, primary_verified_at, consumed_at,
		       expires_at, created_at, updated_at,
		       (expires_at <= clock_timestamp()) AS expired
		FROM account_change_challenges
		WHERE id = $1 AND user_id = $2
		FOR UPDATE`,
		id, userID,
	).Scan(
		&ch.ID, &ch.UserID, &actionStr, &ch.CredentialEpoch, &ch.LoginFamilyID,
		&ch.TargetEmailNorm, &ch.PrimaryMethod, pq.Array(&ch.AllowedSecondaryMethods),
		&ch.CodeHash, &ch.DeliveryChannel, &ch.DeliveryTargetID,
		&ch.SendCount, &ch.FailedAttempts, &ch.PrimaryVerifiedAt, &ch.ConsumedAt,
		&ch.ExpiresAt, &ch.CreatedAt, &ch.UpdatedAt,
		&ch.Expired,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChallengeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: load challenge for update: %w", err)
	}
	ch.ActionKind = ActionKind(actionStr)
	return &ch, nil
}

// RecordChallengePhoneSendTx records a phone secondary-MFA dispatch on a
// challenge without requiring a code_hash, enforcing send_count < 3 and a
// 30-second resend cooldown.
func RecordChallengePhoneSendTx(ctx context.Context, tx *sql.Tx, id, userID, deliveryTargetID string) error {
	if tx == nil || strings.TrimSpace(id) == "" || strings.TrimSpace(userID) == "" {
		return ErrInvalidInput
	}

	var (
		sendCount      int
		consumedAt     sql.NullTime
		expired        bool
		cooldownActive bool
	)
	err := tx.QueryRowContext(ctx, `
		SELECT send_count,
		       consumed_at,
		       (expires_at <= clock_timestamp()) AS expired,
		       (send_count > 0 AND updated_at > clock_timestamp() - interval '30 seconds') AS cooldown_active
		FROM account_change_challenges
		WHERE id = $1 AND user_id = $2
		FOR UPDATE`,
		id, userID,
	).Scan(&sendCount, &consumedAt, &expired, &cooldownActive)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrChallengeNotFound
	}
	if err != nil {
		return fmt.Errorf("accountrecovery: lock challenge for phone send: %w", err)
	}
	if consumedAt.Valid {
		return ErrChallengeConsumed
	}
	if expired {
		return ErrChallengeExpired
	}
	if sendCount >= MaxChallengeSends {
		return ErrChallengeSendLimit
	}
	if cooldownActive {
		return ErrChallengeSendCooldown
	}

	var target any
	if t := strings.TrimSpace(deliveryTargetID); t != "" {
		target = t
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET delivery_channel = 'phone',
		    delivery_target_id = $1,
		    send_count = send_count + 1,
		    updated_at = clock_timestamp()
		WHERE id = $2 AND user_id = $3`,
		target, id, userID,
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
	if ch.ConsumedAt.Valid {
		return ErrChallengeConsumed
	}
	if ch.Expired {
		return ErrChallengeExpired
	}
	if ch.FailedAttempts >= MaxChallengeFailedAttempts {
		return ErrChallengeExhausted
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET consumed_at = clock_timestamp(),
		    updated_at = clock_timestamp()
		WHERE id = $1 AND user_id = $2`,
		id, userID,
	)
	if err != nil {
		return fmt.Errorf("accountrecovery: consume challenge: %w", err)
	}
	return nil
}

// RecordChallengeCodeTx records a newly issued 32-byte SHA-256 code hash on a
// challenge, enforcing send_count < 3 and a 30-second cooldown between sends.
func RecordChallengeCodeTx(ctx context.Context, tx *sql.Tx, id, userID string, codeHash []byte, deliveryChannel, deliveryTargetID string) error {
	if tx == nil || strings.TrimSpace(id) == "" || strings.TrimSpace(userID) == "" || len(codeHash) != 32 {
		return ErrInvalidInput
	}

	var (
		sendCount      int
		consumedAt     sql.NullTime
		expired        bool
		cooldownActive bool
	)
	err := tx.QueryRowContext(ctx, `
		SELECT send_count,
		       consumed_at,
		       (expires_at <= clock_timestamp()) AS expired,
		       (send_count > 0 AND updated_at > clock_timestamp() - interval '30 seconds') AS cooldown_active
		FROM account_change_challenges
		WHERE id = $1 AND user_id = $2
		FOR UPDATE`,
		id, userID,
	).Scan(&sendCount, &consumedAt, &expired, &cooldownActive)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrChallengeNotFound
	}
	if err != nil {
		return fmt.Errorf("accountrecovery: lock challenge for send: %w", err)
	}
	if consumedAt.Valid {
		return ErrChallengeConsumed
	}
	if expired {
		return ErrChallengeExpired
	}
	if sendCount >= MaxChallengeSends {
		return ErrChallengeSendLimit
	}
	if cooldownActive {
		return ErrChallengeSendCooldown
	}

	var channel any
	if c := strings.TrimSpace(deliveryChannel); c != "" {
		channel = c
	}
	var target any
	if t := strings.TrimSpace(deliveryTargetID); t != "" {
		target = t
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET code_hash = $1,
		    delivery_channel = $2,
		    delivery_target_id = $3,
		    send_count = send_count + 1,
		    updated_at = clock_timestamp()
		WHERE id = $4 AND user_id = $5`,
		codeHash, channel, target, id, userID,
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
	if ch.ConsumedAt.Valid {
		return ErrChallengeConsumed
	}
	if ch.Expired {
		return ErrChallengeExpired
	}
	if ch.FailedAttempts >= MaxChallengeFailedAttempts {
		return ErrChallengeExhausted
	}
	if len(ch.CodeHash) != 32 {
		return ErrChallengeInvalidCode
	}

	if subtle.ConstantTimeCompare(ch.CodeHash, candidateCodeHash) != 1 {
		newAttempts := ch.FailedAttempts + 1
		_, err = tx.ExecContext(ctx, `
			UPDATE account_change_challenges
			SET failed_attempts = failed_attempts + 1,
			    updated_at = clock_timestamp()
			WHERE id = $1 AND user_id = $2`,
			id, userID,
		)
		if err != nil {
			return fmt.Errorf("accountrecovery: increment challenge failed attempts: %w", err)
		}
		if newAttempts >= MaxChallengeFailedAttempts {
			return ErrChallengeExhausted
		}
		return ErrChallengeInvalidCode
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET consumed_at = clock_timestamp(),
		    updated_at = clock_timestamp()
		WHERE id = $1 AND user_id = $2`,
		id, userID,
	)
	if err != nil {
		return fmt.Errorf("accountrecovery: consume challenge: %w", err)
	}
	return nil
}
