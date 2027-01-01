package accountrecovery

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"
)

// CrucibleChannel identifies the closed channel vocabulary for
// account_recovery_crucible_challenges.
type CrucibleChannel string

// Supported Authentication Crucible channels.
const (
	CrucibleChannelPrimaryEmail CrucibleChannel = "primary_email"
	CrucibleChannelBackupEmail  CrucibleChannel = "backup_email"
	CrucibleChannelPhone        CrucibleChannel = "phone"
	CrucibleChannelTOTP         CrucibleChannel = "totp"
	CrucibleChannelWebAuthn     CrucibleChannel = "webauthn"
	CrucibleChannelBackupCode   CrucibleChannel = "backup_code"
	CrucibleChannelOldPassword  CrucibleChannel = "old_password"
)

// ErrNoRecoveryChannel is returned when a snapshot has no primary email,
// backup email, or phone number available for Crucible verification.
var ErrNoRecoveryChannel = errors.New("no recovery channel available")

// ValidCrucibleChannel reports whether c is in the closed CrucibleChannel set.
func ValidCrucibleChannel(c CrucibleChannel) bool {
	switch c {
	case CrucibleChannelPrimaryEmail,
		CrucibleChannelBackupEmail,
		CrucibleChannelPhone,
		CrucibleChannelTOTP,
		CrucibleChannelWebAuthn,
		CrucibleChannelBackupCode,
		CrucibleChannelOldPassword:
		return true
	default:
		return false
	}
}

// ComputeRequiredChannels returns the out-of-band channels required for Step 4a.
// Multiple backup emails collapse to a single backup_email channel.
// When only primary_email exists, it returns [primary_email] (documented fail-open).
// When zero channels exist (nullable self-hosted email with no backup/phone),
// it fails closed with ErrNoRecoveryChannel.
func ComputeRequiredChannels(snap SnapshotData) ([]CrucibleChannel, error) {
	channels := make([]CrucibleChannel, 0, 3)
	if strings.TrimSpace(snap.OldPrimaryEmail) != "" {
		channels = append(channels, CrucibleChannelPrimaryEmail)
	}
	if len(snap.BackupEmails) > 0 {
		channels = append(channels, CrucibleChannelBackupEmail)
	}
	if snap.HasPhone {
		channels = append(channels, CrucibleChannelPhone)
	}
	if len(channels) == 0 {
		return nil, ErrNoRecoveryChannel
	}
	return channels, nil
}

// ComputeRequiredNonChannelMFACount returns the number of distinct non-email,
// non-phone MFA families (0, 1, or 2) enrolled in the snapshot.
// backup_code maps to the totp family via CanonicalFactorFamily so they never
// double-count.
func ComputeRequiredNonChannelMFACount(snap SnapshotData) int {
	families := make(map[string]struct{}, 2)
	if snap.HasTOTP || len(snap.BackupCodesHash) > 0 {
		families["totp"] = struct{}{}
	}
	if len(snap.WebAuthnCreds) > 0 {
		families["webauthn"] = struct{}{}
	}
	for _, raw := range snap.MFAMethods {
		fam := CanonicalFactorFamily(raw)
		if fam == "totp" || fam == "webauthn" {
			families[fam] = struct{}{}
		}
	}
	return len(families)
}

// CheckDeviceMatchesContainment compares two 32-byte device credential hashes
// in constant time.
func CheckDeviceMatchesContainment(expectedHash, presentedHash []byte) bool {
	if len(expectedHash) != 32 || len(presentedHash) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(expectedHash, presentedHash) == 1
}

// CrucibleChallenge mirrors a row in account_recovery_crucible_challenges.
type CrucibleChallenge struct {
	ID                string
	UserID            string
	PortalSessionID   string
	SnapshotID        string
	Channel           CrucibleChannel
	DestinationDigest sql.NullString
	SendCount         int
	FailedAttempts    int
	VerifiedAt        sql.NullTime
	ConsumedAt        sql.NullTime
	ExpiresAt         time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// CreateCrucibleChallengeInput describes a crucible channel challenge send.
type CreateCrucibleChallengeInput struct {
	UserID            string
	PortalSessionID   string
	SnapshotID        string
	Channel           CrucibleChannel
	DestinationDigest string
	TTL               time.Duration
}

// CreateCrucibleChannelChallengeTx creates or resends a 6-digit OTP challenge
// for a crucible channel, enforcing ChallengeSendCooldown and MaxChallengeSends.
// The raw code is returned for delivery and only its SHA-256 hash is stored.
func CreateCrucibleChannelChallengeTx(ctx context.Context, tx *sql.Tx, in CreateCrucibleChallengeInput) (CrucibleChallenge, string, error) {
	if tx == nil ||
		strings.TrimSpace(in.UserID) == "" ||
		strings.TrimSpace(in.PortalSessionID) == "" ||
		strings.TrimSpace(in.SnapshotID) == "" ||
		!ValidCrucibleChannel(in.Channel) {
		return CrucibleChallenge{}, "", ErrInvalidInput
	}

	ttl := in.TTL
	if ttl <= 0 {
		ttl = DefaultChallengeTTL
	}

	code, err := GenerateSixDigitCode()
	if err != nil {
		return CrucibleChallenge{}, "", err
	}
	codeSum := sha256.Sum256([]byte(code))

	locked, err := lockCrucibleChallengesTx(ctx, tx, in.PortalSessionID, in.Channel)
	if err != nil {
		return CrucibleChallenge{}, "", err
	}
	if locked.totalFailed >= MaxChallengeFailedAttempts {
		return CrucibleChallenge{}, "", ErrChallengeExhausted
	}
	if locked.totalSends >= MaxChallengeSends {
		return CrucibleChallenge{}, "", ErrChallengeSendLimit
	}
	if locked.hasLatest && locked.latest.usable {
		if locked.latest.cooldownActive {
			return CrucibleChallenge{}, "", ErrChallengeSendCooldown
		}
		updated, err := updateCrucibleChallengeSendTx(ctx, tx, locked.latest.row.ID, codeSum[:], in.DestinationDigest, ttl)
		if err != nil {
			return CrucibleChallenge{}, "", err
		}
		return updated, code, nil
	}

	inserted, err := insertCrucibleChallengeTx(ctx, tx, in, codeSum[:], ttl)
	if err != nil {
		return CrucibleChallenge{}, "", err
	}
	return inserted, code, nil
}

type lockedCrucibleChallenge struct {
	row            CrucibleChallenge
	usable         bool
	cooldownActive bool
}

type lockedCrucibleChallengeSummary struct {
	latest      lockedCrucibleChallenge
	hasLatest   bool
	totalSends  int
	totalFailed int
}

func lockCrucibleChallengesTx(ctx context.Context, tx *sql.Tx, sessionID string, channel CrucibleChannel) (lockedCrucibleChallengeSummary, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, user_id, portal_session_id, snapshot_id, channel, destination_digest,
		       send_count, failed_attempts, verified_at, consumed_at,
		       expires_at, created_at, updated_at,
		       (expires_at <= clock_timestamp()) AS expired,
		       (send_count > 0 AND updated_at > clock_timestamp() - ($3 * interval '1 millisecond')) AS cooldown_active
		FROM account_recovery_crucible_challenges
		WHERE portal_session_id = $1 AND channel = $2
		ORDER BY created_at DESC, id DESC
		FOR UPDATE`,
		sessionID, string(channel), ChallengeSendCooldown.Milliseconds(),
	)
	if err != nil {
		return lockedCrucibleChallengeSummary{}, fmt.Errorf("accountrecovery: lock crucible challenge: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var summary lockedCrucibleChallengeSummary
	for rows.Next() {
		var (
			cur      lockedCrucibleChallenge
			chanStr  string
			expired  bool
			consumed sql.NullTime
		)
		if err := rows.Scan(
			&cur.row.ID, &cur.row.UserID, &cur.row.PortalSessionID, &cur.row.SnapshotID,
			&chanStr, &cur.row.DestinationDigest,
			&cur.row.SendCount, &cur.row.FailedAttempts, &cur.row.VerifiedAt, &consumed,
			&cur.row.ExpiresAt, &cur.row.CreatedAt, &cur.row.UpdatedAt,
			&expired, &cur.cooldownActive,
		); err != nil {
			return lockedCrucibleChallengeSummary{}, fmt.Errorf("accountrecovery: scan crucible challenge: %w", err)
		}
		cur.row.Channel = CrucibleChannel(chanStr)
		cur.row.ConsumedAt = consumed
		cur.usable = !consumed.Valid && !expired && cur.row.FailedAttempts < MaxChallengeFailedAttempts
		summary.totalSends += cur.row.SendCount
		summary.totalFailed += cur.row.FailedAttempts
		if !summary.hasLatest && !consumed.Valid {
			summary.latest = cur
			summary.hasLatest = true
		}
	}
	if err := rows.Err(); err != nil {
		return lockedCrucibleChallengeSummary{}, fmt.Errorf("accountrecovery: iterate crucible challenges: %w", err)
	}
	return summary, nil
}

func updateCrucibleChallengeSendTx(ctx context.Context, tx *sql.Tx, id string, codeHash []byte, destDigest string, ttl time.Duration) (CrucibleChallenge, error) {
	var ch CrucibleChallenge
	var chanStr string
	err := tx.QueryRowContext(ctx, `
		UPDATE account_recovery_crucible_challenges
		SET code_hash = $2,
		    destination_digest = COALESCE($3, destination_digest),
		    send_count = send_count + 1,
		    expires_at = clock_timestamp() + ($4 * interval '1 millisecond'),
		    updated_at = clock_timestamp()
		WHERE id = $1
		RETURNING id, user_id, portal_session_id, snapshot_id, channel, destination_digest,
		          send_count, failed_attempts, verified_at, consumed_at,
		          expires_at, created_at, updated_at`,
		id, codeHash, nullableTrimmed(destDigest), ttl.Milliseconds(),
	).Scan(
		&ch.ID, &ch.UserID, &ch.PortalSessionID, &ch.SnapshotID,
		&chanStr, &ch.DestinationDigest,
		&ch.SendCount, &ch.FailedAttempts, &ch.VerifiedAt, &ch.ConsumedAt,
		&ch.ExpiresAt, &ch.CreatedAt, &ch.UpdatedAt,
	)
	if err != nil {
		return CrucibleChallenge{}, fmt.Errorf("accountrecovery: update crucible challenge send: %w", err)
	}
	ch.Channel = CrucibleChannel(chanStr)
	return ch, nil
}

func insertCrucibleChallengeTx(ctx context.Context, tx *sql.Tx, in CreateCrucibleChallengeInput, codeHash []byte, ttl time.Duration) (CrucibleChallenge, error) {
	var ch CrucibleChallenge
	var chanStr string
	err := tx.QueryRowContext(ctx, `
		INSERT INTO account_recovery_crucible_challenges (
			user_id, portal_session_id, snapshot_id, channel,
			destination_digest, code_hash, send_count, failed_attempts,
			expires_at, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4,
			$5, $6, 1, 0,
			clock_timestamp() + ($7 * interval '1 millisecond'),
			clock_timestamp(), clock_timestamp()
		)
		RETURNING id, user_id, portal_session_id, snapshot_id, channel, destination_digest,
		          send_count, failed_attempts, verified_at, consumed_at,
		          expires_at, created_at, updated_at`,
		in.UserID, in.PortalSessionID, in.SnapshotID, string(in.Channel),
		nullableTrimmed(in.DestinationDigest), codeHash, ttl.Milliseconds(),
	).Scan(
		&ch.ID, &ch.UserID, &ch.PortalSessionID, &ch.SnapshotID,
		&chanStr, &ch.DestinationDigest,
		&ch.SendCount, &ch.FailedAttempts, &ch.VerifiedAt, &ch.ConsumedAt,
		&ch.ExpiresAt, &ch.CreatedAt, &ch.UpdatedAt,
	)
	if err != nil {
		return CrucibleChallenge{}, fmt.Errorf("accountrecovery: insert crucible challenge: %w", err)
	}
	ch.Channel = CrucibleChannel(chanStr)
	return ch, nil
}

// VerifyCrucibleChannelCodeTx verifies code against the latest unconsumed
// crucible challenge for (sessionID, channel) using constant-time comparison.
func VerifyCrucibleChannelCodeTx(ctx context.Context, tx *sql.Tx, sessionID string, channel CrucibleChannel, code string) error {
	if tx == nil || strings.TrimSpace(sessionID) == "" || !ValidCrucibleChannel(channel) {
		return ErrInvalidInput
	}

	var (
		id             string
		codeHash       []byte
		failedAttempts int
		consumedAt     sql.NullTime
		expired        bool
	)
	err := tx.QueryRowContext(ctx, `
		SELECT id, code_hash, failed_attempts, consumed_at,
		       (expires_at <= clock_timestamp()) AS expired
		FROM account_recovery_crucible_challenges
		WHERE portal_session_id = $1 AND channel = $2 AND consumed_at IS NULL
		ORDER BY created_at DESC, id DESC
		LIMIT 1
		FOR UPDATE`,
		sessionID, string(channel),
	).Scan(&id, &codeHash, &failedAttempts, &consumedAt, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrChallengeNotFound
	}
	if err != nil {
		return fmt.Errorf("accountrecovery: load crucible challenge for verify: %w", err)
	}
	if err := challengeUsable(consumedAt.Valid, expired, failedAttempts); err != nil {
		return err
	}
	if len(codeHash) != 32 {
		return ErrChallengeInvalidCode
	}

	candidate := sha256.Sum256([]byte(strings.TrimSpace(code)))
	if subtle.ConstantTimeCompare(codeHash, candidate[:]) != 1 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE account_recovery_crucible_challenges
			SET failed_attempts = failed_attempts + 1,
			    updated_at = clock_timestamp()
			WHERE id = $1`, id,
		); err != nil {
			return fmt.Errorf("accountrecovery: increment crucible failed attempts: %w", err)
		}
		if failedAttempts+1 >= MaxChallengeFailedAttempts {
			return ErrChallengeExhausted
		}
		return ErrChallengeInvalidCode
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE account_recovery_crucible_challenges
		SET verified_at = clock_timestamp(),
		    consumed_at = clock_timestamp(),
		    updated_at = clock_timestamp()
		WHERE id = $1`, id,
	); err != nil {
		return fmt.Errorf("accountrecovery: consume crucible challenge: %w", err)
	}
	return nil
}

// RecordCrucibleFactorVerifiedTx records a verified crucible channel or factor
// on account_recovery_states. Once all requiredChannels, old_password, and
// requiredMFACount distinct non-channel MFA families are verified, it advances
// crucible_stage to 'channels_verified' and marks the portal session verified.
func RecordCrucibleFactorVerifiedTx(
	ctx context.Context,
	tx *sql.Tx,
	userID, portalSessionID string,
	channel CrucibleChannel,
	requiredChannels []CrucibleChannel,
	requiredMFACount int,
) (bool, error) {
	if tx == nil ||
		strings.TrimSpace(userID) == "" ||
		strings.TrimSpace(portalSessionID) == "" ||
		!ValidCrucibleChannel(channel) {
		return false, ErrInvalidInput
	}

	var verified []string
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(crucible_channels_verified, '{}')
		FROM account_recovery_states
		WHERE user_id = $1
		FOR UPDATE`, userID,
	).Scan(pq.Array(&verified)); err != nil {
		return false, fmt.Errorf("accountrecovery: lock state for crucible verify: %w", err)
	}

	chStr := string(channel)
	if !slices.Contains(verified, chStr) {
		verified = append(verified, chStr)
	}

	passed := isCrucibleComplete(verified, requiredChannels, requiredMFACount)
	if passed {
		if _, err := tx.ExecContext(ctx, `
			UPDATE account_recovery_states
			SET crucible_channels_verified = $2,
			    crucible_stage = 'channels_verified',
			    crucible_passed_at = COALESCE(crucible_passed_at, clock_timestamp()),
			    updated_at = clock_timestamp()
			WHERE user_id = $1`,
			userID, pq.Array(verified),
		); err != nil {
			return false, fmt.Errorf("accountrecovery: mark crucible passed: %w", err)
		}
		if err := MarkPortalSessionCrucibleVerifiedTx(ctx, tx, portalSessionID); err != nil {
			return false, fmt.Errorf("accountrecovery: mark portal session crucible verified: %w", err)
		}
		return true, nil
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET crucible_channels_verified = $2,
		    updated_at = clock_timestamp()
		WHERE user_id = $1`,
		userID, pq.Array(verified),
	); err != nil {
		return false, fmt.Errorf("accountrecovery: update crucible verified channels: %w", err)
	}
	return false, nil
}

func isCrucibleComplete(verified []string, requiredChannels []CrucibleChannel, requiredMFACount int) bool {
	if !slices.Contains(verified, string(CrucibleChannelOldPassword)) {
		return false
	}
	for _, req := range requiredChannels {
		if !slices.Contains(verified, string(req)) {
			return false
		}
	}
	if requiredMFACount <= 0 {
		return true
	}
	mfaFamilies := make(map[string]struct{}, 2)
	for _, v := range verified {
		fam := CanonicalFactorFamily(v)
		if fam == "totp" || fam == "webauthn" {
			mfaFamilies[fam] = struct{}{}
		}
	}
	return len(mfaFamilies) >= requiredMFACount
}
