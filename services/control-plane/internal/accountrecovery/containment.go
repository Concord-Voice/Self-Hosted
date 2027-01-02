package accountrecovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
)

const (
	// ErrCodeRecoveryContainmentFailed is the uniform Step 1 error code (Principle 7).
	ErrCodeRecoveryContainmentFailed = "recovery_containment_failed"
	// ErrMsgRecoveryContainmentFailed is the uniform Step 1 error message (Principle 7).
	ErrMsgRecoveryContainmentFailed = "Unable to start account recovery."
	// ErrCodeAccountInRecovery is returned when normal access is denied during in_recovery.
	ErrCodeAccountInRecovery = "account_in_recovery"
	// ErrCodeRecoveryUnavailableNoChannel is returned when zero pre-change channels exist.
	ErrCodeRecoveryUnavailableNoChannel = "recovery_unavailable_no_channel"
)

var (
	// ErrContainmentFailed is returned for every Step 1 containment failure class.
	ErrContainmentFailed = errors.New("recovery containment failed")
	// ErrSnapshotNotFound indicates no active unconsumed snapshot matched
	// (unexpired outside StateInRecovery, or any unconsumed snapshot while
	// the account is in StateInRecovery).
	ErrSnapshotNotFound = errors.New("account recovery snapshot not found")
)

// SnapshotRow mirrors an account_recovery_snapshots row together with its decoded data.
type SnapshotRow struct {
	ID                  string
	UserID              string
	TriggerKind         TriggerKind
	NewPrimaryEmail     string
	NewPrimaryEmailNorm string
	ExpiresAt           time.Time
	ConsumedAt          sql.NullTime
	CreatedAt           time.Time
	Data                SnapshotData
}

// IsInRecovery reports whether userID is currently in StateInRecovery.
func IsInRecovery(ctx context.Context, db *sql.DB, userID string) (bool, error) {
	if db == nil || strings.TrimSpace(userID) == "" {
		return false, ErrInvalidInput
	}
	var inRecovery bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM account_recovery_states
			WHERE user_id = $1 AND state = 'in_recovery'
		)`, userID,
	).Scan(&inRecovery)
	if err != nil {
		return false, fmt.Errorf("accountrecovery: check in_recovery state: %w", err)
	}
	return inRecovery, nil
}

// IsInRecoveryTx reports whether userID is currently in StateInRecovery within tx.
func IsInRecoveryTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	if tx == nil || strings.TrimSpace(userID) == "" {
		return false, ErrInvalidInput
	}
	var inRecovery bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM account_recovery_states
			WHERE user_id = $1 AND state = 'in_recovery'
		)`, userID,
	).Scan(&inRecovery)
	if err != nil {
		return false, fmt.Errorf("accountrecovery: check in_recovery state tx: %w", err)
	}
	return inRecovery, nil
}

func scanSnapshotRow(row *sql.Row) (SnapshotRow, error) {
	var (
		sr           SnapshotRow
		triggerStr   string
		backupJSON   []byte
		webauthnJSON []byte
		ssoJSON      []byte
	)
	err := row.Scan(
		&sr.ID, &sr.UserID, &triggerStr,
		&sr.Data.OldUsername, &sr.Data.OldPrimaryEmail, &sr.NewPrimaryEmail,
		&sr.Data.OldPrimaryEmailNorm, &sr.NewPrimaryEmailNorm,
		&sr.Data.OldPasswordHash, &sr.Data.OldDescriptor,
		&sr.Data.WrappedPrivateKey, &sr.Data.KeySalt,
		&sr.Data.KeyDerivationAlg, &sr.Data.PublicKey,
		&backupJSON, pq.Array(&sr.Data.MFAMethods),
		&sr.Data.TOTPSecretEnc, &sr.Data.TOTPSecretNonce, &sr.Data.TOTPKeyVersion, &sr.Data.TOTPLastStep,
		pq.Array(&sr.Data.BackupCodesHash), pq.Array(&sr.Data.BackupCodesUsed),
		&webauthnJSON,
		&sr.Data.PhoneFactorID, &sr.Data.PhoneFactorRevision, &sr.Data.PhoneCiphertext, &sr.Data.PhoneNonce,
		&sr.Data.PhoneEncryptionKeyVersion, &sr.Data.PhoneDestinationDigest, &sr.Data.PhoneSelectedRoute,
		&ssoJSON,
		&sr.ExpiresAt, &sr.ConsumedAt, &sr.CreatedAt,
	)
	if err != nil {
		return SnapshotRow{}, err
	}
	sr.TriggerKind = TriggerKind(triggerStr)
	sr.Data.UserID = sr.UserID
	sr.Data.TriggerKind = sr.TriggerKind
	sr.Data.HasTOTP = len(sr.Data.TOTPSecretEnc) > 0 && sr.Data.TOTPKeyVersion.Valid
	sr.Data.HasPhone = sr.Data.PhoneFactorID.Valid && len(sr.Data.PhoneCiphertext) > 0
	if err := decodeSnapshotJSON(backupJSON, webauthnJSON, ssoJSON, &sr.Data); err != nil {
		return SnapshotRow{}, err
	}
	return sr, nil
}

func decodeSnapshotJSON(backupJSON, webauthnJSON, ssoJSON []byte, data *SnapshotData) error {
	if len(backupJSON) > 0 {
		if err := json.Unmarshal(backupJSON, &data.BackupEmails); err != nil {
			return fmt.Errorf("accountrecovery: unmarshal backup emails snapshot: %w", err)
		}
	}
	if len(webauthnJSON) > 0 {
		if err := json.Unmarshal(webauthnJSON, &data.WebAuthnCreds); err != nil {
			return fmt.Errorf("accountrecovery: unmarshal webauthn snapshot: %w", err)
		}
	}
	if len(ssoJSON) > 0 {
		if err := json.Unmarshal(ssoJSON, &data.SSOIdentities); err != nil {
			return fmt.Errorf("accountrecovery: unmarshal sso snapshot: %w", err)
		}
	}
	return nil
}

// LoadEarliestActiveSnapshotTx returns the earliest unconsumed snapshot in the
// active recovery chain for userID. Unconsumed snapshots remain usable past
// expires_at while the account is in StateInRecovery; all other states require
// an unexpired snapshot.
func LoadEarliestActiveSnapshotTx(ctx context.Context, tx *sql.Tx, userID string) (SnapshotRow, error) {
	if tx == nil || strings.TrimSpace(userID) == "" {
		return SnapshotRow{}, ErrInvalidInput
	}
	row := tx.QueryRowContext(ctx, `
		SELECT
			s.id, s.user_id, s.trigger_kind,
			s.old_username, s.old_primary_email, s.new_primary_email,
			s.old_primary_email_norm, s.new_primary_email_norm,
			s.old_password_hash, s.old_credential_descriptor,
			s.old_wrapped_private_key, s.old_key_derivation_salt,
			s.old_key_derivation_alg, s.old_public_key,
			s.backup_emails_snapshot, COALESCE(s.mfa_methods_snapshot, '{}'),
			s.totp_secret_enc, s.totp_secret_nonce, s.totp_key_version, s.totp_last_used_step,
			COALESCE(s.backup_codes_hash, '{}'), COALESCE(s.backup_codes_used, '{}'),
			s.webauthn_credentials_snapshot,
			s.phone_factor_id, s.phone_factor_revision, s.phone_ciphertext, s.phone_nonce,
			s.phone_encryption_key_version, s.phone_destination_digest, s.phone_selected_route,
			s.sso_identities_snapshot,
			s.expires_at, s.consumed_at, s.created_at
		FROM account_recovery_snapshots s
		LEFT JOIN account_recovery_states ars ON ars.user_id = s.user_id
		WHERE s.user_id = $1
		  AND s.consumed_at IS NULL
		  AND (
			s.expires_at > clock_timestamp()
			OR (
				ars.state = 'in_recovery'
				AND (s.expires_at > ars.recovery_started_at OR s.id = ars.containment_snapshot_id)
			)
		  )
		ORDER BY s.created_at ASC, s.id ASC
		LIMIT 1`, userID)
	sr, err := scanSnapshotRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SnapshotRow{}, ErrSnapshotNotFound
	}
	if err != nil {
		return SnapshotRow{}, fmt.Errorf("accountrecovery: load earliest active snapshot: %w", err)
	}
	return sr, nil
}

// LoadActiveSnapshotByOldEmailTx returns the earliest unconsumed snapshot
// matching normalizedOldEmail for a user in recovery_eligible or in_recovery
// state. Unconsumed snapshots remain usable past expires_at while the account
// is in StateInRecovery; recovery_eligible requires an unexpired snapshot.
func LoadActiveSnapshotByOldEmailTx(ctx context.Context, tx *sql.Tx, normalizedOldEmail string) (userID string, snap SnapshotRow, found bool, err error) {
	norm := strings.ToLower(strings.TrimSpace(normalizedOldEmail))
	if tx == nil || norm == "" {
		return "", SnapshotRow{}, false, ErrInvalidInput
	}
	row := tx.QueryRowContext(ctx, `
		SELECT
			s.id, s.user_id, s.trigger_kind,
			s.old_username, s.old_primary_email, s.new_primary_email,
			s.old_primary_email_norm, s.new_primary_email_norm,
			s.old_password_hash, s.old_credential_descriptor,
			s.old_wrapped_private_key, s.old_key_derivation_salt,
			s.old_key_derivation_alg, s.old_public_key,
			s.backup_emails_snapshot, COALESCE(s.mfa_methods_snapshot, '{}'),
			s.totp_secret_enc, s.totp_secret_nonce, s.totp_key_version, s.totp_last_used_step,
			COALESCE(s.backup_codes_hash, '{}'), COALESCE(s.backup_codes_used, '{}'),
			s.webauthn_credentials_snapshot,
			s.phone_factor_id, s.phone_factor_revision, s.phone_ciphertext, s.phone_nonce,
			s.phone_encryption_key_version, s.phone_destination_digest, s.phone_selected_route,
			s.sso_identities_snapshot,
			s.expires_at, s.consumed_at, s.created_at
		FROM account_recovery_snapshots s
		JOIN account_recovery_states ars ON ars.user_id = s.user_id
		WHERE s.old_primary_email_norm = $1
		  AND s.consumed_at IS NULL
		  AND (
			s.expires_at > clock_timestamp()
			OR (
				ars.state = 'in_recovery'
				AND (s.expires_at > ars.recovery_started_at OR s.id = ars.containment_snapshot_id)
			)
		  )
		  AND ars.state IN ('recovery_eligible', 'in_recovery')
		ORDER BY s.created_at ASC, s.id ASC
		LIMIT 1`, norm)
	sr, err := scanSnapshotRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return "", SnapshotRow{}, false, nil
	}
	if err != nil {
		return "", SnapshotRow{}, false, fmt.Errorf("accountrecovery: load active snapshot by old email: %w", err)
	}
	return sr.UserID, sr, true, nil
}

// ConstantWorkFailure executes dummyVerifyFn unconditionally to keep timing
// uniform across failure paths, then returns ErrContainmentFailed.
func ConstantWorkFailure(dummyVerifyFn func()) error {
	if dummyVerifyFn != nil {
		dummyVerifyFn()
	}
	return ErrContainmentFailed
}

// EnterInRecoveryInput defines the parameters for atomically transitioning an
// account into StateInRecovery.
type EnterInRecoveryInput struct {
	UserID               string
	SnapshotID           string
	DeviceCredentialHash []byte
	Reason               string
	RequiredChannels     []CrucibleChannel
	IdentifierHMAC       []byte
	CredentialEpoch      string
	PreChangeEpoch       string
	AnomalyHMACKey       []byte
	OriginIP             string
	UserAgent            string
	UsersRowLocked       bool
}

// EnterInRecoveryResult returns the minted containment portal session and token.
type EnterInRecoveryResult struct {
	PortalSession    PortalSession
	PortalToken      string
	RequiredChannels []CrucibleChannel
}

// EnterInRecoveryTx atomically enters StateInRecovery following the canonical
// lock order (users -> account_recovery_states -> account_recovery_snapshots),
// revokes all active refresh tokens, mints a containment portal session, and
// resets the containment attempt budget.
func EnterInRecoveryTx(ctx context.Context, tx *sql.Tx, in EnterInRecoveryInput) (EnterInRecoveryResult, error) {
	if tx == nil || strings.TrimSpace(in.UserID) == "" || strings.TrimSpace(in.SnapshotID) == "" {
		return EnterInRecoveryResult{}, ErrInvalidInput
	}
	if len(in.DeviceCredentialHash) != 32 {
		return EnterInRecoveryResult{}, ErrInvalidInput
	}

	if !in.UsersRowLocked {
		var uid string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE`, in.UserID).Scan(&uid); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return EnterInRecoveryResult{}, ErrContainmentFailed
			}
			return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: lock user for containment: %w", err)
		}
	}

	var currentState string
	if err := tx.QueryRowContext(ctx, `
		SELECT state FROM account_recovery_states WHERE user_id = $1 FOR UPDATE`, in.UserID,
	).Scan(&currentState); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return EnterInRecoveryResult{}, ErrContainmentFailed
		}
		return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: lock state for containment: %w", err)
	}

	// On initial entry into in_recovery, consume any already-expired unconsumed
	// snapshots from prior unrecovered windows so relaxing expiry during
	// in_recovery cannot resurrect a dead snapshot ahead of the active chain.
	// SELECT ... FOR UPDATE above only takes ROW SHARE (compatible with SHARE),
	// so upgrade to ROW EXCLUSIVE on account_recovery_states before updating
	// account_recovery_snapshots to prevent AB-BA deadlocks with mfa-rekey.
	if State(currentState) != StateInRecovery {
		if _, err := tx.ExecContext(ctx, `LOCK TABLE account_recovery_states IN ROW EXCLUSIVE MODE`); err != nil {
			return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: lock recovery states for containment: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE account_recovery_snapshots
			SET consumed_at = clock_timestamp()
			WHERE user_id = $1
			  AND consumed_at IS NULL
			  AND expires_at <= clock_timestamp()`, in.UserID,
		); err != nil {
			return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: consume expired prior snapshots: %w", err)
		}
	}

	var snapID string
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM account_recovery_snapshots
		WHERE id = $1 AND user_id = $2 AND consumed_at IS NULL
		FOR UPDATE`, in.SnapshotID, in.UserID,
	).Scan(&snapID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return EnterInRecoveryResult{}, ErrSnapshotNotFound
		}
		return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: lock snapshot for containment: %w", err)
	}

	reqCh := make([]string, 0, len(in.RequiredChannels))
	for _, ch := range in.RequiredChannels {
		reqCh = append(reqCh, string(ch))
	}

	reason := strings.TrimSpace(in.Reason)
	if len(reason) > 64 {
		reason = reason[:64]
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET state = 'in_recovery',
		    recovery_started_at = COALESCE(recovery_started_at, clock_timestamp()),
		    containment_snapshot_id = $2,
		    containment_device_hash = $3,
		    containment_reason = NULLIF($4, ''),
		    crucible_stage = 'pending_channels',
		    crucible_passed_at = NULL,
		    crucible_required_channels = $5,
		    crucible_channels_verified = '{}',
		    remediation_completed_at = NULL,
		    post_recovery_until = NULL,
		    updated_at = clock_timestamp()
		WHERE user_id = $1`,
		in.UserID, snapID, in.DeviceCredentialHash, reason, pq.Array(reqCh),
	); err != nil {
		return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: update state to in_recovery: %w", err)
	}

	if _, err := CaptureSessionAnomaliesTx(ctx, tx, in.UserID, snapID, in.PreChangeEpoch, time.Now().UTC(), in.AnomalyHMACKey); err != nil {
		return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: capture session anomalies: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = clock_timestamp()
		WHERE user_id = $1 AND revoked_at IS NULL`, in.UserID,
	); err != nil {
		return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: revoke refresh tokens: %w", err)
	}

	ps, rawToken, err := CreatePortalSessionTx(ctx, tx, CreatePortalSessionInput{
		UserID:               in.UserID,
		SnapshotID:           snapID,
		DeviceCredentialHash: in.DeviceCredentialHash,
		CredentialEpoch:      in.CredentialEpoch,
		Purpose:              PortalPurposeContainment,
		OriginIP:             in.OriginIP,
		UserAgent:            in.UserAgent,
	})
	if err != nil {
		return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: create containment portal session: %w", err)
	}

	if len(in.IdentifierHMAC) == 32 {
		if err := ResetBudgetTx(ctx, tx, in.IdentifierHMAC, in.DeviceCredentialHash, BudgetScopeContainment); err != nil {
			return EnterInRecoveryResult{}, fmt.Errorf("accountrecovery: reset containment budget: %w", err)
		}
	}

	return EnterInRecoveryResult{
		PortalSession:    ps,
		PortalToken:      rawToken,
		RequiredChannels: in.RequiredChannels,
	}, nil
}
