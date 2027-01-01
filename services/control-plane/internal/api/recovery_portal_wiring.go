//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope.
package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/oauth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/argon2"
)

const (
	recoveryHMACSalt       = "concordvoice:recovery:v1"
	recoveryHMACInfo       = "concordvoice:account-recovery:hmac-key:v1\x01"
	recoveryCodeTTLMin     = 15
	recoveryPhoneConsent   = "recovery_restore"
	recoverySSOStatePrefix = "recovery_sso_state:"
)

type recoverySSOStateRecord struct {
	Provider      string `json:"provider"`
	ExpectedNonce string `json:"expected_nonce"`
	CodeChallenge string `json:"code_challenge"`
}

// deriveRecoveryHMACKey derives a dedicated, domain-separated 32-byte HMAC key
// from jwtSecret using an HKDF-SHA256 extract/expand step.
func deriveRecoveryHMACKey(jwtSecret string) []byte {
	extract := hmac.New(sha256.New, []byte(recoveryHMACSalt))
	extract.Write([]byte(jwtSecret))
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write([]byte(recoveryHMACInfo))
	return expand.Sum(nil)
}

// runDummyArgon2Work executes a real Argon2id computation using
// auth.DefaultParams() so uniformContainmentFail and crucibleFail always incur
// a constant-work timing floor.
func runDummyArgon2Work() {
	p := auth.DefaultParams()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return
	}
	_ = argon2.IDKey([]byte("dummy-recovery-password"), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)
}

func recoveryDescriptorLookup(ctx context.Context, authHandler *auth.Handler, normalizedOldEmail string, snap *accountrecovery.SnapshotRow) (any, error) {
	if snap != nil && snap.Data.OldDescriptor.Valid && snap.Data.OldDescriptor.String != "" {
		return snap.Data.OldDescriptor.String, nil
	}
	if authHandler == nil {
		return "", errors.New("recovery descriptor lookup unavailable")
	}
	realm, keys, err := authHandler.CredentialKeys(ctx)
	if err != nil {
		return "", fmt.Errorf("recovery descriptor keys: %w", err)
	}
	return keys.SyntheticDescriptor(realm, normalizedOldEmail).String(), nil
}

func verifyRecoveryOldPassword(_ context.Context, snap accountrecovery.SnapshotData, oldPassword string) bool {
	if snap.OldPasswordHash == "" || oldPassword == "" {
		return false
	}
	ok, err := auth.VerifyPassword(oldPassword, snap.OldPasswordHash)
	return err == nil && ok
}

func verifyRecoveryPreChangeMFATx(ctx context.Context, tx *sql.Tx, keyring *mfa.Keyring, snap accountrecovery.SnapshotRow, method, code string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case string(accountrecovery.CrucibleChannelTOTP):
		return verifyRecoverySnapshotTOTPTx(ctx, tx, keyring, snap, code)
	case string(accountrecovery.CrucibleChannelBackupCode):
		return verifyRecoverySnapshotBackupCodeTx(ctx, tx, snap, code)
	default:
		return false, nil
	}
}

func verifyRecoverySnapshotTOTPTx(ctx context.Context, tx *sql.Tx, keyring *mfa.Keyring, snap accountrecovery.SnapshotRow, code string) (bool, error) {
	data := snap.Data
	if keyring == nil || !data.HasTOTP || len(data.TOTPSecretEnc) == 0 || len(data.TOTPSecretNonce) == 0 || !data.TOTPKeyVersion.Valid {
		return false, nil
	}
	secret, err := keyring.Open(data.TOTPSecretEnc, data.TOTPSecretNonce, int(data.TOTPKeyVersion.Int32))
	if err != nil {
		return false, fmt.Errorf("recovery decrypt snapshot TOTP: %w", err)
	}
	step, ok := mfa.MatchCodeStep(string(secret), code)
	if !ok {
		return false, nil
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE account_recovery_snapshots
		SET totp_last_used_step = $1
		WHERE id = $2 AND (totp_last_used_step IS NULL OR totp_last_used_step < $1)`,
		step, snap.ID,
	)
	if err != nil {
		return false, fmt.Errorf("recovery record snapshot TOTP step: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("recovery snapshot TOTP rows affected: %w", err)
	}
	return n == 1, nil
}

func verifyRecoverySnapshotBackupCodeTx(ctx context.Context, tx *sql.Tx, snap accountrecovery.SnapshotRow, code string) (bool, error) {
	if len(snap.Data.BackupCodesHash) == 0 {
		return false, nil
	}
	idx, ok, err := mfa.VerifyBackupCode(ctx, code, snap.Data.BackupCodesHash, snap.Data.BackupCodesUsed)
	if err != nil {
		return false, fmt.Errorf("recovery verify snapshot backup code: %w", err)
	}
	if !ok {
		return false, nil
	}
	pgIdx := idx + 1 // PostgreSQL arrays are 1-indexed.
	res, err := tx.ExecContext(ctx, `
		UPDATE account_recovery_snapshots
		SET backup_codes_used[$1] = TRUE
		WHERE id = $2 AND NOT COALESCE(backup_codes_used[$1], FALSE)`,
		pgIdx, snap.ID,
	)
	if err != nil {
		return false, fmt.Errorf("recovery consume snapshot backup code: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("recovery snapshot backup code rows affected: %w", err)
	}
	return n == 1, nil
}

func rotateRecoveryEpochAndRevokeTx(ctx context.Context, tx *sql.Tx, credFence *credepoch.Fence, userID string) (string, error) {
	if credFence == nil {
		return "", errors.New("recovery credential fence unavailable")
	}
	parsedUID, err := uuid.Parse(userID)
	if err != nil {
		return "", fmt.Errorf("recovery parse user id: %w", err)
	}
	barrier, err := loginfamily.AcquireWriterBarrierTx(ctx, tx)
	if err != nil {
		return "", fmt.Errorf("recovery acquire writer barrier: %w", err)
	}
	locked, err := loginfamily.LockUsersTx(ctx, tx, barrier, []uuid.UUID{parsedUID}, loginfamily.UserNoKeyUpdate)
	if err != nil {
		return "", fmt.Errorf("recovery lock user for epoch rotation: %w", err)
	}
	userAuth, err := locked.ForUser(parsedUID)
	if err != nil {
		return "", fmt.Errorf("recovery user authority: %w", err)
	}
	var previous string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, userID).Scan(&previous); err != nil {
		return "", fmt.Errorf("recovery read prior credential epoch: %w", err)
	}
	targets, err := loginfamily.CaptureEpochTargetsTx(ctx, tx, userAuth, previous)
	if err != nil {
		return "", fmt.Errorf("recovery capture login families: %w", err)
	}
	op, err := credFence.Begin(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("recovery begin credential epoch rotation: %w", err)
	}
	owner, err := op.RotateTx(ctx, tx)
	if err != nil {
		op.Rollback(ctx)
		return "", fmt.Errorf("recovery rotate credential epoch: %w", err)
	}
	if _, err := loginfamily.RevokeFamiliesForEpochTx(ctx, tx, targets, owner); err != nil {
		op.Rollback(ctx)
		return "", fmt.Errorf("recovery revoke login families: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		op.Rollback(ctx)
		return "", fmt.Errorf("recovery revoke refresh tokens: %w", err)
	}
	return op.NewEpochValue(), nil
}

func postCommitRecoveryEvict(ctx context.Context, rdb *redis.Client, hub *websocket.Hub, log *logger.Logger, userID string) {
	if err := middleware.SetInRecoveryMarker(ctx, rdb, userID, true); err != nil && log != nil {
		log.Warn("failed to set in-recovery Redis marker", "error", err)
	}
	if hub == nil {
		return
	}
	parsedID, err := uuid.Parse(userID)
	if err != nil {
		if log != nil {
			log.Warn("failed to parse user ID for WS disconnect during recovery", "error", err)
		}
		return
	}
	hub.DisconnectUserContext(ctx, parsedID)
}

func postCommitRecoveryClearMarker(ctx context.Context, rdb *redis.Client, log *logger.Logger, userID string) {
	if err := middleware.SetInRecoveryMarker(ctx, rdb, userID, false); err != nil && log != nil {
		log.Warn("failed to clear in-recovery Redis marker", "error", err)
	}
}

// verifyRecoverySSOReauth delegates fresh OIDC re-authentication verification
// to oauth.VerifyRecoverySSOReauth with server-side OIDC state binding and zero
// trust_sso_security bypass.
func verifyRecoverySSOReauth(ctx context.Context, rdb *redis.Client, instanceType string, registry *oauth.Registry, snap accountrecovery.SnapshotData, in accountrecovery.VerifySSOReauthInput) (bool, error) {
	if registry == nil || rdb == nil {
		return false, nil
	}
	state := strings.TrimSpace(in.State)
	if state == "" {
		return false, nil
	}
	providerName := strings.TrimSpace(strings.ToLower(in.Provider))
	provider, err := registry.Get(providerName)
	if err != nil {
		return false, nil //nolint:nilerr // Unknown/unconfigured provider fails closed as (false, nil).
	}
	stateSum := sha256.Sum256([]byte(state))
	key := recoverySSOStatePrefix + hex.EncodeToString(stateSum[:])
	raw, err := rdb.GetDel(ctx, key).Result()
	if err != nil {
		return false, nil //nolint:nilerr // Missing/expired/replayed state or Redis error fails closed as (false, nil).
	}
	var rec recoverySSOStateRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return false, nil //nolint:nilerr // Malformed state record fails closed as (false, nil).
	}
	recProvider := strings.TrimSpace(strings.ToLower(rec.Provider))
	if recProvider == "" || subtle.ConstantTimeCompare([]byte(recProvider), []byte(providerName)) != 1 {
		return false, nil
	}
	identities := make([]oauth.RecoverySSOIdentityTuple, len(snap.SSOIdentities))
	for i, s := range snap.SSOIdentities {
		identities[i] = oauth.RecoverySSOIdentityTuple{
			ID:             s.ID,
			Provider:       s.Provider,
			ProviderUserID: s.ProviderUserID,
		}
	}
	_, err = oauth.VerifyRecoverySSOReauth(ctx, oauth.RecoverySSOReauthInput{
		InstanceType:       instanceType,
		ProviderName:       providerName,
		ExpectedProvider:   recProvider,
		Provider:           provider,
		IDToken:            in.IDToken,
		Nonce:              in.Nonce,
		ExpectedNonce:      rec.ExpectedNonce,
		CodeChallenge:      rec.CodeChallenge,
		CodeVerifier:       in.CodeVerifier,
		SnapshotIdentities: identities,
	})
	if err != nil {
		return false, nil //nolint:nilerr // Verification failure fails closed as (false, nil).
	}
	return true, nil
}

func sendRecoveryChannelCode(_ context.Context, emailSvc *email.Service, channel accountrecovery.CrucibleChannel, snap accountrecovery.SnapshotData, code string) error {
	switch channel {
	case accountrecovery.CrucibleChannelPrimaryEmail:
		return sendRecoveryEmailCode(emailSvc, snap.OldPrimaryEmail, code)
	case accountrecovery.CrucibleChannelBackupEmail:
		if len(snap.BackupEmails) == 0 {
			return errors.New("recovery backup email missing from snapshot")
		}
		return sendRecoveryEmailCode(emailSvc, snap.BackupEmails[0].Email, code)
	case accountrecovery.CrucibleChannelPhone:
		return errors.New("recovery phone raw OTP send unavailable")
	default:
		return fmt.Errorf("unsupported recovery channel: %s", channel)
	}
}

func sendRecoveryEmailCode(emailSvc *email.Service, addr, code string) error {
	if emailSvc == nil {
		return errors.New("recovery email service unavailable")
	}
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return errors.New("recovery email address missing from snapshot")
	}
	return emailSvc.SendRecoveryCode(trimmed, code, recoveryCodeTTLMin)
}

func remediateRecoveryEmailTx(ctx context.Context, tx *sql.Tx, userID string, snap accountrecovery.SnapshotData, restorePrimary, restoreBackup bool) error {
	if restorePrimary {
		trimmed := strings.TrimSpace(snap.OldPrimaryEmail)
		emailVal := sql.NullString{String: trimmed, Valid: trimmed != ""}
		if _, err := tx.ExecContext(ctx, `
			UPDATE users
			SET email = $1,
			    email_verified = CASE WHEN $1 IS NOT NULL THEN TRUE ELSE email_verified END,
			    updated_at = NOW()
			WHERE id = $2`, emailVal, userID,
		); err != nil {
			return fmt.Errorf("recovery restore primary email: %w", err)
		}
	}
	if !restoreBackup {
		return nil
	}
	for _, b := range snap.BackupEmails {
		norm := strings.ToLower(strings.TrimSpace(b.NormalizedEmail))
		if norm == "" {
			norm = strings.ToLower(strings.TrimSpace(b.Email))
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_backup_emails (id, user_id, email, normalized_email, mailbox_key, verified_at)
			VALUES ($1, $2, $3, $4, $4, $5)
			ON CONFLICT (id) DO NOTHING`,
			b.ID, userID, b.Email, norm, b.VerifiedAt,
		); err != nil {
			return fmt.Errorf("recovery restore backup email: %w", err)
		}
	}
	return nil
}

func remediateRecoveryPhoneTx(ctx context.Context, tx *sql.Tx, userID string, snap accountrecovery.SnapshotData, restore bool) error {
	if !restore || !snap.HasPhone || !snap.PhoneFactorID.Valid || !snap.PhoneFactorRevision.Valid ||
		!snap.PhoneEncryptionKeyVersion.Valid || !snap.PhoneDestinationDigest.Valid || !snap.PhoneSelectedRoute.Valid {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_mfa_phone_factors (
			factor_id, user_id, phone_ciphertext, phone_nonce, encryption_key_version,
			destination_digest, factor_revision, enabled, consent_version, consented_at,
			selected_route, enabled_at, disabled_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, $8, NOW(), $9, NOW(), NULL, NOW())
		ON CONFLICT (user_id) DO UPDATE SET
			factor_id = EXCLUDED.factor_id,
			phone_ciphertext = EXCLUDED.phone_ciphertext,
			phone_nonce = EXCLUDED.phone_nonce,
			encryption_key_version = EXCLUDED.encryption_key_version,
			destination_digest = EXCLUDED.destination_digest,
			factor_revision = EXCLUDED.factor_revision,
			enabled = TRUE,
			consent_version = EXCLUDED.consent_version,
			consented_at = EXCLUDED.consented_at,
			selected_route = EXCLUDED.selected_route,
			enabled_at = NOW(),
			disabled_at = NULL,
			updated_at = NOW()`,
		snap.PhoneFactorID.String,
		userID,
		snap.PhoneCiphertext,
		snap.PhoneNonce,
		snap.PhoneEncryptionKeyVersion.Int32,
		snap.PhoneDestinationDigest.String,
		snap.PhoneFactorRevision.String,
		recoveryPhoneConsent,
		snap.PhoneSelectedRoute.String,
	); err != nil {
		return fmt.Errorf("recovery restore phone factor: %w", err)
	}
	return nil
}

func remediateRecoveryPasswordTx(ctx context.Context, tx *sql.Tx, credFence *credepoch.Fence, in accountrecovery.RemediatePasswordInput) (string, error) {
	hash, err := auth.HashPassword(in.NewPassword)
	if err != nil {
		return "", fmt.Errorf("recovery hash password: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`, hash, in.UserID); err != nil {
		return "", fmt.Errorf("recovery update password hash: %w", err)
	}
	if in.ResetE2EE {
		if err := users.ResetKeyMaterialForRecoveryTx(ctx, tx, in.UserID, in.WrappedPrivateKey, in.KeyDerivationSalt, in.KeyDerivationAlg, in.PublicKey); err != nil {
			return "", fmt.Errorf("recovery reset e2ee key material: %w", err)
		}
	} else if len(in.WrappedPrivateKey) > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_keys
			SET wrapped_private_key = $1, key_derivation_salt = $2, key_derivation_alg = $3, updated_at = NOW()
			WHERE user_id = $4`,
			in.WrappedPrivateKey, in.KeyDerivationSalt, in.KeyDerivationAlg, in.UserID,
		); err != nil {
			return "", fmt.Errorf("recovery rewrap user_keys: %w", err)
		}
	}
	return rotateRecoveryEpochAndRevokeTx(ctx, tx, credFence, in.UserID)
}

func buildRecoveryPortalHandler(w recoveryPortalWiring) *accountrecovery.PortalHandler {
	instanceType := w.cfg.InstanceType
	var registry *oauth.Registry
	if w.oauthHandler != nil {
		registry = w.oauthHandler.Registry()
	}
	return accountrecovery.NewPortalHandler(accountrecovery.PortalHandlerDeps{
		DB:      w.db,
		HMACKey: deriveRecoveryHMACKey(w.cfg.JWTSecret),
		DescriptorLookup: func(ctx context.Context, normalizedOldEmail string, snap *accountrecovery.SnapshotRow) (any, error) {
			return recoveryDescriptorLookup(ctx, w.authHandler, normalizedOldEmail, snap)
		},
		VerifyOldPassword: verifyRecoveryOldPassword,
		VerifyPreChangeMFA: func(ctx context.Context, tx *sql.Tx, snap accountrecovery.SnapshotRow, method, code string) (bool, error) {
			return verifyRecoveryPreChangeMFATx(ctx, tx, w.mfaKeyring, snap, method, code)
		},
		VerifySSOReauth: func(ctx context.Context, snap accountrecovery.SnapshotData, in accountrecovery.VerifySSOReauthInput) (bool, error) {
			return verifyRecoverySSOReauth(ctx, w.redis, instanceType, registry, snap, in)
		},
		SendChannelCode: func(ctx context.Context, channel accountrecovery.CrucibleChannel, snap accountrecovery.SnapshotData, code string) error {
			return sendRecoveryChannelCode(ctx, w.emailSvc, channel, snap, code)
		},
		RotateEpochAndRevoke: func(ctx context.Context, tx *sql.Tx, userID string) (string, error) {
			return rotateRecoveryEpochAndRevokeTx(ctx, tx, w.credFence, userID)
		},
		PostCommitEvict: func(ctx context.Context, userID string) {
			postCommitRecoveryEvict(ctx, w.redis, w.hub, w.log, userID)
		},
		PostCommitClearMarker: func(ctx context.Context, userID string) {
			postCommitRecoveryClearMarker(ctx, w.redis, w.log, userID)
		},
		RemediateEmail: remediateRecoveryEmailTx,
		RemediatePhone: remediateRecoveryPhoneTx,
		RemediatePassword: func(ctx context.Context, tx *sql.Tx, in accountrecovery.RemediatePasswordInput) (string, error) {
			return remediateRecoveryPasswordTx(ctx, tx, w.credFence, in)
		},
		EmitEvent: func(reason, outcome, severity, route, evidenceRef string) {
			if w.securityEvents == nil {
				return
			}
			w.securityEvents.Emit(context.Background(), securityevent.Event{
				EventType:     securityevent.EventAuthentication,
				Outcome:       securityevent.Outcome(outcome),
				Severity:      securityevent.Severity(severity),
				ReasonCode:    securityevent.ReasonCode(reason),
				AuthMethod:    securityevent.AuthRecovery,
				RouteTemplate: securityevent.RouteTemplate(route),
				EvidenceRef:   evidenceRef,
			})
		},
		DummyArgon2Work: runDummyArgon2Work,
		SecureCookies:   w.cfg.Environment == "production",
	})
}
