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

// BackupEmailSnap captures a verified backup email address at snapshot time.
type BackupEmailSnap struct {
	ID              string    `json:"id"`
	Email           string    `json:"email"`
	NormalizedEmail string    `json:"normalized_email"`
	VerifiedAt      time.Time `json:"verified_at"`
}

// WebAuthnCredSnap captures public-only WebAuthn credential metadata.
type WebAuthnCredSnap struct {
	ID             string   `json:"id"`
	CredentialID   []byte   `json:"credential_id"`
	PublicKey      []byte   `json:"public_key"`
	AAGUID         []byte   `json:"aaguid,omitempty"`
	SignCount      int64    `json:"sign_count"`
	CredentialName string   `json:"credential_name"`
	CredentialType string   `json:"credential_type"`
	Transports     []string `json:"transports"`
}

// SSOIdentitySnap captures a linked SSO identity record.
type SSOIdentitySnap struct {
	ID             string `json:"id"`
	Provider       string `json:"provider"`
	ProviderUserID string `json:"provider_user_id"`
	ProviderEmail  string `json:"provider_email"`
	IsRelayEmail   bool   `json:"is_relay_email"`
}

// SnapshotData holds the pre-change credential and factor snapshot for a user.
// Never log or serialize OldPasswordHash, WrappedPrivateKey, KeySalt, TOTPSecretEnc, TOTPSecretNonce,
// PhoneCiphertext, or PhoneNonce.
type SnapshotData struct {
	UserID              string
	TriggerKind         TriggerKind
	OldUsername         string
	OldPrimaryEmail     string
	OldPrimaryEmailNorm string
	OldPasswordHash     string
	// OldDescriptor is the split credential descriptor, null for a legacy one.
	OldDescriptor sql.NullString
	// WrappedPrivateKey and the fields after it are the E2EE key pair as the old
	// password wraps it. Without them the old password opens nothing. All are
	// nil or null for an account that has no keys yet.
	WrappedPrivateKey []byte
	KeySalt           []byte
	KeyDerivationAlg  sql.NullString
	PublicKey         []byte
	BackupEmails      []BackupEmailSnap
	MFAMethods        []string

	HasTOTP         bool
	TOTPSecretEnc   []byte
	TOTPSecretNonce []byte
	TOTPKeyVersion  sql.NullInt32
	TOTPLastStep    sql.NullInt64
	BackupCodesHash []string
	BackupCodesUsed []bool

	WebAuthnCreds []WebAuthnCredSnap

	HasPhone                  bool
	PhoneFactorID             sql.NullString
	PhoneFactorRevision       sql.NullString
	PhoneCiphertext           []byte
	PhoneNonce                []byte
	PhoneEncryptionKeyVersion sql.NullInt32
	PhoneDestinationDigest    sql.NullString
	PhoneSelectedRoute        sql.NullString

	SSOIdentities []SSOIdentitySnap
}

// CaptureInput identifies the user and trigger for CaptureSnapshotTx.
type CaptureInput struct {
	UserID      string
	TriggerKind TriggerKind
}

// CaptureSnapshotTx reads the user's current credentials and enrolled factors
// inside tx under the caller's existing users row lock.
func CaptureSnapshotTx(ctx context.Context, tx *sql.Tx, in CaptureInput) (*SnapshotData, error) {
	if tx == nil || strings.TrimSpace(in.UserID) == "" || !ValidTriggerKind(in.TriggerKind) {
		return nil, ErrInvalidInput
	}

	snap := &SnapshotData{
		UserID:          in.UserID,
		TriggerKind:     in.TriggerKind,
		BackupEmails:    []BackupEmailSnap{},
		MFAMethods:      []string{},
		BackupCodesHash: []string{},
		BackupCodesUsed: []bool{},
		WebAuthnCreds:   []WebAuthnCredSnap{},
		SSOIdentities:   []SSOIdentitySnap{},
	}

	err := tx.QueryRowContext(ctx, `
		SELECT username, COALESCE(email, ''), password_hash, credential_descriptor, COALESCE(mfa_methods, '{}')
		FROM users
		WHERE id = $1`, in.UserID,
	).Scan(&snap.OldUsername, &snap.OldPrimaryEmail, &snap.OldPasswordHash, &snap.OldDescriptor, pq.Array(&snap.MFAMethods))
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: capture user row: %w", err)
	}
	snap.OldPrimaryEmailNorm = strings.ToLower(strings.TrimSpace(snap.OldPrimaryEmail))

	if err := captureKeyPairTx(ctx, tx, snap); err != nil {
		return nil, err
	}
	if err := captureBackupEmailsTx(ctx, tx, snap); err != nil {
		return nil, err
	}
	if err := captureTOTPTx(ctx, tx, snap); err != nil {
		return nil, err
	}
	if err := captureWebAuthnTx(ctx, tx, snap); err != nil {
		return nil, err
	}
	if err := capturePhoneTx(ctx, tx, snap); err != nil {
		return nil, err
	}
	if err := captureSSOIdentitiesTx(ctx, tx, snap); err != nil {
		return nil, err
	}

	return snap, nil
}

func captureKeyPairTx(ctx context.Context, tx *sql.Tx, snap *SnapshotData) error {
	err := tx.QueryRowContext(ctx, `
		SELECT k.wrapped_private_key, k.key_derivation_salt, k.key_derivation_alg, p.public_key
		FROM user_keys k
		JOIN public_keys p ON p.user_id = k.user_id
		WHERE k.user_id = $1
		ORDER BY p.key_version DESC
		LIMIT 1`, snap.UserID,
	).Scan(&snap.WrappedPrivateKey, &snap.KeySalt, &snap.KeyDerivationAlg, &snap.PublicKey)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("accountrecovery: capture key pair: %w", err)
	}
	return nil
}

func captureBackupEmailsTx(ctx context.Context, tx *sql.Tx, snap *SnapshotData) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, email, normalized_email, verified_at
		FROM user_backup_emails
		WHERE user_id = $1 AND verified_at IS NOT NULL
		ORDER BY verified_at ASC, id ASC`, snap.UserID)
	if err != nil {
		return fmt.Errorf("accountrecovery: capture backup emails: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var b BackupEmailSnap
		if err := rows.Scan(&b.ID, &b.Email, &b.NormalizedEmail, &b.VerifiedAt); err != nil {
			return fmt.Errorf("accountrecovery: scan backup email: %w", err)
		}
		snap.BackupEmails = append(snap.BackupEmails, b)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("accountrecovery: iterate backup emails: %w", err)
	}
	return nil
}

func captureTOTPTx(ctx context.Context, tx *sql.Tx, snap *SnapshotData) error {
	var (
		secretEnc   []byte
		secretNonce []byte
		keyVersion  int32
		lastStep    sql.NullInt64
		codesHash   []string
		codesUsed   []bool
	)
	err := tx.QueryRowContext(ctx, `
		SELECT totp_secret_enc,
		       totp_secret_nonce,
		       key_version,
		       last_used_step,
		       COALESCE(backup_codes_hash, '{}'),
		       COALESCE(backup_codes_used, '{}')
		FROM user_mfa_totp
		WHERE user_id = $1 AND enabled AND confirmed`, snap.UserID,
	).Scan(&secretEnc, &secretNonce, &keyVersion, &lastStep, pq.Array(&codesHash), pq.Array(&codesUsed))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("accountrecovery: capture totp factor: %w", err)
	}

	snap.HasTOTP = true
	snap.TOTPSecretEnc = secretEnc     // pragma: allowlist secret -- factor columns, not a credential
	snap.TOTPSecretNonce = secretNonce // pragma: allowlist secret -- factor columns, not a credential
	snap.TOTPKeyVersion = sql.NullInt32{Int32: keyVersion, Valid: true}
	snap.TOTPLastStep = lastStep
	snap.BackupCodesHash = codesHash
	snap.BackupCodesUsed = codesUsed
	return nil
}

func captureWebAuthnTx(ctx context.Context, tx *sql.Tx, snap *SnapshotData) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, credential_id, public_key, aaguid, sign_count,
		       credential_name, credential_type, COALESCE(transports, '{}')
		FROM user_mfa_webauthn
		WHERE user_id = $1
		ORDER BY created_at ASC, id ASC`, snap.UserID)
	if err != nil {
		return fmt.Errorf("accountrecovery: capture webauthn credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var w WebAuthnCredSnap
		if err := rows.Scan(
			&w.ID, &w.CredentialID, &w.PublicKey, &w.AAGUID, &w.SignCount,
			&w.CredentialName, &w.CredentialType, pq.Array(&w.Transports),
		); err != nil {
			return fmt.Errorf("accountrecovery: scan webauthn credential: %w", err)
		}
		snap.WebAuthnCreds = append(snap.WebAuthnCreds, w)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("accountrecovery: iterate webauthn credentials: %w", err)
	}
	return nil
}

func capturePhoneTx(ctx context.Context, tx *sql.Tx, snap *SnapshotData) error {
	var (
		factorID    string
		factorRev   string
		ciphertext  []byte
		nonce       []byte
		encKeyVer   int32
		destDigest  string
		selectedRte string
	)
	err := tx.QueryRowContext(ctx, `
		SELECT factor_id, factor_revision, phone_ciphertext, phone_nonce,
		       encryption_key_version, destination_digest, selected_route
		FROM user_mfa_phone_factors
		WHERE user_id = $1 AND enabled = TRUE`, snap.UserID,
	).Scan(&factorID, &factorRev, &ciphertext, &nonce, &encKeyVer, &destDigest, &selectedRte)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("accountrecovery: capture phone factor: %w", err)
	}

	snap.HasPhone = true
	snap.PhoneFactorID = sql.NullString{String: factorID, Valid: true}
	snap.PhoneFactorRevision = sql.NullString{String: factorRev, Valid: true}
	snap.PhoneCiphertext = ciphertext
	snap.PhoneNonce = nonce
	snap.PhoneEncryptionKeyVersion = sql.NullInt32{Int32: encKeyVer, Valid: true}
	snap.PhoneDestinationDigest = sql.NullString{String: destDigest, Valid: true}
	snap.PhoneSelectedRoute = sql.NullString{String: selectedRte, Valid: true}
	return nil
}

func captureSSOIdentitiesTx(ctx context.Context, tx *sql.Tx, snap *SnapshotData) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, provider, provider_user_id, provider_email, is_relay_email
		FROM user_sso_identities
		WHERE user_id = $1
		ORDER BY created_at ASC, id ASC`, snap.UserID)
	if err != nil {
		return fmt.Errorf("accountrecovery: capture sso identities: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var s SSOIdentitySnap
		if err := rows.Scan(&s.ID, &s.Provider, &s.ProviderUserID, &s.ProviderEmail, &s.IsRelayEmail); err != nil {
			return fmt.Errorf("accountrecovery: scan sso identity: %w", err)
		}
		snap.SSOIdentities = append(snap.SSOIdentities, s)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("accountrecovery: iterate sso identities: %w", err)
	}
	return nil
}

func insertSnapshotTx(
	ctx context.Context,
	tx *sql.Tx,
	snap *SnapshotData,
	newEmail, newEmailNorm string,
) (string, error) {
	backupJSON, err := json.Marshal(snap.BackupEmails)
	if err != nil {
		return "", fmt.Errorf("accountrecovery: marshal backup emails snapshot: %w", err)
	}
	webauthnJSON, err := json.Marshal(snap.WebAuthnCreds)
	if err != nil {
		return "", fmt.Errorf("accountrecovery: marshal webauthn snapshot: %w", err)
	}
	ssoJSON, err := json.Marshal(snap.SSOIdentities)
	if err != nil {
		return "", fmt.Errorf("accountrecovery: marshal sso snapshot: %w", err)
	}

	var (
		totpEnc   any
		totpNonce any
		totpVer   any
		totpStep  any
	)
	if snap.HasTOTP {
		totpEnc = snap.TOTPSecretEnc
		totpNonce = snap.TOTPSecretNonce
		totpVer = snap.TOTPKeyVersion
		totpStep = snap.TOTPLastStep
	}

	var (
		phoneID     any
		phoneRev    any
		phoneCipher any
		phoneNonce  any
		phoneVer    any
		phoneDigest any
		phoneRoute  any
	)
	if snap.HasPhone {
		phoneID = snap.PhoneFactorID
		phoneRev = snap.PhoneFactorRevision
		phoneCipher = snap.PhoneCiphertext
		phoneNonce = snap.PhoneNonce
		phoneVer = snap.PhoneEncryptionKeyVersion
		phoneDigest = snap.PhoneDestinationDigest
		phoneRoute = snap.PhoneSelectedRoute
	}

	var snapID string
	err = tx.QueryRowContext(ctx, `
		INSERT INTO account_recovery_snapshots (
			user_id, trigger_kind,
			old_username, new_username,
			old_primary_email, new_primary_email,
			old_primary_email_norm, new_primary_email_norm,
			old_password_hash, old_wrapped_private_key,
			backup_emails_snapshot, mfa_methods_snapshot,
			totp_secret_enc, totp_secret_nonce, totp_key_version, totp_last_used_step,
			backup_codes_hash, backup_codes_used,
			webauthn_credentials_snapshot,
			phone_factor_id, phone_factor_revision, phone_ciphertext, phone_nonce,
			phone_encryption_key_version, phone_destination_digest, phone_selected_route,
			sso_identities_snapshot, old_credential_descriptor,
			old_key_derivation_salt, old_key_derivation_alg, old_public_key,
			expires_at, created_at
		) VALUES (
			$1, $2,
			$3, $4,
			$5, $6,
			$7, $8,
			$9, $10,
			$11::jsonb, $12,
			$13, $14, $15, $16,
			$17, $18,
			$19::jsonb,
			$20, $21, $22, $23,
			$24, $25, $26,
			$27::jsonb, $28,
			$29, $30, $31,
			clock_timestamp() + interval '24 hours', clock_timestamp()
		)
		RETURNING id`,
		snap.UserID, string(snap.TriggerKind),
		snap.OldUsername, snap.OldUsername,
		snap.OldPrimaryEmail, newEmail,
		snap.OldPrimaryEmailNorm, newEmailNorm,
		snap.OldPasswordHash, snap.WrappedPrivateKey,
		string(backupJSON), pq.Array(snap.MFAMethods),
		totpEnc, totpNonce, totpVer, totpStep,
		pq.Array(snap.BackupCodesHash), pq.Array(snap.BackupCodesUsed),
		string(webauthnJSON),
		phoneID, phoneRev, phoneCipher, phoneNonce,
		phoneVer, phoneDigest, phoneRoute,
		string(ssoJSON), snap.OldDescriptor,
		snap.KeySalt, snap.KeyDerivationAlg, snap.PublicKey,
	).Scan(&snapID)
	if err != nil {
		return "", fmt.Errorf("accountrecovery: insert recovery snapshot: %w", err)
	}
	return snapID, nil
}
