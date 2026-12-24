package accountguard

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// MatureSetupCredentialsTx sets the initial sign-up credentials' maturity to
// setupTime (spec §6.16: password, verified primary email, and enrolled
// possession factors mature together upon initial setup completion).
func MatureSetupCredentialsTx(ctx context.Context, tx *sql.Tx, userID string, setupTime time.Time) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE users
		SET password_matures_at = $1,
		    email_matures_at    = $1
		WHERE id = $2
	`, setupTime, userID); err != nil {
		return fmt.Errorf("mature setup user credentials: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE user_mfa_totp
		SET matures_at = $1
		WHERE user_id = $2 AND enabled AND confirmed
	`, setupTime, userID); err != nil {
		return fmt.Errorf("mature setup totp: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE user_mfa_webauthn
		SET matures_at = $1
		WHERE user_id = $2
	`, setupTime, userID); err != nil {
		return fmt.Errorf("mature setup webauthn: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE user_backup_emails
		SET matures_at = $1
		WHERE user_id = $2 AND verified_at IS NOT NULL
	`, setupTime, userID); err != nil {
		return fmt.Errorf("mature setup backup emails: %w", err)
	}
	return nil
}

// InsertBackupEmailTx inserts a pending backup email row with paired
// enrolment provenance (enrolled_at + enrol_class) per migration 000189/000260.
func InsertBackupEmailTx(ctx context.Context, tx *sql.Tx, userID, rawEmail, normalized, mailboxKey string, enrolClass int) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, enrolled_at, enrol_class)
		VALUES ($1, $2, $3, $4, NOW(), $5)
		RETURNING id::text
	`, userID, rawEmail, normalized, mailboxKey, enrolClass).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("insert backup email: %w", err)
	}
	return id, nil
}

// VerifyBackupEmailTx marks a pending backup email verified and stamps its
// maturity window via accountguard_maturity_stamp().
func VerifyBackupEmailTx(ctx context.Context, tx *sql.Tx, backupID, userID, normalized string) (int64, error) {
	res, err := tx.ExecContext(ctx, `
		UPDATE user_backup_emails
		SET verified_at = NOW(),
		    matures_at = accountguard_maturity_stamp()
		WHERE id = $1 AND user_id = $2 AND normalized_email = $3 AND verified_at IS NULL
	`, backupID, userID, normalized)
	if err != nil {
		return 0, fmt.Errorf("verify backup email: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("verify backup email rows: %w", err)
	}
	return affected, nil
}
