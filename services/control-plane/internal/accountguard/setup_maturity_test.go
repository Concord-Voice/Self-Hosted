package accountguard_test

import (
	"context"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountguard"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupMaturityAndBackupEmailTx(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()

	userID := testdb.CreateUser(t, db).String()
	ctx := context.Background()

	// Seed TOTP and WebAuthn rows for MatureSetupCredentialsTx.
	_, err := db.Exec(`
		INSERT INTO user_mfa_totp (user_id, totp_secret_enc, totp_secret_nonce, enabled, confirmed)
		VALUES ($1, $2, $3, TRUE, TRUE)
	`, userID, []byte("enc"), []byte("nonce"))
	require.NoError(t, err)

	_, err = db.Exec(`
		INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key)
		VALUES ($1, $2, $3)
	`, userID, []byte("cred-1"), []byte("pk-1"))
	require.NoError(t, err)

	// InsertBackupEmailTx + VerifyBackupEmailTx.
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	backupID, err := accountguard.InsertBackupEmailTx(ctx, tx, userID, "Backup@Example.Test", "backup@example.test", "backup@example.test", 1)
	require.NoError(t, err)
	require.NotEmpty(t, backupID)

	affected, err := accountguard.VerifyBackupEmailTx(ctx, tx, backupID, userID, "backup@example.test")
	require.NoError(t, err)
	assert.EqualValues(t, 1, affected)

	// Second call returns 0 affected because verified_at is already set.
	affectedAgain, err := accountguard.VerifyBackupEmailTx(ctx, tx, backupID, userID, "backup@example.test")
	require.NoError(t, err)
	assert.EqualValues(t, 0, affectedAgain)

	// MatureSetupCredentialsTx sets maturity across users, totp, webauthn, and backup emails.
	setupTime := time.Now().Add(-time.Minute).UTC()
	require.NoError(t, accountguard.MatureSetupCredentialsTx(ctx, tx, userID, setupTime))
	require.NoError(t, tx.Commit())

	var maturesAt time.Time
	require.NoError(t, db.QueryRow(`SELECT matures_at FROM user_backup_emails WHERE id = $1`, backupID).Scan(&maturesAt))
	assert.WithinDuration(t, setupTime, maturesAt, time.Second)

	// Error paths on rolled-back tx.
	closedTx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	require.NoError(t, closedTx.Rollback())
	_, err = accountguard.InsertBackupEmailTx(ctx, closedTx, userID, "a@b.test", "a@b.test", "a@b.test", 1)
	assert.Error(t, err)
	_, err = accountguard.VerifyBackupEmailTx(ctx, closedTx, backupID, userID, "backup@example.test")
	assert.Error(t, err)
	assert.Error(t, accountguard.MatureSetupCredentialsTx(ctx, closedTx, userID, setupTime))
}
