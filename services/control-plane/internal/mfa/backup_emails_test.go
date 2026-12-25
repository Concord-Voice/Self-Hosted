package mfa_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountguard"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackupEmailsAndMaturity(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "backupemail")

	t.Run("list returns empty slice initially", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/mfa/backup-emails", nil)
		req.Header.Set("Authorization", "Bearer "+user.AccessToken)
		w := httptest.NewRecorder()
		ts.Router.ServeHTTP(w, req)

		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			BackupEmails []interface{} `json:"backup_emails"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Empty(t, body.BackupEmails)
	})

	t.Run("verified backup email matures via MatureSetupCredentialsTx and sets email MFA target", func(t *testing.T) {
		email := "backup-" + user.ID[:8] + "@test.concord.chat"
		var backupID string
		err := ts.DB.QueryRow(`
			INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at)
			VALUES ($1, $2, $3, $3, NOW())
			RETURNING id
		`, user.ID, email, email).Scan(&backupID)
		require.NoError(t, err)

		tx, err := ts.DB.BeginTx(context.Background(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()

		require.NoError(t, accountguard.MatureSetupCredentialsTx(context.Background(), tx, user.ID, time.Now()))
		require.NoError(t, tx.Commit())

		var maturesAt time.Time
		err = ts.DB.QueryRow(`SELECT matures_at FROM user_backup_emails WHERE id = $1`, backupID).Scan(&maturesAt)
		require.NoError(t, err)
		assert.False(t, maturesAt.After(time.Now().Add(time.Second)), "matures_at should be <= NOW() after MatureSetupCredentialsTx")

		// Missing password is rejected by step-up gate (403).
		noPassReq := httptest.NewRequest(http.MethodPut, "/api/v1/mfa/email-target", strings.NewReader(`{"target_id":"`+backupID+`"}`))
		noPassReq.Header.Set("Content-Type", "application/json")
		noPassReq.Header.Set("Authorization", "Bearer "+user.AccessToken)
		noPassW := httptest.NewRecorder()
		ts.Router.ServeHTTP(noPassW, noPassReq)
		assert.Equal(t, http.StatusForbidden, noPassW.Code, noPassW.Body.String())

		// Valid password updates users.email_mfa_target_id.
		payload := `{"target_id":"` + backupID + `","password":"` + testhelpers.TestAuthPlaintext + `"}`
		req := httptest.NewRequest(http.MethodPut, "/api/v1/mfa/email-target", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+user.AccessToken)
		w := httptest.NewRecorder()
		ts.Router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())

		var gotTarget *string
		err = ts.DB.QueryRow(`SELECT email_mfa_target_id FROM users WHERE id = $1`, user.ID).Scan(&gotTarget)
		require.NoError(t, err)
		require.NotNil(t, gotTarget)
		assert.Equal(t, backupID, *gotTarget)
	})
}
