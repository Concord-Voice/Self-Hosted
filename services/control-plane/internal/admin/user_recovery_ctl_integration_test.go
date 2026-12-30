package admin

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunIssueUserRecoveryCLI_Integration(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	userID := uuid.New()
	username := "cli_rec_" + userID.String()[:8]
	_, err := db.Exec(
		`INSERT INTO users (id, email, username, password_hash, email_verified)
		 VALUES ($1, NULL, $2, 'test-hash', FALSE)`,
		userID, username,
	)
	require.NoError(t, err)

	var stdout, stderr bytes.Buffer
	code := runAdminCtl(context.Background(), adminCtlDeps{
		db:           db,
		instanceType: config.InstanceTypeSelfHosted,
		audit:        NewAuditLog(db),
		stdout:       &stdout,
		stderr:       &stderr,
	}, []string{verbIssueUserRecovery, "--username", username, "--ttl", "10m"})
	require.Equal(t, 0, code, "stderr=%s", stderr.String())

	out := stdout.String()
	var token string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "recovery_token=") {
			token = strings.TrimPrefix(line, "recovery_token=")
		}
	}
	require.NotEmpty(t, token, "stdout must contain recovery_token=<tok>")

	// Audit log must record the issuance without storing the plaintext token.
	var detail string
	err = db.QueryRow(
		`SELECT detail::text FROM admin_audit_log WHERE event_type = $1 ORDER BY id DESC LIMIT 1`,
		eventUserRecoveryCLI,
	).Scan(&detail)
	require.NoError(t, err)
	assert.Contains(t, detail, userID.String())
	assert.NotContains(t, detail, token)

	// Token must be redeemable once via ConsumeLocalRecoveryToken.
	gotUID, _, err := auth.ConsumeLocalRecoveryToken(context.Background(), db, username, token)
	require.NoError(t, err)
	assert.Equal(t, userID.String(), gotUID)

	_, _, err = auth.ConsumeLocalRecoveryToken(context.Background(), db, username, token)
	require.ErrorIs(t, err, auth.ErrLocalRecoveryTokenInvalid)
}
