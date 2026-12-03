package admin_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/hostagent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// The operator sees every key the import will trust, by its exported ID and
// label, followed by the one-key reminder.
func TestAdminCtl_ExportAgentAuthorizerListsEveryCredential(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)
	username := uniqueAdminUsername("agent-export-lines")
	created, err := repo.CreatePending(ctx, username, "private-password-hash")
	require.NoError(t, err)
	registerAdminCleanup(t, db, created.ID)
	require.NoError(t, repo.SetStatus(ctx, created.ID, admin.StatusActive))
	const shortLabel = "YubiKey desk"
	longLabel := "root\x1b\u202E!" + strings.Repeat("é", 65)
	wantLongLabel := "root??!" + strings.Repeat("é", 60)
	for _, c := range []struct{ id, label string }{{"b-login-key", shortLabel}, {"a-action-key", longLabel}} {
		_, err := repo.AddCredential(ctx, admin.AdminCredential{
			AdminID: created.ID, CredentialID: []byte(c.id), PublicKey: []byte{1},
			AAGUID: make([]byte, 16), CredentialName: c.label, SignCount: 1,
		})
		require.NoError(t, err)
	}

	var stdout, stderr bytes.Buffer
	code := admin.RunAdminCtlWithStderrForTest(ctx, db, rdb, &stdout, &stderr, testEnrollBaseURL,
		[]string{"export-agent-authorizer", "--username", username})
	require.Equal(t, 0, code, "stderr: %s", stderr.String())

	lines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
	require.Len(t, lines, 4, stderr.String())
	payload := bytes.TrimSuffix(stdout.Bytes(), []byte{'\n'})
	digest := sha256.Sum256(payload)
	require.Equal(t, "Authorizer export SHA-256: "+hex.EncodeToString(digest[:]), lines[0])
	var exported hostagent.AuthorizerImport
	require.NoError(t, json.Unmarshal(payload, &exported))
	require.Equal(t, created.ID, exported.AdminID)
	require.Equal(t, []hostagent.AuthorizerCredentialImport{
		{CredentialID: base64.RawURLEncoding.EncodeToString([]byte("a-action-key")), PublicKey: "AQ", SignCount: 1, Label: wantLongLabel},
		{CredentialID: base64.RawURLEncoding.EncodeToString([]byte("b-login-key")), PublicKey: "AQ", SignCount: 1, Label: shortLabel},
	}, exported.Credentials)
	enc := base64.RawURLEncoding.EncodeToString
	require.Equal(t, enc([]byte("a-action-key"))+"  "+wantLongLabel, lines[1], "sorted like the export; control characters replaced")
	require.Equal(t, enc([]byte("b-login-key"))+"  "+shortLabel, lines[2])
	require.Equal(t, "import trusts every key listed; each one both logs in and authorizes host writes", lines[3])
	require.NotContains(t, stdout.String(), "authorizes host writes", "stdout stays the machine-readable bundle")
}
