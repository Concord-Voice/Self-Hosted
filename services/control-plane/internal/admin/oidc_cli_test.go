package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/cvnetoidc"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

func TestBuildAdminOIDCStore_SelfHostedReturnsNil(t *testing.T) {
	assert.Nil(t, buildAdminOIDCStore(&config.Config{InstanceType: config.InstanceTypeSelfHosted}, nil))
	assert.NotNil(t, buildAdminOIDCStore(&config.Config{InstanceType: config.InstanceTypeSaaS}, nil))
}

func TestAdminOIDCClientAndKeyCLI_Lifecycle(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	const kekHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	ring, err := cvnetoidc.ParseKeyring(kekHex, 1, "")
	require.NoError(t, err)

	var stdout, stderr bytes.Buffer
	deps := adminCtlDeps{
		audit:     NewAuditLog(db),
		oidcStore: cvnetoidc.NewStore(db, ring),
		stdout:    &stdout,
		stderr:    &stderr,
	}
	ctx := context.Background()

	// 1. Register relying service with private/LAN metadata origin.
	serviceID := uuid.New()
	err = runOIDCClientCLI(ctx, deps, []string{
		"register",
		"--public-service-id", serviceID.String(),
		"--display-name", "Home LAN Service",
		"--service-origin", "https://192.168.10.20:8443",
		"--allow-email-claim",
	})
	require.NoError(t, err, stderr.String())
	var registered map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &registered))
	clientID, ok := registered["client_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, clientID)
	assert.Equal(t, "active", registered["status"])

	// 2. List & show & update & suspend & activate & revoke.
	stdout.Reset()
	require.NoError(t, runOIDCClientCLI(ctx, deps, []string{"list"}))
	assert.Contains(t, stdout.String(), clientID)

	stdout.Reset()
	require.NoError(t, runOIDCClientCLI(ctx, deps, []string{"show", "--client-id", clientID}))
	assert.Contains(t, stdout.String(), "Home LAN Service")

	stdout.Reset()
	require.NoError(t, runOIDCClientCLI(ctx, deps, []string{
		"update", "--client-id", clientID,
		"--display-name", "Updated LAN Service",
		"--allow-email-claim=false",
	}))
	assert.Contains(t, stdout.String(), "Updated LAN Service")

	stdout.Reset()
	require.NoError(t, runOIDCClientCLI(ctx, deps, []string{"suspend", "--client-id", clientID, "--reason", "maintenance"}))
	assert.Contains(t, stdout.String(), "suspended")

	stdout.Reset()
	require.NoError(t, runOIDCClientCLI(ctx, deps, []string{"activate", "--client-id", clientID}))
	assert.Contains(t, stdout.String(), "active")

	stdout.Reset()
	require.NoError(t, runOIDCClientCLI(ctx, deps, []string{"revoke", "--client-id", clientID, "--reason", "decommissioned"}))
	assert.Contains(t, stdout.String(), "revoked")

	// Revoked client cannot be reactivated.
	err = runOIDCClientCLI(ctx, deps, []string{"activate", "--client-id", clientID})
	require.Error(t, err)

	// 3. Key lifecycle: stage -> promote -> rotate -> revoke guard -> revoke.
	stdout.Reset()
	require.NoError(t, runOIDCKeyCLI(ctx, deps, []string{"stage"}))
	var staged map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &staged))
	stagedKID, ok := staged["kid"].(string)
	require.True(t, ok)
	assert.Equal(t, "staged", staged["status"])

	stdout.Reset()
	require.NoError(t, runOIDCKeyCLI(ctx, deps, []string{"promote", "--kid", stagedKID}))
	assert.Contains(t, stdout.String(), "active")

	// Refuses to revoke active key without --force.
	err = runOIDCKeyCLI(ctx, deps, []string{"revoke", "--kid", stagedKID})
	require.Error(t, err)

	stdout.Reset()
	require.NoError(t, runOIDCKeyCLI(ctx, deps, []string{"rotate"}))
	var rotated map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &rotated))
	rotatedKID, ok := rotated["kid"].(string)
	require.True(t, ok)
	assert.NotEqual(t, stagedKID, rotatedKID)

	// Demoted key can now be revoked safely.
	stdout.Reset()
	require.NoError(t, runOIDCKeyCLI(ctx, deps, []string{"revoke", "--kid", stagedKID}))
	assert.Contains(t, stdout.String(), "revoked")

	stdout.Reset()
	require.NoError(t, runOIDCKeyCLI(ctx, deps, []string{"list"}))
	assert.Contains(t, stdout.String(), rotatedKID)

	// Force-revoke active key succeeds.
	stdout.Reset()
	require.NoError(t, runOIDCKeyCLI(ctx, deps, []string{"revoke", "--kid", rotatedKID, "--force"}))
	assert.Contains(t, stdout.String(), "revoked")

	// CLI error paths.
	require.Error(t, runOIDCClientCLI(ctx, adminCtlDeps{}, []string{"list"}))
	require.Error(t, runOIDCClientCLI(ctx, deps, nil))
	require.Error(t, runOIDCClientCLI(ctx, deps, []string{"unknown"}))
	require.Error(t, runOIDCClientCLI(ctx, deps, []string{"register", "--public-service-id", "bad"}))
	require.Error(t, runOIDCClientCLI(ctx, deps, []string{"update", "--client-id", clientID, "--allow-email-claim=maybe"}))
	require.Error(t, runOIDCKeyCLI(ctx, adminCtlDeps{}, []string{"list"}))
	require.Error(t, runOIDCKeyCLI(ctx, deps, nil))
	require.Error(t, runOIDCKeyCLI(ctx, deps, []string{"unknown"}))
}
