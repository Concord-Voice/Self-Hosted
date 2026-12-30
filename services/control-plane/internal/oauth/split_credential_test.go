package oauth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func ssoTokenPost(t *testing.T, rig *ssoCallbackRig, path, token string, record, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	record["provider"], record["created_at"] = "google", time.Now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(record)
	require.NoError(t, err)
	require.NoError(t, rig.Redis.Set(context.Background(), "sso_token:"+token, raw, 15*time.Minute).Err())
	body["sso_token"] = token
	raw, err = json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/google/"+path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	rig.Engine.ServeHTTP(w, req)
	return w
}

// A registration with a descriptor makes a split account. A value that does not
// fit the descriptor is refused before the single-use token is spent.
func TestCompleteRegistration_SplitCredential(t *testing.T) {
	rig := newSSOCallbackTestRig(t, "http://unused")
	rig.Engine.POST("/api/v1/auth/sso/:provider/complete-registration", rig.Handler.CompleteRegistration)
	_, err := database.EnsureServerIdentity(context.Background(), rig.DB, "")
	require.NoError(t, err)
	credential := (&testhelpers.TestServer{DB: rig.DB}).NewSplitCredential(t, 1)

	register := func(change map[string]any) *httptest.ResponseRecorder {
		body := map[string]any{
			"username":              "splitsso",
			"password":              credential.Auth,
			"credential_descriptor": credential.String(),
			"key_derivation_alg":    splitcredential.Protocol,
			"key_derivation_salt":   base64.StdEncoding.EncodeToString(credential.Salt[:]),
			"wrapped_private_key":   base64.StdEncoding.EncodeToString([]byte("wrapped")),
			"public_key":            testhelpers.E2EETestPublicKey,
			"terms_accepted":        true,
			"privacy_accepted":      true,
		}
		for k, v := range change {
			body[k] = v
		}
		return ssoTokenPost(t, rig, "complete-registration", "split-registration", map[string]any{
			"provider_user_id": "split-sub", "provider_email": "split-sso@example.test", "name": "Split", "branch": "new_user",
		}, body)
	}

	for name, change := range map[string]map[string]any{
		"password in place of the auth text": {"password": "TestPassphrase!12345"}, // pragma: allowlist secret
		"legacy algorithm":                   {"key_derivation_alg": splitcredential.LegacyAlg},
		"another salt":                       {"key_derivation_salt": base64.StdEncoding.EncodeToString(make([]byte, 16))},
		"malformed descriptor":               {"credential_descriptor": credential.String() + " "},
		"algorithm without a descriptor":     {"credential_descriptor": "", "password": "TestPassphrase!12345"}, // pragma: allowlist secret
	} {
		w := register(change)
		assert.Equal(t, http.StatusBadRequest, w.Code, name)
		assert.Contains(t, w.Body.String(), "invalid_credential", name)
		assert.EqualValues(t, 1, rig.Redis.Exists(context.Background(), "sso_token:split-registration").Val(), name)
	}

	w := register(nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var protocol, descriptor, alg string
	var generation int64
	require.NoError(t, rig.DB.QueryRow(`
		SELECT u.credential_protocol, u.credential_descriptor, u.credential_generation, k.key_derivation_alg
		FROM users u JOIN user_keys k ON k.user_id = u.id WHERE u.email = 'split-sso@example.test'`,
	).Scan(&protocol, &descriptor, &generation, &alg))
	assert.Equal(t, splitcredential.Protocol, protocol)
	assert.Equal(t, credential.String(), descriptor)
	assert.EqualValues(t, 1, generation)
	assert.Equal(t, splitcredential.Protocol, alg)
}

// The auth text of a new app for a legacy account gets the wrong-password
// answer, with the hint that the account needs its upgrade first.
func TestCompleteLink_LegacyAccountNeedsUpgrade(t *testing.T) {
	rig := newSSOCallbackTestRig(t, "http://unused")
	rig.Engine.POST("/api/v1/auth/sso/:provider/complete-link", rig.Handler.CompleteLink)
	userID := insertSSOTestUser(t, rig.DB, "legacy-link@example.test", "legacylink")
	record := map[string]any{
		"provider_user_id": "x", "provider_email": "legacy-link@example.test",
		"target_user_id": userID, "branch": "account_link",
	}

	rig.Adapter.VerifyPasswordErr = errors.Join(auth.ErrInvalidCredentials, splitcredential.ErrUpgradeRequired)
	w := ssoTokenPost(t, rig, "complete-link", "legacy-link", record, map[string]any{"password": "auth-text"}) // pragma: allowlist secret
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.JSONEq(t, `{"error_code":"invalid_credentials","credential_upgrade_required":true}`, w.Body.String())
}
