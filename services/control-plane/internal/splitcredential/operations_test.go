package splitcredential_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

type refusingPhoneProvider struct{}

func (refusingPhoneProvider) Start(context.Context, phoneverify.StartRequest) (phoneverify.Verification, error) {
	return phoneverify.Verification{}, phoneverify.ErrUnavailable
}

func (refusingPhoneProvider) Check(context.Context, phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	return phoneverify.CheckResult{}, phoneverify.ErrUnavailable
}

type passwordOperation struct {
	method, path string
	// field is the JSON name of the password, "password" when empty.
	field string
	body  map[string]any
	// setup runs before each request and may complete the path and the body.
	setup func(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, path string, body map[string]any) string
}

// Every operation that checks the password of an existing account, except
// sign-in, must work with a split account: the client sends auth where a
// legacy account sends its password. The lockout counter tells what the check
// decided: each request adds to it, and only a right password clears it.
// What the operation then does is its own tests' subject.
func TestEveryPasswordOperationChecksSplitAuth(t *testing.T) {
	publicKey, wrapped, salt := testhelpers.E2EETestKeys()
	const zeroID = "00000000-0000-4000-8000-000000000000"
	ownServer := func(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, path string, body map[string]any) string {
		target := ts.CreateTestUser(t, "t"+strings.ReplaceAll(uuid.NewString(), "-", "")[:20])
		body["target_user_id"] = target.ID
		return fmt.Sprintf(path, ts.CreateTestServer(t, user.ID, "split"))
	}
	operations := []passwordOperation{
		{method: "POST", path: "/auth/sso/google/complete-link", setup: func(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, path string, body map[string]any) string {
			payload, err := json.Marshal(map[string]any{
				"provider": "google", "provider_user_id": uuid.NewString(), "provider_email": user.Email,
				"target_user_id": user.ID, "branch": "account_link",
			})
			require.NoError(t, err)
			token := uuid.NewString()
			require.NoError(t, ts.Redis.Set(t.Context(), "sso_token:"+token, payload, time.Minute).Err())
			body["sso_token"] = token
			return path
		}},
		{method: "POST", path: "/auth/step-up/password", field: "current_password", body: map[string]any{"purpose": "messages.delete"}},
		{method: "DELETE", path: "/dm/conversations/%s/messages", field: "current_password", body: map[string]any{"range": "all"},
			setup: func(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, path string, _ map[string]any) string {
				peer := ts.CreateTestUser(t, "p"+strings.ReplaceAll(uuid.NewString(), "-", "")[:20])
				return fmt.Sprintf(path, ts.CreateDMConversation(t, user.ID, peer.ID))
			}},
		{method: "POST", path: "/mfa/backup-codes/regenerate", body: map[string]any{"code": "000000"}},
		{method: "PUT", path: "/mfa/backup-email", body: map[string]any{"email": "backup@example.test"}},
		{method: "POST", path: "/mfa/email-sms/disable"},
		{method: "POST", path: "/mfa/email-sms/setup", body: map[string]any{"methods": []string{"email"}}},
		{method: "POST", path: "/mfa/phone/setup", body: map[string]any{
			"phone": "+12025550123", "route": "text", "consent_version": "test-phone-consent-v1", "consented": true,
		}},
		{method: "POST", path: "/mfa/phone/disable"},
		{method: "DELETE", path: "/mfa/recovery-circle"},
		{method: "PUT", path: "/mfa/recovery-hardened", body: map[string]any{"enabled": false}},
		{method: "PUT", path: "/mfa/recovery-key", body: map[string]any{"recovery_wrapped_private_key": wrapped, "recovery_key_salt": salt},
			setup: seedRecoveryKey},
		{method: "DELETE", path: "/mfa/recovery-key", setup: seedRecoveryKey},
		{method: "PUT", path: "/mfa/recovery-only", body: map[string]any{"methods": []string{}}},
		{method: "POST", path: "/mfa/totp/disable", body: map[string]any{"code": "000000"},
			setup: func(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, path string, _ map[string]any) string {
				_, err := ts.DB.Exec(`INSERT INTO user_mfa_totp (user_id, totp_secret_enc, totp_secret_nonce, key_version, enabled, confirmed)
					VALUES ($1, '\x00', '\x00', 1, true, true) ON CONFLICT DO NOTHING`, user.ID)
				require.NoError(t, err)
				return path
			}},
		{method: "POST", path: "/mfa/totp/setup"},
		{method: "POST", path: "/mfa/trusted-devices", body: map[string]any{"device_name": "split"}},
		{method: "DELETE", path: "/mfa/trusted-devices/" + zeroID},
		{method: "DELETE", path: "/mfa/webauthn/credentials/" + zeroID},
		{method: "POST", path: "/mfa/webauthn/register/begin", body: map[string]any{"credential_name": "split", "credential_type": "hardware"}},
		{method: "POST", path: "/ownership/reverse/%s", setup: func(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, path string, body map[string]any) string {
			server := ownServer(t, ts, user, "%s", body)
			token := strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
			_, err := ts.DB.Exec(`INSERT INTO ownership_transfers
				(id, server_id, from_user_id, to_user_id, status, reversal_token, requested_at, expires_at, completed_at)
				VALUES ($1, $2, $3, $4, 'completed', $5, NOW(), NOW(), NOW())`,
				uuid.New(), server, user.ID, body["target_user_id"], token)
			require.NoError(t, err)
			return fmt.Sprintf(path, token)
		}},
		{method: "POST", path: "/servers/%s/transfer-ownership", setup: ownServer},
		{method: "PUT", path: "/sessions/revocation-mode", body: map[string]any{"mode": "simple"}},
		{method: "POST", path: "/sessions/revoke-all"},
		{method: "DELETE", path: "/sessions/%s", setup: func(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, path string, _ map[string]any) string {
			// A second session of the same account.
			sid := testhelpers.AccessIdentityForToken(t, ts.RenewedAccessToken(t, user.ID)).SID
			_, err := ts.DB.Exec(`INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at)
				VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour')`, sid, user.ID, uuid.NewString())
			require.NoError(t, err)
			return fmt.Sprintf(path, sid)
		}},
		{method: "PUT", path: "/users/me/keys", field: "current_password", body: map[string]any{
			"wrapped_private_key": wrapped, "key_derivation_salt": salt, "public_key": publicKey, "acknowledge_data_loss": true,
		}},
		{method: "POST", path: "/users/me/keys/reveal", field: "current_password"},
		{method: "POST", path: "/users/me/password", field: "current_password", body: map[string]any{
			"new_password": "Another-Passw0rd!", "wrapped_private_key": wrapped, "key_derivation_salt": salt, // pragma: allowlist secret
		}},
		{method: "PATCH", path: "/users/me/privacy", field: "current_password", body: map[string]any{"require_auth_before_purge": false}},
		{method: "PATCH", path: "/users/me/security", field: "current_passphrase", body: map[string]any{"trust_sso_security": true}},
		{method: "DELETE", path: "/users/me/sso-identities/google"},
		{method: "POST", path: "/privacy/erase-account", body: map[string]any{"confirmed_owned_server_ids": []string{}}},
	}
	// With sign-in, registration, SSO registration and PUT /mfa/recovery-circle,
	// which is paused before its password check, these are the 36 of the design.
	// A new password operation belongs in this list.
	require.Len(t, operations, 32)

	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, refusingPhoneProvider{})
	for i, op := range operations {
		t.Run(op.method+" "+op.path, func(t *testing.T) {
			user := ts.CreateTestUser(t, fmt.Sprintf("splitop%d", i))
			credential := ts.NewSplitCredential(t, 1)
			ts.SplitAccount(t, user.ID, credential)

			attempts := func(password string) (int64, string) {
				body := maps.Clone(op.body)
				if body == nil {
					body = map[string]any{}
				}
				path := op.path
				if op.setup != nil {
					path = op.setup(t, ts, user, path, body)
					if op.path != "/servers/%s/transfer-ownership" {
						delete(body, "target_user_id")
					}
				}
				field := op.field
				if field == "" {
					field = "password"
				}
				body[field] = password
				w := ts.DoRequest(op.method, "/api/v1"+path, body, testhelpers.AuthHeaders(user.AccessToken))
				count, err := ts.Redis.Exists(t.Context(), "login_attempts:uid:"+user.ID).Result()
				require.NoError(t, err)
				return count, w.Body.String()
			}

			count, answer := attempts(user.Password)
			require.EqualValues(t, 1, count, "the raw password must fail the check: %s", answer)
			count, answer = attempts(credential.Auth)
			require.Zero(t, count, "auth must pass the check: %s", answer)
		})
	}
}

func seedRecoveryKey(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, path string, _ map[string]any) string {
	_, wrapped, salt := testhelpers.E2EETestKeys()
	key, err := base64.StdEncoding.DecodeString(wrapped)
	require.NoError(t, err)
	saltBytes, err := base64.StdEncoding.DecodeString(salt)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO user_recovery_keys (user_id, recovery_wrapped_private_key, recovery_key_salt)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, user.ID, key, saltBytes)
	require.NoError(t, err)
	return path
}
