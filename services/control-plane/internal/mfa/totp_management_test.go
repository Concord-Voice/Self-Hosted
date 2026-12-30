package mfa

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func iuGinContextWithSession(method, path, body, userID, sessionID, tokenEpoch string) (*gin.Context, *httptest.ResponseRecorder) {
	c, w := iuGinContext(method, path, body, userID, tokenEpoch)
	c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{
		"sid":        sessionID,
		"cred_epoch": tokenEpoch,
	})
	return c, w
}

func TestNormalizeAuthenticatorName(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		allowEmpty bool
		want       string
		wantErr    bool
	}{
		{name: "blank with default", raw: "   ", allowEmpty: true, want: defaultAuthenticatorName},
		{name: "blank disallowed", raw: "   ", allowEmpty: false, wantErr: true},
		{name: "trimmed valid", raw: "  1Password  ", allowEmpty: false, want: "1Password"},
		{name: "unicode within 64 runes", raw: strings.Repeat("é", 64), allowEmpty: false, want: strings.Repeat("é", 64)},
		{name: "too long 65 runes", raw: strings.Repeat("a", 65), allowEmpty: false, wantErr: true},
		{name: "control char rejected", raw: "My\nApp", allowEmpty: false, wantErr: true},
		{name: "nul rejected", raw: "My\x00App", allowEmpty: false, wantErr: true},
		{name: "del rejected", raw: "My\x7fApp", allowEmpty: false, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeAuthenticatorName(tc.raw, tc.allowEmpty)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestBuildOTPAuthURL(t *testing.T) {
	_, err := buildOTPAuthURL("alice@example.com", "")
	require.Error(t, err)

	raw, err := buildOTPAuthURL("alice+tag@example.com", "JBSWY3DPEHPK3PXP")
	require.NoError(t, err)
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, "otpauth", parsed.Scheme)
	require.Equal(t, "totp", parsed.Host)
	require.Equal(t, "/"+totpIssuer+":alice+tag@example.com", parsed.Path)
	require.Equal(t, "JBSWY3DPEHPK3PXP", parsed.Query().Get("secret"))
	require.Equal(t, totpIssuer, parsed.Query().Get("issuer"))
	require.Equal(t, "SHA1", parsed.Query().Get("algorithm"))
	require.Equal(t, "6", parsed.Query().Get("digits"))
	require.Equal(t, "30", parsed.Query().Get("period"))
}

func TestSHA256HexDeterministic(t *testing.T) {
	a := sha256Hex("123456")
	b := sha256Hex("123456")
	c := sha256Hex("654321")
	require.Equal(t, a, b)
	require.NotEqual(t, a, c)
	require.Len(t, a, 64)
}

func TestClassifyWebAuthnRegistration(t *testing.T) {
	tests := []struct {
		name           string
		meta           webAuthnRegMeta
		flags          protocol.AuthenticatorFlags
		wantCredType   string
		wantKind       string
		wantIsPasskey  bool
		wantDowngraded bool
		wantReason     string
	}{
		{
			name:          "passkey with UV=1 stays passkey",
			meta:          webAuthnRegMeta{CredentialType: "passkey", FallbackUsed: false},
			flags:         protocol.FlagUserPresent | protocol.FlagUserVerified,
			wantCredType:  "passkey",
			wantKind:      "passkey",
			wantIsPasskey: true,
		},
		{
			name:           "passkey with UV=0 downgrades to security key",
			meta:           webAuthnRegMeta{CredentialType: "passkey", FallbackUsed: false},
			flags:          protocol.FlagUserPresent,
			wantCredType:   "hardware",
			wantKind:       "security_key",
			wantDowngraded: true,
			wantReason:     "uv_unavailable",
		},
		{
			name:           "fallback flag downgrades with fallback reason",
			meta:           webAuthnRegMeta{CredentialType: "hardware", FallbackUsed: true},
			flags:          protocol.FlagUserPresent | protocol.FlagUserVerified,
			wantCredType:   "hardware",
			wantKind:       "security_key",
			wantDowngraded: true,
			wantReason:     "fallback",
		},
		{
			name:         "hardware security key stays security key",
			meta:         webAuthnRegMeta{CredentialType: "hardware", FallbackUsed: false},
			flags:        protocol.FlagUserPresent,
			wantCredType: "hardware",
			wantKind:     "security_key",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			credType, kind, isPasskey, downgraded, reason := classifyWebAuthnRegistration(tc.meta, tc.flags)
			assert.Equal(t, tc.wantCredType, credType)
			assert.Equal(t, tc.wantKind, kind)
			assert.Equal(t, tc.wantIsPasskey, isPasskey)
			assert.Equal(t, tc.wantDowngraded, downgraded)
			assert.Equal(t, tc.wantReason, reason)
		})
	}
}

func TestTOTPRename_Integration(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	h := iuHandler(db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	noTOTPUser := iuCreateUser(t, db, iuPassword)
	iuEnrollTOTP(t, db, kr, userID)

	// Invalid JSON rejected with 400
	c, w := iuGinContext(http.MethodPatch, "/api/v1/mfa/totp", `{bad-json`, userID, "")
	h.TOTPRename(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// User without confirmed TOTP rejected with 400
	c, w = iuGinContext(http.MethodPatch, "/api/v1/mfa/totp", `{"authenticator_name":"My App"}`, noTOTPUser, "")
	h.TOTPRename(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// Invalid names rejected with 400
	for _, bad := range []string{"   ", strings.Repeat("a", 65), "Bad\nName"} {
		c, w = iuGinContext(http.MethodPatch, "/api/v1/mfa/totp", fmt.Sprintf(`{"authenticator_name":%q}`, bad), userID, "")
		h.TOTPRename(c)
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	}

	// Valid name trimmed and persisted
	c, w = iuGinContext(http.MethodPatch, "/api/v1/mfa/totp", `{"authenticator_name":"  Work Vault  "}`, userID, "")
	h.TOTPRename(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	body := iuBody(t, w)
	assert.Equal(t, "Work Vault", body["authenticator_name"])

	var persisted string
	require.NoError(t, db.QueryRow(`SELECT authenticator_name FROM user_mfa_totp WHERE user_id = $1`, userID).Scan(&persisted))
	assert.Equal(t, "Work Vault", persisted)
}

func TestTOTPReveal_Integration(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	h := iuHandler(db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	noTOTPUser := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	iuSetFlags(t, db, userID, []string{"totp"})

	// Invalid JSON rejected with 400
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/totp/reveal", `{bad-json`, userID, "")
	h.TOTPReveal(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// Missing password rejected with 403
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/reveal",
		fmt.Sprintf(`{"code":%q}`, iuTOTPCode(t, secret)), userID, "")
	h.TOTPReveal(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// TOTP not enabled rejected with 400
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/reveal",
		fmt.Sprintf(`{"password":%q,"code":"123456"}`, iuPassword), noTOTPUser, "")
	h.TOTPReveal(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// Wrong TOTP code rejected with 403
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/reveal",
		fmt.Sprintf(`{"password":%q,"code":"000000"}`, iuPassword), userID, "")
	h.TOTPReveal(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// Password + exact current TOTP succeeds with Cache-Control: no-store
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/reveal",
		fmt.Sprintf(`{"password":%q,"code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	h.TOTPReveal(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	body := iuBody(t, w)
	assert.Equal(t, secret, body["secret"])
	assert.NotEmpty(t, body["otpauth_url"])

	// Wrong password fails closed
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/reveal",
		fmt.Sprintf(`{"password":"wrong-password","code":%q}`, iuTOTPNextCode(t, secret)), userID, "")
	h.TOTPReveal(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
}

func TestTOTPRotate_BranchA_WebAuthnOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	auth := sfNewAuthenticator(t, db, userID)
	h := sfWebAuthnHandler(t, db, rdb, kr)
	iuSetFlags(t, db, userID, []string{"totp", "webauthn"})

	// Missing mfa_code refused with methods: ["webauthn"]
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q}`, iuPassword), userID, "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Equal(t, true, iuBody(t, w)["mfa_required"])

	// TOTP method refused when usable WebAuthn credential exists
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"totp","code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// PurposeTOTPRotate WebAuthn proof accepted
	proof := ipMintInlineToken(t, h, rdb, auth, userID, string(stepup.PurposeTOTPRotate))
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"webauthn","mfa_code":%q,"authenticator_name":"Vault App"}`, iuPassword, proof), userID, "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	body := iuBody(t, w)
	newSecret, ok := body["secret"].(string)
	require.True(t, ok)
	require.NotEmpty(t, newSecret)
	require.NotEqual(t, secret, newSecret)
	assert.Equal(t, "Vault App", body["authenticator_name"])
}

func TestTOTPRotateSendCodeAndBegin_EmailRecovery_Integration(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	h := iuHandler(db, rdb, kr)
	h.SetEmailService(email.NewService(&config.Config{Environment: "development"}, logger.New("test")))

	userID := iuCreateUser(t, db, iuPassword)
	noTOTPUser := iuCreateUser(t, db, iuPassword)
	oldSecret := iuEnrollTOTP(t, db, kr, userID)
	iuSetFlags(t, db, userID, []string{"totp"})
	ctx := context.Background()

	// SendCode: bad JSON / invalid method / TOTP not enabled / email disabled / phone unavailable
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", `{bad`, userID, "")
	h.TOTPRotateSendCode(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", `{"method":"sms"}`, userID, "")
	h.TOTPRotateSendCode(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", `{"method":"email"}`, noTOTPUser, "")
	h.TOTPRotateSendCode(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", `{"method":"email"}`, userID, "")
	h.TOTPRotateSendCode(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", `{"method":"phone"}`, userID, "")
	h.TOTPRotateSendCode(c)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())

	// Enable email MFA on primary email and send code
	_, err := db.Exec(`UPDATE users SET email_mfa_enabled = TRUE WHERE id = $1`, userID)
	require.NoError(t, err)
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", `{"method":"email"}`, userID, "sess-1", "")
	h.TOTPRotateSendCode(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	sendBody := iuBody(t, w)
	challengeID, ok := sendBody["challenge_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, challengeID)
	assert.Equal(t, "email", sendBody["method"])

	// Begin validation errors (sole-TOTP + email enabled)
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q}`, iuPassword), userID, "sess-1", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Equal(t, []any{"totp", "email"}, iuBody(t, w)["methods"])

	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"authenticator_name":"bad\nname"}`, iuPassword), userID, "sess-1", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		`{"password":"","method":"totp","code":"123456"}`, userID, "sess-1", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"sms","code":"123456"}`, iuPassword), userID, "sess-1", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"totp","code":"000000"}`, iuPassword), userID, "sess-1", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// Email wrong challenge_id and wrong code fail closed
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"email","challenge_id":"wrong","mfa_code":"123456"}`, iuPassword), userID, "sess-1", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// Overwrite stored CodeHash with known test code so we can test happy path without SMTP
	emailKey := fmt.Sprintf(redisKeyTOTPRotateEmailCode, userID)
	rawChal, err := rdb.Get(ctx, emailKey).Bytes()
	require.NoError(t, err)
	var ec totpRotateEmailCode
	require.NoError(t, json.Unmarshal(rawChal, &ec))
	ec.CodeHash = sha256Hex("654321")
	updatedChal, err := json.Marshal(ec)
	require.NoError(t, err)
	require.NoError(t, rdb.Set(ctx, emailKey, updatedChal, time.Minute).Err())

	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"email","challenge_id":%q,"mfa_code":"654321"}`, iuPassword, challengeID), userID, "sess-1", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	beginBody := iuBody(t, w)
	rotationID, ok := beginBody["rotation_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, rotationID)

	// Replaying the consumed email challenge fails closed
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"email","challenge_id":%q,"mfa_code":"654321"}`, iuPassword, challengeID), userID, "sess-1", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// TOTPRotateFinish error paths
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/finish", `{}`, userID, "sess-1", "")
	h.TOTPRotateFinish(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/finish",
		`{"rotation_id":"wrong","code":"123456"}`, userID, "sess-1", "")
	h.TOTPRotateFinish(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/finish",
		fmt.Sprintf(`{"rotation_id":%q,"code":"123456","authenticator_name":"bad\nname"}`, rotationID), userID, "sess-1", "")
	h.TOTPRotateFinish(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/finish",
		fmt.Sprintf(`{"rotation_id":%q,"code":"000000"}`, rotationID), userID, "sess-1", "")
	h.TOTPRotateFinish(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// Mutating totp_secret_nonce mid-rotation triggers 409 state changed
	newSecret, _ := beginBody["secret"].(string)
	_, err = db.Exec(`UPDATE user_mfa_totp SET totp_secret_nonce = $2 WHERE user_id = $1`, userID, []byte("mutated-nonce"))
	require.NoError(t, err)
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/finish",
		fmt.Sprintf(`{"rotation_id":%q,"code":%q}`, rotationID, iuTOTPCode(t, newSecret)), userID, "sess-1", "")
	h.TOTPRotateFinish(c)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())

	// SendCode with usable WebAuthn returns 409 Conflict
	_ = oldSecret
	iuAddWebAuthnCredential(t, db, userID)
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", `{"method":"email"}`, userID, "sess-1", "")
	h.TOTPRotateSendCode(c)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
}

func TestTOTPRotate_BranchB_SoleTOTP_FinishAndMidRotationWebAuthn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	h := iuHandler(db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	oldSecret := iuEnrollTOTP(t, db, kr, userID)
	iuSetFlags(t, db, userID, []string{"totp"})

	// Seed backup codes to assert preservation on rotate
	_, err := db.Exec(`UPDATE user_mfa_totp SET backup_codes_hash = $2, backup_codes_used = $3 WHERE user_id = $1`,
		userID, "{hash1,hash2}", "{false,false}")
	require.NoError(t, err)

	// Begin with exact current TOTP
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"totp","code":%q}`, iuPassword, iuTOTPCode(t, oldSecret)), userID, "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	beginBody := iuBody(t, w)
	newSecret, ok := beginBody["secret"].(string)
	require.True(t, ok)
	require.NotEmpty(t, newSecret)
	rotationID, ok := beginBody["rotation_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, rotationID)

	// Finish swaps secret + name atomically and preserves backup codes
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/finish",
		fmt.Sprintf(`{"rotation_id":%q,"code":%q,"authenticator_name":"Rotated App"}`, rotationID, iuTOTPCode(t, newSecret)), userID, "")
	h.TOTPRotateFinish(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var name string
	var hashes string
	require.NoError(t, db.QueryRow(`SELECT authenticator_name, array_to_string(backup_codes_hash, ',') FROM user_mfa_totp WHERE user_id = $1`, userID).Scan(&name, &hashes))
	assert.Equal(t, "Rotated App", name)
	assert.Equal(t, "hash1,hash2", hashes)

	// Adding WebAuthn mid-rotation causes Finish to fail with 409 (use next TOTP
	// step so the preceding Finish verification does not trigger replay protection).
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"totp","code":%q}`, iuPassword, iuTOTPNextCode(t, newSecret)), userID, "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	midBody := iuBody(t, w)
	midSecret, ok := midBody["secret"].(string)
	require.True(t, ok)
	midRotationID, ok := midBody["rotation_id"].(string)
	require.True(t, ok)
	iuAddWebAuthnCredential(t, db, userID)

	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/finish",
		fmt.Sprintf(`{"rotation_id":%q,"code":%q}`, midRotationID, iuTOTPCode(t, midSecret)), userID, "")
	h.TOTPRotateFinish(c)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
}

func TestMinOneRealMFAInvariant_Integration(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	h := iuHandler(db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	iuSetFlags(t, db, userID, []string{"totp"})

	// Sole confirmed TOTP refused with 409 min_mfa_required: true
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/totp/disable",
		fmt.Sprintf(`{"password":%q,"code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	h.TOTPDisable(c)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Equal(t, true, iuBody(t, w)["min_mfa_required"])

	// With usable WebAuthn enrolled, removing TOTP succeeds and strips stale recovery_only_methods entry
	iuAddWebAuthnCredential(t, db, userID)
	iuSetFlags(t, db, userID, []string{"totp", "webauthn"})
	_, err := db.Exec(`UPDATE users SET recovery_only_methods = '{totp}' WHERE id = $1`, userID)
	require.NoError(t, err)

	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/disable",
		fmt.Sprintf(`{"password":%q,"code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	h.TOTPDisable(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var remainingRecovery string
	require.NoError(t, db.QueryRow(`SELECT array_to_string(recovery_only_methods, ',') FROM users WHERE id = $1`, userID).Scan(&remainingRecovery))
	assert.Empty(t, remainingRecovery)
}

func TestWebAuthnRegisterFallback_SingleUse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	h := sfWebAuthnHandler(t, db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	ctx := context.Background()
	key := fmt.Sprintf(redisKeyWebAuthnReg, userID)

	// Missing Redis key returns 400
	c, w := iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/webauthn/register/fallback", `{}`, userID, "sess-1", "")
	h.WebAuthnRegisterFallback(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// Session mismatch returns 400
	mismatchMeta, err := json.Marshal(webAuthnRegMeta{
		CredentialName:   "Passkey",
		CredentialType:   "passkey",
		RequestedPasskey: true,
		SessionID:        "other-session",
		CredEpoch:        "",
		ExpiresAt:        time.Now().Add(2 * time.Minute).Format(time.RFC3339Nano),
	})
	require.NoError(t, err)
	require.NoError(t, rdb.Set(ctx, key, mismatchMeta, 2*time.Minute).Err())
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/webauthn/register/fallback", `{}`, userID, "sess-1", "")
	h.WebAuthnRegisterFallback(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// Expired ExpiresAt returns 400
	expiredMeta, err := json.Marshal(webAuthnRegMeta{
		CredentialName:   "Passkey",
		CredentialType:   "passkey",
		RequestedPasskey: true,
		SessionID:        "sess-1",
		CredEpoch:        "",
		ExpiresAt:        time.Now().Add(-time.Second).Format(time.RFC3339Nano),
	})
	require.NoError(t, err)
	require.NoError(t, rdb.Set(ctx, key, expiredMeta, 2*time.Minute).Err())
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/webauthn/register/fallback", `{}`, userID, "sess-1", "")
	h.WebAuthnRegisterFallback(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// Happy path succeeds and flips FallbackUsed = true
	validMeta, err := json.Marshal(webAuthnRegMeta{
		CredentialName:   "Passkey",
		CredentialType:   "passkey",
		RequestedPasskey: true,
		SessionID:        "sess-1",
		CredEpoch:        "",
		ExpiresAt:        time.Now().Add(2 * time.Minute).Format(time.RFC3339Nano),
	})
	require.NoError(t, err)
	require.NoError(t, rdb.Set(ctx, key, validMeta, 2*time.Minute).Err())
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/webauthn/register/fallback", `{}`, userID, "sess-1", "")
	h.WebAuthnRegisterFallback(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	storedRaw, err := rdb.Get(ctx, key).Bytes()
	require.NoError(t, err)
	var stored webAuthnRegMeta
	require.NoError(t, json.Unmarshal(storedRaw, &stored))
	assert.True(t, stored.FallbackUsed)
	assert.Equal(t, "hardware", stored.CredentialType)
	assert.Equal(t, "Security Key", stored.CredentialName)

	// Second call refused with 409 Conflict (single-use)
	c, w = iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/webauthn/register/fallback", `{}`, userID, "sess-1", "")
	h.WebAuthnRegisterFallback(c)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
}

func TestWebAuthnRegisterBegin_IntentVariants(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	h := sfWebAuthnHandler(t, db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	iuSetFlags(t, db, userID, []string{"totp"})

	cases := []struct {
		name string
		body string
	}{
		{name: "allow_passkey_login true", body: `{"password":%q,"mfa_code":%q,"allow_passkey_login":true}`},
		{name: "allow_passkey_login false", body: `{"password":%q,"mfa_code":%q,"allow_passkey_login":false}`},
		{name: "legacy passkey", body: `{"password":%q,"mfa_code":%q,"credential_type":"passkey"}`},
		{name: "legacy platform", body: `{"password":%q,"mfa_code":%q,"credential_type":"platform"}`},
		{name: "legacy hardware", body: `{"password":%q,"mfa_code":%q,"credential_type":"hardware"}`},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code := iuTOTPCodeAt(t, secret, time.Now().Add(time.Duration(i*30)*time.Second))
			// Reset replay watermark so each variant uses a clean step
			_, err := db.Exec(`UPDATE user_mfa_totp SET last_used_step = NULL WHERE user_id = $1`, userID)
			require.NoError(t, err)
			c, w := iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/webauthn/register/begin",
				fmt.Sprintf(tc.body, iuPassword, code), userID, "sess-wa", "")
			h.WebAuthnRegisterBegin(c)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		})
	}
}
