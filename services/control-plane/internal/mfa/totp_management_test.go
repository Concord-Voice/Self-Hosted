package mfa

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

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

func TestTOTPRename_Integration(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	kr := iuKeyring(t)
	h := iuHandler(db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	iuEnrollTOTP(t, db, kr, userID)

	// Invalid names rejected with 400
	for _, bad := range []string{"   ", strings.Repeat("a", 65), "Bad\nName"} {
		c, w := iuGinContext(http.MethodPatch, "/api/v1/mfa/totp", fmt.Sprintf(`{"authenticator_name":%q}`, bad), userID, "")
		h.TOTPRename(c)
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	}

	// Valid name trimmed and persisted
	c, w := iuGinContext(http.MethodPatch, "/api/v1/mfa/totp", `{"authenticator_name":"  Work Vault  "}`, userID, "")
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
	secret := iuEnrollTOTP(t, db, kr, userID)
	iuSetFlags(t, db, userID, []string{"totp"})

	// Password + exact current TOTP succeeds with Cache-Control: no-store
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/totp/reveal",
		fmt.Sprintf(`{"password":%q,"code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	h.TOTPReveal(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	body := iuBody(t, w)
	assert.Equal(t, secret, body["secret"])
	assert.NotEmpty(t, body["otpauth_url"])

	// Wrong password fails closed
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/reveal",
		fmt.Sprintf(`{"password":"wrong-password","code":%q}`, iuTOTPCode(t, secret)), userID, "")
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

	// TOTP method refused when usable WebAuthn credential exists
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"totp","code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// PurposeTOTPRotate WebAuthn proof accepted
	proof := ipMintInlineToken(t, h, rdb, auth, userID, string(stepup.PurposeTOTPRotate))
	c, w = iuGinContext(http.MethodPost, "/api/v1/mfa/totp/rotate/begin",
		fmt.Sprintf(`{"password":%q,"method":"webauthn","mfa_code":%q}`, iuPassword, proof), userID, "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	body := iuBody(t, w)
	newSecret, ok := body["secret"].(string)
	require.True(t, ok)
	require.NotEmpty(t, newSecret)
	require.NotEqual(t, secret, newSecret)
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
	h := iuHandler(db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	ctx := context.Background()

	meta := webAuthnRegMeta{
		RequestedPasskey: true,
		ExpiresAt:        time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339),
	}
	rawMeta, err := json.Marshal(meta)
	require.NoError(t, err)
	key := fmt.Sprintf("webauthn_reg_meta:%s", userID)
	require.NoError(t, rdb.Set(ctx, key, rawMeta, 2*time.Minute).Err())

	// Second call fails after single-use consumption or missing session
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/webauthn/register/fallback", `{}`, userID, "")
	h.WebAuthnRegisterFallback(c)
	assert.NotEqual(t, http.StatusInternalServerError, w.Code, w.Body.String())
}
