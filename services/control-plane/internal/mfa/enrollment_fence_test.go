package mfa_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	authpkg "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// These cases pin what finishing an MFA enrollment may rest on: a setup that
// proved the factors the account has now, and a session that is still live. They
// also pin what an upgrade proof and a grace recovery owe afterwards.

const (
	fenceRPID   = "localhost"
	fenceOrigin = "http://localhost:3001"
)

// softKey is a software security key's id and P-256 public key.
type softKey struct {
	id   []byte
	cose []byte
}

func newSoftKey(t *testing.T, id string) *softKey {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub, err := signer.PublicKey.ECDH()
	require.NoError(t, err)
	point := pub.Bytes()
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        point[1:33],
		YCoord:        point[33:65],
	})
	require.NoError(t, err)
	credentialID := sha256.Sum256([]byte(id))
	return &softKey{id: credentialID[:], cose: cose}
}

// publicKeyChallenge finds publicKey.challenge anywhere in a JSON response.
func publicKeyChallenge(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	if pk, ok := m["publicKey"].(map[string]any); ok {
		if c, ok := pk["challenge"].(string); ok {
			return c
		}
	}
	for _, child := range m {
		if c := publicKeyChallenge(child); c != "" {
			return c
		}
	}
	return ""
}

func jsonBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
	return body
}

func clientDataJSON(t *testing.T, typ, challenge string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": fenceOrigin, "crossOrigin": false})
	require.NoError(t, err)
	return b
}

func (k *softKey) begin(ts *testhelpers.TestServer, access string) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPost, urlWebAuthnRegBegin, map[string]any{"password": testPassword}, testhelpers.AuthHeaders(access))
}

func (k *softKey) finish(t *testing.T, ts *testhelpers.TestServer, access string, begun *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	challenge := publicKeyChallenge(any(jsonBody(t, begun)))
	require.NotEmpty(t, challenge)
	rp := sha256.Sum256([]byte(fenceRPID))
	authData := append([]byte{}, rp[:]...)
	authData = append(authData, 0x45) // UP | UV | AT
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, make([]byte, 16)...)
	authData = append(authData, 0, sha256.Size) // credential id length
	authData = append(authData, k.id...)
	authData = append(authData, k.cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	require.NoError(t, err)
	b64 := base64.RawURLEncoding.EncodeToString
	return ts.DoRequest(http.MethodPost, urlWebAuthnRegFinish, map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(clientDataJSON(t, "webauthn.create", challenge)),
			"attestationObject": b64(att),
		},
	}, testhelpers.AuthHeaders(access))
}

func totpNow(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	require.NoError(t, err)
	return code
}

func tokensOf(t *testing.T, w *httptest.ResponseRecorder) (access, refresh string) {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	body := jsonBody(t, w)
	access, _ = body["access_token"].(string)
	refresh, _ = body["refresh_token"].(string)
	require.NotEmpty(t, access)
	require.NotEmpty(t, refresh)
	return access, refresh
}

// stageTOTP runs setup and verify-setup, one confirm-setup short of active.
func stageTOTP(t *testing.T, ts *testhelpers.TestServer, access string) (secret string) {
	t.Helper()
	owner := testhelpers.AuthHeaders(access)
	setup := ts.DoRequest(http.MethodPost, urlTOTPSetup, map[string]any{"password": testPassword}, owner)
	require.Equal(t, http.StatusOK, setup.Code, setup.Body.String())
	secret, _ = jsonBody(t, setup)["secret"].(string)
	require.NotEmpty(t, secret)
	verified := verifySetupWithPreviousStep(t, ts, owner, secret)
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())
	return secret
}

func mfaMethodsOf(t *testing.T, ts *testhelpers.TestServer, userID string) string {
	t.Helper()
	var methods string
	require.NoError(t, ts.DB.QueryRow(`SELECT array_to_string(mfa_methods, ',') FROM users WHERE id = $1`, userID).Scan(&methods))
	return methods
}

func TestStagedTOTPIsRefusedOnceASecurityKeyIsAdded(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "fencetotp")
	access, session := tokensOf(t, passwordLogin(ts, user))
	stageTOTP(t, ts, access)
	key := newSoftKey(t, "owner-key")
	registered := key.finish(t, ts, user.AccessToken, key.begin(ts, user.AccessToken))
	require.Equal(t, http.StatusOK, registered.Code, registered.Body.String())

	confirm := ts.DoRequest(http.MethodPost, urlTOTPConfirmSetup, nil, testhelpers.AuthHeaders(access))

	require.Equal(t, http.StatusConflict, confirm.Code, confirm.Body.String())
	require.Equal(t, "webauthn", mfaMethodsOf(t, ts, user.ID), "the staged authenticator stays inactive")
	owes := refreshWith(ts, session)
	require.Equal(t, http.StatusForbidden, owes.Code, owes.Body.String())
	require.NotContains(t, owes.Body.String(), `"totp"`)
	restart := ts.DoRequest(http.MethodPost, urlTOTPSetup, map[string]any{"password": testPassword}, testhelpers.AuthHeaders(access))
	require.Equal(t, http.StatusForbidden, restart.Code, "a new setup asks for the key: "+restart.Body.String())
}

func TestStagedSecurityKeyIsRefusedOnceTOTPIsAdded(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "fencekey")
	access, _ := tokensOf(t, passwordLogin(ts, user))
	key := newSoftKey(t, "staged-key")
	begun := key.begin(ts, access)
	require.Equal(t, http.StatusOK, begun.Code, begun.Body.String())
	enrollTOTP(t, ts, user)

	finish := key.finish(t, ts, access, begun)

	require.Equal(t, http.StatusConflict, finish.Code, finish.Body.String())
	require.Equal(t, "totp", mfaMethodsOf(t, ts, user.ID))
}

// The step-up reads the factors before the users lock, so setup reads them
// again under it.
func TestTOTPSetupIsRefusedWhenAKeyLandsAfterItsStepUp(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "fencerace")
	access, _ := tokensOf(t, passwordLogin(ts, user))

	w := whileHolding(t, ts.DB, user.ID, `UPDATE users SET mfa_methods = '{webauthn}', mfa_enabled = TRUE, mfa_enabled_at = clock_timestamp() WHERE id = $1`, func(tx *sql.Tx) {
		_, err := tx.Exec(`INSERT INTO user_mfa_webauthn (user_id, credential_id, credential_name, credential_type, public_key, sign_count)
			VALUES ($1, 'race-id', 'Owner key', 'public-key', 'race-key', 0)`, user.ID)
		require.NoError(t, err)
	}, func() *httptest.ResponseRecorder {
		return ts.DoRequest(http.MethodPost, urlTOTPSetup, map[string]any{"password": testPassword}, testhelpers.AuthHeaders(access))
	})

	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	var staged int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_totp WHERE user_id = $1`, user.ID).Scan(&staged))
	require.Zero(t, staged)
}

// A setup whose own step-up proved the account's factor still finishes.
func TestEnrollmentsThatProvedTheExistingFactorFinish(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "fencelegit")
	owner := testhelpers.AuthHeaders(user.AccessToken)
	secret, _ := enrollTOTP(t, ts, user)

	key := newSoftKey(t, "second-key")
	begun := ts.DoRequest(http.MethodPost, urlWebAuthnRegBegin, map[string]any{"password": testPassword, "mfa_code": totpNow(t, secret)}, owner)
	require.Equal(t, http.StatusOK, begun.Code, begun.Body.String())
	added := key.finish(t, ts, user.AccessToken, begun)
	require.Equal(t, http.StatusOK, added.Code, added.Body.String())

	// Email codes still turn on beside an authenticator app.
	other := ts.CreateTestUser(t, "fencelegitemail")
	otherOwner := testhelpers.AuthHeaders(other.AccessToken)
	otherSecret, _ := enrollTOTP(t, ts, other)
	setup := ts.DoRequest(http.MethodPost, urlEmailSmsSetup, map[string]any{
		"password": testPassword, "mfa_code": totpNow(t, otherSecret), "methods": []string{"email"},
	}, otherOwner)
	require.Equal(t, http.StatusOK, setup.Code, setup.Body.String())
	code, err := ts.Redis.Get(t.Context(), "mfa_emailsms_setup:"+other.ID+":email").Result()
	require.NoError(t, err)
	on := ts.DoRequest(http.MethodPost, urlEmailSmsVerify, map[string]any{"codes": map[string]string{"email": code}}, otherOwner)
	require.Equal(t, http.StatusOK, on.Code, on.Body.String())
}

// An upgrade proof earned against one MFA enable must not satisfy a later one.
func TestUpgradeProofDoesNotSurviveReEnable(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "fencereenable")
	_, oldSession := tokensOf(t, passwordLogin(ts, user))
	owner := testhelpers.AuthHeaders(user.AccessToken)

	secret, backup := enrollTOTP(t, ts, user)
	owes := refreshWith(ts, oldSession)
	require.Equal(t, http.StatusForbidden, owes.Code, owes.Body.String())
	token, _ := jsonBody(t, owes)["mfa_challenge_token"].(string)
	require.NotEmpty(t, token)
	proved := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{
		"mfa_challenge_token": token, "method": "totp", "code": totpNow(t, secret),
	}, nil)
	require.Equal(t, http.StatusOK, proved.Code, proved.Body.String())

	// D1 refuses disabling the sole real MFA factor; verify the
	// refusal, then simulate a new mfa_enabled_at to exercise the upgrade fence.
	off := ts.DoRequest(http.MethodPost, urlTOTPDisable, map[string]any{"password": testPassword, "code": backup[0]}, owner)
	require.Equal(t, http.StatusConflict, off.Code, off.Body.String())
	_, err := ts.DB.Exec(`UPDATE users SET mfa_enabled_at = mfa_enabled_at + interval '1 second' WHERE id = $1`, user.ID)
	require.NoError(t, err)

	w := refreshWith(ts, oldSession)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
}

// refreshOnOneConnection refreshes token on a pool that has one connection, so
// any query made outside the request's own open transaction can never finish.
func refreshOnOneConnection(ts *testhelpers.TestServer, token string) (int, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil).WithContext(ctx)
	req.Header.Set("X-Refresh-Token", token)
	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// Grace recovery holds a transaction on the users row. Its pre-MFA check reads
// through the pool, so it must not run while that transaction is open: enough
// concurrent replays would each hold a connection and wait for another.
func TestGraceRecoveryNeedsOneConnection(t *testing.T) {
	_, routerDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, routerDB)
	user := ts.CreateTestUser(t, "fenceonegrace")
	_, spent := tokensOf(t, passwordLogin(ts, user))
	refreshTokenOf(t, refreshWith(ts, spent))
	routerDB.SetMaxOpenConns(1)
	code, body := refreshOnOneConnection(ts, spent)
	routerDB.SetMaxOpenConns(0)
	require.Equal(t, http.StatusOK, code, body)

	// A successor that predates MFA is still refused, on the same one connection.
	second := ts.CreateTestUser(t, "fenceonegracemfa")
	_, lost := tokensOf(t, passwordLogin(ts, second))
	refreshTokenOf(t, refreshWith(ts, lost))
	_, err := ts.DB.Exec(overlapEnableSQL, second.ID)
	require.NoError(t, err)
	before := liveSessions(t, ts.DB, second.ID)
	routerDB.SetMaxOpenConns(1)
	code, body = refreshOnOneConnection(ts, lost)
	routerDB.SetMaxOpenConns(0)
	require.Equal(t, http.StatusUnauthorized, code, body)
	require.Equal(t, before, liveSessions(t, ts.DB, second.ID), "the refusal minted nothing")
}

func changePassword(ts *testhelpers.TestServer, access string) *httptest.ResponseRecorder {
	_, wrapped, salt := testhelpers.E2EETestKeys()
	return ts.DoRequest(http.MethodPost, "/api/v1/users/me/password", map[string]any{
		"current_password": testPassword, "new_password": "Continuation-Pass-456!",
		"wrapped_private_key": wrapped, "key_derivation_salt": salt,
	}, testhelpers.AuthHeaders(access))
}

type redisCmdHook func(redis.Cmder)

func (redisCmdHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (redisCmdHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h redisCmdHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		h(cmd)
		return next(ctx, cmd)
	}
}

// confirm-setup is admitted, then a password change commits, then confirm-setup
// commits, then the password change mints its continuation session. Every step is
// a real endpoint; the hooks only order them.
func TestRevokedSessionCannotFinishAnEnrollment(t *testing.T) {
	hook, routerDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, routerDB)
	user := ts.CreateTestUser(t, "fencecontinuation")
	changer, _ := tokensOf(t, passwordLogin(ts, user))
	stageTOTP(t, ts, user.AccessToken)
	claims, err := authpkg.ValidateAccessToken(user.AccessToken, ts.Config.JWTSecret)
	require.NoError(t, err)

	opts := *ts.Redis.Options()
	raw := redis.NewClient(&opts)
	defer raw.Close() //nolint:errcheck
	epochKey := "cred_epoch:" + user.ID
	committed, confirmed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	ts.Redis.AddHook(redisCmdHook(func(cmd redis.Cmder) {
		// The fence's commit script is the first step after the SQL commit.
		if !strings.HasPrefix(strings.ToLower(cmd.Name()), "eval") || !strings.Contains(fmt.Sprint(cmd.Args()...), epochKey) {
			return
		}
		if v, _ := raw.Get(context.Background(), epochKey).Result(); !strings.HasPrefix(v, "blocked:") {
			return
		}
		once.Do(func() {
			close(committed)
			select {
			case <-confirmed:
			case <-time.After(20 * time.Second):
			}
		})
	}))
	changed := make(chan *httptest.ResponseRecorder, 1)
	require.NoError(t, hook.ArmAdmission(user.ID, claims.SessionID, func() error {
		go func() { changed <- changePassword(ts, changer) }()
		select {
		case <-committed:
			return nil
		case <-time.After(20 * time.Second):
			return errors.New("the password change never committed")
		}
	}))
	confirm := ts.DoRequest(http.MethodPost, urlTOTPConfirmSetup, nil, testhelpers.AuthHeaders(user.AccessToken))
	close(confirmed)
	change := <-changed
	report := hook.AdmissionReport()
	require.NoError(t, report.CallbackErr)
	require.Equal(t, 1, report.Fired)

	require.Equal(t, http.StatusOK, change.Code, change.Body.String())
	require.Equal(t, http.StatusUnauthorized, confirm.Code, confirm.Body.String())
	require.Empty(t, mfaMethodsOf(t, ts, user.ID), "the revoked session did not turn MFA on")
}

// The email code is requested while TOTP is on and submitted after it is off.
func TestEmailMFANeedsAnInlineFactorWhenActivated(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "fenceemail")
	owner := testhelpers.AuthHeaders(user.AccessToken)
	_, backup := enrollTOTP(t, ts, user)
	require.NoError(t, ts.Redis.Set(t.Context(), "mfa_emailsms_setup:"+user.ID+":email", "123456", time.Minute).Err())
	// D1 refuses removing the sole real factor via API; simulate
	// the zero-inline-factor state directly to keep testing the verify-time fence.
	off := ts.DoRequest(http.MethodPost, urlTOTPDisable, map[string]any{"password": testPassword, "code": backup[0]}, owner)
	require.Equal(t, http.StatusConflict, off.Code, off.Body.String())
	_, err := ts.DB.Exec(`DELETE FROM user_mfa_totp WHERE user_id = $1`, user.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE users SET mfa_enabled = false, mfa_methods = '{}', mfa_enabled_at = NULL WHERE id = $1`, user.ID)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodPost, urlEmailSmsVerify, map[string]any{"codes": map[string]string{"email": "123456"}}, owner)

	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.Empty(t, mfaMethodsOf(t, ts, user.ID))
	require.Zero(t, ts.Redis.Exists(t.Context(), "mfa_emailsms_enabled:"+user.ID+":email").Val(), "the refused method is taken back")
}

// The same code submitted twice at once: each submit read the other's value as
// "already on", so neither took the refused method back.
func TestOverlappingRefusedEmailActivationsLeaveNothingOn(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "fenceemailtwice")
	key := "mfa_emailsms_enabled:" + user.ID + ":email"
	require.NoError(t, ts.Redis.Set(t.Context(), "mfa_emailsms_setup:"+user.ID+":email", "123456", time.Minute).Err())
	submit := func() int {
		return ts.DoRequest(http.MethodPost, urlEmailSmsVerify, map[string]any{"codes": map[string]string{"email": "123456"}},
			testhelpers.AuthHeaders(user.AccessToken)).Code
	}
	overlap := 0
	written := false
	ts.Redis.AddHook(redisCmdHook(func(cmd redis.Cmder) {
		if written && overlap == 0 { // the first submit has written its key
			overlap = -1
			overlap = submit()
		}
		if a := cmd.Args(); len(a) > 1 && cmd.Name() == "set" && a[1] == key {
			written = true
		}
	}))

	require.Equal(t, http.StatusConflict, submit())
	require.Equal(t, http.StatusConflict, overlap)
	require.Empty(t, mfaMethodsOf(t, ts, user.ID))
	require.Zero(t, ts.Redis.Exists(t.Context(), key).Val(), "the refused method is taken back")
}

// The finish answer says what was registered, and a token refresh during the
// ceremony does not end it.
func TestSecurityKeyRegistrationReportsWhatItRegistered(t *testing.T) {
	const fallbackURL = "/api/v1/mfa/webauthn/register/fallback"
	for _, fallback := range []bool{false, true} {
		t.Run(map[bool]string{false: "passkey", true: "fallback"}[fallback], func(t *testing.T) {
			ts := setupTS(t)
			user := ts.CreateTestUser(t, "fencekind")
			access, session := tokensOf(t, passwordLogin(ts, user))
			begun := ts.DoRequest(http.MethodPost, urlWebAuthnRegBegin,
				map[string]any{"password": testPassword, "allow_passkey_login": true}, testhelpers.AuthHeaders(access))
			require.Equal(t, http.StatusOK, begun.Code, begun.Body.String())
			access, _ = tokensOf(t, refreshWith(ts, session))
			if fallback {
				var options struct {
					PublicKey struct {
						Challenge string `json:"challenge"`
					} `json:"publicKey"`
				}
				testhelpers.ParseJSON(t, begun, &options)
				begun = ts.DoRequest(http.MethodPost, fallbackURL,
					map[string]any{"challenge": options.PublicKey.Challenge}, testhelpers.AuthHeaders(access))
				require.Equal(t, http.StatusOK, begun.Code, begun.Body.String())
			}

			finish := newSoftKey(t, "kind").finish(t, ts, access, begun)

			require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
			body := jsonBody(t, finish)
			require.Equal(t, fallback, body["downgraded_from_passkey"])
			require.Equal(t, !fallback, body["is_passkey"])
			require.Equal(t, map[bool]string{false: "passkey", true: "hardware"}[fallback], body["credential_type"])
		})
	}
}

// A finish from another sign-in is refused and leaves the registration open for
// the one that began it.
func TestWebAuthnRegisterFinish_OtherSignInLeavesItOpen(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "otherfinish")
	access, _ := tokensOf(t, passwordLogin(ts, user))
	key := newSoftKey(t, "own-key")
	begun := key.begin(ts, access)
	require.Equal(t, http.StatusOK, begun.Code, begun.Body.String())

	other := key.finish(t, ts, ts.RenewedAccessToken(t, user.ID), begun)
	require.Equal(t, http.StatusBadRequest, other.Code, other.Body.String())
	own := key.finish(t, ts, access, begun)
	require.Equal(t, http.StatusOK, own.Code, own.Body.String())
	again := key.finish(t, ts, access, begun)
	require.Equal(t, http.StatusBadRequest, again.Code, again.Body.String())
}
