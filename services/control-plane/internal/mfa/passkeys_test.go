package mfa

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/fxamacker/cbor/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type passkeyEventRecorder struct {
	events      []securityevent.Event
	hasContext  bool
	correlation string
}

func (r *passkeyEventRecorder) Emit(ctx context.Context, event securityevent.Event) {
	r.hasContext = ctx != nil
	if r.hasContext {
		r.correlation = securityevent.CorrelationFromContext(ctx)
	}
	r.events = append(r.events, event)
}

func TestPasskeyAdditionalErrorPathsAndHelpers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	wa, err := NewWebAuthnService("localhost", "ConcordVoice", []string{"http://localhost:3000"})
	require.NoError(t, err)

	h := &Handler{
		db:        db,
		redis:     rdb,
		log:       logger.New("error"),
		webauthn:  wa,
		jwtSecret: testPasskeyJWTSecret,
	}

	// VerifyPasskeyLoginToken edge cases: nil redis, missing jti, expired, stopped redis.
	hNilRedis := &Handler{log: logger.New("error"), jwtSecret: testPasskeyJWTSecret}
	assert.Error(t, hNilRedis.VerifyPasskeyLoginToken(context.Background(), "tok", "u", "e"))

	noJtiTok, signErr := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": "u1", "purpose": passkeyTokenPurpose, "cred_epoch": "e1", "exp": time.Now().Add(time.Minute).Unix(),
	}).SignedString([]byte(testPasskeyJWTSecret))
	require.NoError(t, signErr)
	assert.Error(t, h.VerifyPasskeyLoginToken(context.Background(), noJtiTok, "u1", "e1"))

	expiredTok, signErr := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"jti": uuid.NewString(), "user_id": "u1", "purpose": passkeyTokenPurpose, "cred_epoch": "e1", "exp": time.Now().Add(-time.Minute).Unix(),
	}).SignedString([]byte(testPasskeyJWTSecret))
	require.NoError(t, signErr)
	assert.Error(t, h.VerifyPasskeyLoginToken(context.Background(), expiredTok, "u1", "e1"))

	// checkPasskeyLiveUV across non-passkey, passkey+UV, passkey-no-UV, and missing row.
	userID := dbtest.CreateUser(t, db)
	credPK := []byte("pk-uv-" + uuid.NewString()[:6])
	credSK := []byte("sk-uv-" + uuid.NewString()[:6])
	_, err = db.Exec(`INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key, is_passkey) VALUES ($1, $2, $3, TRUE)`, userID, credPK, []byte("pub1"))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key, is_passkey) VALUES ($1, $2, $3, FALSE)`, userID, credSK, []byte("pub2"))
	require.NoError(t, err)

	parsedUV := &protocol.ParsedCredentialAssertionData{}
	parsedUV.Response.AuthenticatorData.Flags = protocol.FlagUserPresent | protocol.FlagUserVerified
	parsedNoUV := &protocol.ParsedCredentialAssertionData{}
	parsedNoUV.Response.AuthenticatorData.Flags = protocol.FlagUserPresent

	assert.True(t, h.checkPasskeyLiveUV(context.Background(), userID.String(), credPK, parsedUV))
	assert.False(t, h.checkPasskeyLiveUV(context.Background(), userID.String(), credPK, parsedNoUV))
	assert.True(t, h.checkPasskeyLiveUV(context.Background(), userID.String(), credSK, parsedNoUV))
	assert.False(t, h.checkPasskeyLiveUV(context.Background(), userID.String(), []byte("missing"), parsedUV))

	// buildPasskeyDiscoverableHandler: non-UUID userHandle and unknown rawID.
	var resolved passkeyResolvedUser
	disc := h.buildPasskeyDiscoverableHandler(context.Background(), &resolved)
	_, err = disc([]byte("raw"), []byte("not-a-uuid"))
	assert.Error(t, err)
	_, err = disc([]byte("unknown-cred"), []byte(userID.String()))
	assert.Error(t, err)

	// loadPasskeyLoginSession: invalid JSON stored in Redis -> 500.
	sessionEvents := &passkeyEventRecorder{}
	h.SetSecurityEvents(sessionEvents)
	cidBadJSON := uuid.NewString()
	require.NoError(t, rdb.Set(context.Background(), fmt.Sprintf(redisKeyPasskeyLoginSession, cidBadJSON), "{not-json", time.Minute).Err())
	r := gin.New()
	r.POST("/begin", h.PasskeyLoginBegin)
	r.POST("/finish", h.PasskeyLoginFinish)
	wBadSess := httptest.NewRecorder()
	r.ServeHTTP(wBadSess, httptest.NewRequest(http.MethodPost, "/finish", strings.NewReader(`{"challenge_id":"`+cidBadJSON+`","credential":{}}`)))
	assert.Equal(t, http.StatusInternalServerError, wBadSess.Code)
	assert.JSONEq(t, `{"error":"`+errMsgInvalidSessionData+`"}`, wBadSess.Body.String())
	assert.Equal(t, []securityevent.Event{{
		EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded,
		Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable,
	}}, sessionEvents.events)

	// emailSmsDisableRedisKeys helper.
	assert.Len(t, emailSmsDisableRedisKeys("u1", ""), 4)
	assert.Len(t, emailSmsDisableRedisKeys("u1", "email"), 2)

	// clearEmailMFAFlagTx with method="sms" skips DB write.
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	assert.NoError(t, h.clearEmailMFAFlagTx(context.Background(), tx, userID.String(), "sms"))
	_ = tx.Rollback()

	// Stopped miniredis: PasskeyLoginBegin -> 503, PasskeyLoginFinish -> 503, VerifyPasskeyLoginToken -> error.
	mr.Close()
	wBeg := httptest.NewRecorder()
	r.ServeHTTP(wBeg, httptest.NewRequest(http.MethodPost, "/begin", nil))
	assert.Equal(t, http.StatusServiceUnavailable, wBeg.Code)

	wFin := httptest.NewRecorder()
	r.ServeHTTP(wFin, httptest.NewRequest(http.MethodPost, "/finish", strings.NewReader(`{"challenge_id":"`+uuid.NewString()+`","credential":{}}`)))
	assert.Equal(t, http.StatusServiceUnavailable, wFin.Code)

	validTok, signErr := h.mintPasskeyLoginToken("u1", "e1")
	require.NoError(t, signErr)
	assert.Error(t, h.VerifyPasskeyLoginToken(context.Background(), validTok, "u1", "e1"))

	// Closed DB: completePasskeyAssertion -> 500.
	require.NoError(t, db.Close())
	events := &passkeyEventRecorder{}
	h.SetSecurityEvents(events)
	wClosed := httptest.NewRecorder()
	cClosed, _ := gin.CreateTestContext(wClosed)
	require.Nil(t, cClosed.Request)
	h.completePasskeyAssertion(context.Background(), cClosed, &passkeyResolvedUser{
		userID:  userID.String(),
		webUser: &WebAuthnUser{ID: []byte(userID.String())},
	}, &webauthn.Credential{ID: credPK}, parsedUV)
	assert.Equal(t, http.StatusInternalServerError, wClosed.Code)
	assert.True(t, events.hasContext)
	assert.Empty(t, events.correlation)
	assert.Equal(t, []securityevent.Event{{
		EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded,
		Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable,
	}}, events.events)
}

const testPasskeyJWTSecret = "test-passkey-jwt-secret-at-least-32-bytes" // #nosec G101 -- test fixture

func TestPasskeyLoginTokenSingleUseAndBinding(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	h := &Handler{
		redis:     rdb,
		log:       logger.New("error"),
		jwtSecret: testPasskeyJWTSecret,
	}

	ctx := context.Background()
	userID := "00000000-0000-4000-8000-000000000109"
	epoch := "epoch-1"

	tok, err := h.mintPasskeyLoginToken(userID, epoch)
	require.NoError(t, err)
	require.NotEmpty(t, tok)

	t.Run("rejects empty, malformed, wrong secret, and wrong purpose tokens", func(t *testing.T) {
		assert.Error(t, h.VerifyPasskeyLoginToken(ctx, "", userID, epoch))
		assert.Error(t, h.VerifyPasskeyLoginToken(ctx, "not-a-jwt", userID, epoch))

		wrongSecretTok, signErr := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"jti": uuid.NewString(), "user_id": userID, "purpose": passkeyTokenPurpose,
			"cred_epoch": epoch, "exp": time.Now().Add(time.Minute).Unix(),
		}).SignedString([]byte("different-secret-key-at-least-32-bytes"))
		require.NoError(t, signErr)
		assert.Error(t, h.VerifyPasskeyLoginToken(ctx, wrongSecretTok, userID, epoch))

		wrongPurposeTok, signErr := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"jti": uuid.NewString(), "user_id": userID, "purpose": "other",
			"cred_epoch": epoch, "exp": time.Now().Add(time.Minute).Unix(),
		}).SignedString([]byte(testPasskeyJWTSecret))
		require.NoError(t, signErr)
		assert.Error(t, h.VerifyPasskeyLoginToken(ctx, wrongPurposeTok, userID, epoch))
	})

	t.Run("rejects mismatched user or credential epoch without consuming token", func(t *testing.T) {
		err := h.VerifyPasskeyLoginToken(ctx, tok, "00000000-0000-4000-8000-000000000999", epoch)
		assert.Error(t, err)

		err = h.VerifyPasskeyLoginToken(ctx, tok, userID, "wrong-epoch")
		assert.Error(t, err)
	})

	t.Run("accepts matching user and epoch once, then rejects replay", func(t *testing.T) {
		require.NoError(t, h.VerifyPasskeyLoginToken(ctx, tok, userID, epoch))

		err := h.VerifyPasskeyLoginToken(ctx, tok, userID, epoch)
		assert.Error(t, err)
	})
}

func TestPasskeyLoginBeginRequiresWebAuthn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	h := &Handler{
		redis: rdb,
		log:   logger.New("error"),
	}

	r := gin.New()
	r.POST("/api/v1/auth/passkey/begin", h.PasskeyLoginBegin)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/begin", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}

func TestPasskeyLoginBeginIssuesChallengeWhenConfigured(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	wa, err := NewWebAuthnService("localhost", "ConcordVoice", []string{"http://localhost:3000"})
	require.NoError(t, err)

	h := &Handler{
		db:       db,
		redis:    rdb,
		log:      logger.New("error"),
		webauthn: wa,
	}

	r := gin.New()
	r.POST("/api/v1/auth/passkey/begin", h.PasskeyLoginBegin)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/begin", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.NotEmpty(t, body["challenge_id"])
	assert.NotNil(t, body["publicKey"])
}

func TestWebAuthnServicePasskeyMethods(t *testing.T) {
	wa, err := NewWebAuthnService("localhost", "ConcordVoice", []string{"http://localhost:3000"})
	require.NoError(t, err)

	u := &WebAuthnUser{
		ID:          []byte(uuid.NewString()),
		Name:        "alice",
		DisplayName: "Alice",
	}
	creation, regSess, err := wa.BeginRegistration(u, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	require.NoError(t, err)
	assert.NotNil(t, creation)
	assert.NotNil(t, regSess)

	assertion, loginSess, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	require.NoError(t, err)
	assert.NotNil(t, assertion)
	assert.NotNil(t, loginSess)
}

func encodeCOSEEC2P256PublicKey(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	b, err := pub.Bytes()
	require.NoError(t, err)
	// Uncompressed SEC1 point: 0x04 || X(32) || Y(32)
	require.Len(t, b, 65)
	coseMap := map[int]any{
		1:  2,  // kty: EC2
		3:  -7, // alg: ES256
		-1: 1,  // crv: P-256
		-2: b[1:33],
		-3: b[33:65],
	}
	encoded, err := cbor.Marshal(coseMap)
	require.NoError(t, err)
	return encoded
}

func buildSignedAssertionJSON(
	t *testing.T,
	priv *ecdsa.PrivateKey,
	rpID, origin, challengeB64 string,
	credID, userHandle []byte,
	flags byte,
	signCount uint32,
) json.RawMessage {
	t.Helper()
	clientData := map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	}
	clientDataJSON, err := json.Marshal(clientData)
	require.NoError(t, err)

	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	var scBuf [4]byte
	binary.BigEndian.PutUint32(scBuf[:], signCount)
	authData.Write(scBuf[:])

	clientDataHash := sha256.Sum256(clientDataJSON)
	signedPayload := append(authData.Bytes(), clientDataHash[:]...)
	digest := sha256.Sum256(signedPayload)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	require.NoError(t, err)

	credJSON, err := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(credID),
		"rawId": base64.RawURLEncoding.EncodeToString(credID),
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData.Bytes()),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataJSON),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString(userHandle),
		},
	})
	require.NoError(t, err)
	return credJSON
}

func TestPasskeyLoginFinishValidationAndAssertion(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	wa, err := NewWebAuthnService("localhost", "ConcordVoice", []string{"http://localhost:3000"})
	require.NoError(t, err)

	h := &Handler{
		db:        db,
		redis:     rdb,
		log:       logger.New("error"),
		webauthn:  wa,
		jwtSecret: testPasskeyJWTSecret,
	}

	r := gin.New()
	r.POST("/api/v1/auth/passkey/begin", h.PasskeyLoginBegin)
	r.POST("/api/v1/auth/passkey/finish", h.PasskeyLoginFinish)

	// Error paths before assertion verification.
	hNil := &Handler{log: logger.New("error")}
	rNil := gin.New()
	rNil.POST("/finish", hNil.PasskeyLoginFinish)
	wNil := httptest.NewRecorder()
	rNil.ServeHTTP(wNil, httptest.NewRequest(http.MethodPost, "/finish", strings.NewReader(`{}`)))
	assert.Equal(t, http.StatusServiceUnavailable, wNil.Code)

	wBadJSON := httptest.NewRecorder()
	r.ServeHTTP(wBadJSON, httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/finish", strings.NewReader(`{}`)))
	assert.Equal(t, http.StatusBadRequest, wBadJSON.Code)

	wBadUUID := httptest.NewRecorder()
	r.ServeHTTP(wBadUUID, httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/finish", strings.NewReader(`{"challenge_id":"bad","credential":{}}`)))
	assert.Equal(t, http.StatusBadRequest, wBadUUID.Code)

	wMissing := httptest.NewRecorder()
	r.ServeHTTP(wMissing, httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/finish", strings.NewReader(`{"challenge_id":"`+uuid.NewString()+`","credential":{}}`)))
	assert.Equal(t, http.StatusUnauthorized, wMissing.Code)

	// Seed a user + ECDSA P-256 passkey credential in DB.
	userID := dbtest.CreateUser(t, db)
	_, err = db.Exec(`UPDATE users SET credential_epoch = 'epoch-pk-1' WHERE id = $1`, userID)
	require.NoError(t, err)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cosePub := encodeCOSEEC2P256PublicKey(t, &priv.PublicKey)
	credID := []byte("passkey-cred-" + uuid.NewString()[:8])

	_, err = db.Exec(`
		INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key, sign_count, transports, is_passkey, backup_eligible, backup_state)
		VALUES ($1, $2, $3, 1, $4, TRUE, TRUE, FALSE)
	`, userID, credID, cosePub, pq.Array([]string{"internal"}))
	require.NoError(t, err)

	beginChallenge := func(t *testing.T) (string, string) {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/begin", nil))
		require.Equal(t, http.StatusOK, w.Code)
		var resp struct {
			ChallengeID string `json:"challenge_id"`
			PublicKey   struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		return resp.ChallengeID, resp.PublicKey.Challenge
	}

	// 1. Happy path: UP (0x01) + UV (0x04) + BE (0x08) + BS (0x10) = 0x1d, signCount=2.
	cid1, ch1 := beginChallenge(t)
	credJSON1 := buildSignedAssertionJSON(t, priv, "localhost", "http://localhost:3000", ch1, credID, []byte(userID.String()), 0x1d, 2)
	finBody1 := fmt.Sprintf(`{"challenge_id":%q,"credential":%s}`, cid1, credJSON1)
	wFin1 := httptest.NewRecorder()
	reqFin1 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/finish", strings.NewReader(finBody1))
	reqFin1.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wFin1, reqFin1)
	require.Equal(t, http.StatusOK, wFin1.Code, wFin1.Body.String())

	var finResp struct {
		PasskeyToken string `json:"passkey_token"`
		Email        string `json:"email"`
		Username     string `json:"username"`
	}
	require.NoError(t, json.Unmarshal(wFin1.Body.Bytes(), &finResp))
	require.NotEmpty(t, finResp.PasskeyToken)
	require.NoError(t, h.VerifyPasskeyLoginToken(context.Background(), finResp.PasskeyToken, userID.String(), "epoch-pk-1"))
	assert.Error(t, h.VerifyPasskeyLoginToken(context.Background(), finResp.PasskeyToken, userID.String(), "epoch-pk-1"))

	// Confirm sign_count=2 and backup_state=true were persisted.
	var storedCount int64
	var storedBS bool
	require.NoError(t, db.QueryRow(`SELECT sign_count, backup_state FROM user_mfa_webauthn WHERE credential_id = $1`, credID).Scan(&storedCount, &storedBS))
	assert.EqualValues(t, 2, storedCount)
	assert.True(t, storedBS)

	// 2. Rejects sign-count rollback (asserted=1 <= stored=2).
	cid2, ch2 := beginChallenge(t)
	credJSON2 := buildSignedAssertionJSON(t, priv, "localhost", "http://localhost:3000", ch2, credID, []byte(userID.String()), 0x05, 1)
	wFin2 := httptest.NewRecorder()
	r.ServeHTTP(wFin2, httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/finish", strings.NewReader(fmt.Sprintf(`{"challenge_id":%q,"credential":%s}`, cid2, credJSON2))))
	assert.Equal(t, http.StatusUnauthorized, wFin2.Code)

	// 3. Rejects UV=false (flags=0x01 only).
	cid3, ch3 := beginChallenge(t)
	credJSON3 := buildSignedAssertionJSON(t, priv, "localhost", "http://localhost:3000", ch3, credID, []byte(userID.String()), 0x01, 3)
	wFin3 := httptest.NewRecorder()
	r.ServeHTTP(wFin3, httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/finish", strings.NewReader(fmt.Sprintf(`{"challenge_id":%q,"credential":%s}`, cid3, credJSON3))))
	assert.Equal(t, http.StatusUnauthorized, wFin3.Code)

	// A failed lookup must always look the same to the client. Only the
	// restricted event distinguishes an ordinary denial from a storage fault.
	denied := securityevent.Event{
		EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeDenied,
		Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonChallengeInvalid,
		AuthMethod: securityevent.AuthWebAuthn,
	}
	degraded := securityevent.Event{
		EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded,
		Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable,
	}
	checkLookup := func(name, handle string, presentedID []byte, want securityevent.Event) {
		t.Run(name, func(t *testing.T) {
			cid, challenge := beginChallenge(t)
			events := &passkeyEventRecorder{}
			h.SetSecurityEvents(events)
			cred := buildSignedAssertionJSON(t, priv, "localhost", "http://localhost:3000", challenge, presentedID, []byte(handle), 0x05, 4)
			body := fmt.Sprintf(`{"challenge_id":%q,"credential":%s}`, cid, cred)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/finish", strings.NewReader(body)))
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.JSONEq(t, `{"error":"Passkey verification failed"}`, w.Body.String())
			assert.Equal(t, []securityevent.Event{want}, events.events)
		})
	}

	checkLookup("invalid handle", "invalid", credID, denied)
	checkLookup("missing account", uuid.NewString(), credID, denied)
	checkLookup("unknown credential", userID.String(), []byte("unregistered"), denied)

	_, err = db.Exec(`UPDATE user_mfa_webauthn SET is_passkey = FALSE WHERE credential_id = $1`, credID)
	require.NoError(t, err)
	checkLookup("non-passkey credential", userID.String(), credID, denied)

	// PostgreSQL accepts a NULL array element but the []string scan cannot.
	_, err = db.Exec(`UPDATE user_mfa_webauthn SET is_passkey = TRUE, transports = ARRAY[NULL]::text[] WHERE credential_id = $1`, credID)
	require.NoError(t, err)
	checkLookup("credential scan failure", userID.String(), credID, degraded)

	_, err = db.Exec(`UPDATE users SET disabled = TRUE WHERE id = $1`, userID)
	require.NoError(t, err)
	checkLookup("disabled account", userID.String(), credID, denied)

	require.NoError(t, db.Close())
	checkLookup("account lookup failure", userID.String(), credID, degraded)
}
