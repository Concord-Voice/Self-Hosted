package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testPKCEPair(t *testing.T) (challenge, verifier string) {
	t.Helper()
	verifier = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_0123"
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return challenge, verifier
}

func signRecoveryGoogleIDToken(t *testing.T, priv *rsa.PrivateKey, sub, nonce string, emailVerified bool, iat time.Time) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            sub,
		"email":          "user@example.com",
		"email_verified": emailVerified,
		"nonce":          nonce,
		"iat":            iat.Unix(),
		"exp":            iat.Add(15 * time.Minute).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "rec-kid"
	signed, err := tok.SignedString(priv)
	require.NoError(t, err)
	return signed
}

func newRecoveryTestGoogleProvider(t *testing.T) (*GoogleProvider, *rsa.PrivateKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := jwksServerForKey(t, priv, "rec-kid")
	t.Cleanup(jwks.Close)

	prov, err := NewGoogleProvider(GoogleConfig{
		ClientID:     "test-client.apps.googleusercontent.com",
		RedirectURI:  "http://127.0.0.1:43210/oauth/callback",
		JWKSEndpoint: jwks.URL,
		Issuer:       "https://accounts.google.com",
	})
	require.NoError(t, err)
	return prov, priv
}

func TestVerifyRecoverySSOReauth(t *testing.T) {
	prov, priv := newRecoveryTestGoogleProvider(t)
	challenge, verifier := testPKCEPair(t)
	nonce := "nonce-1234567890"
	now := time.Now().UTC()
	snapshot := []RecoverySSOIdentityTuple{
		{ID: "snap-1", Provider: "google", ProviderUserID: "sub-matched"},
	}

	t.Run("valid fresh token matches snapshot tuple", func(t *testing.T) {
		token := signRecoveryGoogleIDToken(t, priv, "sub-matched", nonce, true, now)
		got, err := VerifyRecoverySSOReauth(context.Background(), RecoverySSOReauthInput{
			InstanceType:       "hosted",
			ProviderName:       "google",
			ExpectedProvider:   "google",
			Provider:           prov,
			IDToken:            token,
			Nonce:              nonce,
			ExpectedNonce:      nonce,
			CodeChallenge:      challenge,
			CodeVerifier:       verifier,
			SnapshotIdentities: snapshot,
		})
		require.NoError(t, err)
		assert.Equal(t, "snap-1", got.IdentityID)
		assert.Equal(t, "google", got.Provider)
		assert.Equal(t, "sub-matched", got.ProviderUserID)
	})

	t.Run("self-hosted rejected with sso_disabled_self_hosted", func(t *testing.T) {
		token := signRecoveryGoogleIDToken(t, priv, "sub-matched", nonce, true, now)
		_, err := VerifyRecoverySSOReauth(context.Background(), RecoverySSOReauthInput{
			InstanceType:       "self-hosted",
			ProviderName:       "google",
			ExpectedProvider:   "google",
			Provider:           prov,
			IDToken:            token,
			Nonce:              nonce,
			ExpectedNonce:      nonce,
			CodeChallenge:      challenge,
			CodeVerifier:       verifier,
			SnapshotIdentities: snapshot,
		})
		require.ErrorIs(t, err, ErrSSODisabledSelfHosted)
		assert.Equal(t, ErrCodeSSODisabledSelfHosted, RecoverySSOErrorCode(err))
	})

	t.Run("stale iat older than 5m rejected", func(t *testing.T) {
		token := signRecoveryGoogleIDToken(t, priv, "sub-matched", nonce, true, now.Add(-6*time.Minute))
		_, err := VerifyRecoverySSOReauth(context.Background(), RecoverySSOReauthInput{
			InstanceType:       "hosted",
			ProviderName:       "google",
			ExpectedProvider:   "google",
			Provider:           prov,
			IDToken:            token,
			Nonce:              nonce,
			ExpectedNonce:      nonce,
			CodeChallenge:      challenge,
			CodeVerifier:       verifier,
			SnapshotIdentities: snapshot,
		})
		require.ErrorIs(t, err, ErrRecoverySSONotFresh)
		assert.Equal(t, "reauth_not_fresh", RecoverySSOErrorCode(err))
	})

	t.Run("pkce mismatch rejected", func(t *testing.T) {
		token := signRecoveryGoogleIDToken(t, priv, "sub-matched", nonce, true, now)
		_, err := VerifyRecoverySSOReauth(context.Background(), RecoverySSOReauthInput{
			InstanceType:       "hosted",
			ProviderName:       "google",
			ExpectedProvider:   "google",
			Provider:           prov,
			IDToken:            token,
			Nonce:              nonce,
			ExpectedNonce:      nonce,
			CodeChallenge:      challenge,
			CodeVerifier:       "wrong-verifier-0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
			SnapshotIdentities: snapshot,
		})
		require.ErrorIs(t, err, ErrRecoverySSOPKCEFailed)
	})

	t.Run("nonce mismatch rejected", func(t *testing.T) {
		token := signRecoveryGoogleIDToken(t, priv, "sub-matched", nonce, true, now)
		_, err := VerifyRecoverySSOReauth(context.Background(), RecoverySSOReauthInput{
			InstanceType:       "hosted",
			ProviderName:       "google",
			ExpectedProvider:   "google",
			Provider:           prov,
			IDToken:            token,
			Nonce:              "wrong-nonce",
			ExpectedNonce:      nonce,
			CodeChallenge:      challenge,
			CodeVerifier:       verifier,
			SnapshotIdentities: snapshot,
		})
		require.ErrorIs(t, err, ErrRecoverySSONonceMismatch)
	})

	t.Run("snapshot identity mismatch rejected", func(t *testing.T) {
		token := signRecoveryGoogleIDToken(t, priv, "sub-other", nonce, true, now)
		_, err := VerifyRecoverySSOReauth(context.Background(), RecoverySSOReauthInput{
			InstanceType:       "hosted",
			ProviderName:       "google",
			ExpectedProvider:   "google",
			Provider:           prov,
			IDToken:            token,
			Nonce:              nonce,
			ExpectedNonce:      nonce,
			CodeChallenge:      challenge,
			CodeVerifier:       verifier,
			SnapshotIdentities: snapshot,
		})
		require.ErrorIs(t, err, ErrRecoverySSOIdentityMismatch)
	})

	t.Run("unverified email rejected", func(t *testing.T) {
		token := signRecoveryGoogleIDToken(t, priv, "sub-matched", nonce, false, now)
		_, err := VerifyRecoverySSOReauth(context.Background(), RecoverySSOReauthInput{
			InstanceType:       "hosted",
			ProviderName:       "google",
			ExpectedProvider:   "google",
			Provider:           prov,
			IDToken:            token,
			Nonce:              nonce,
			ExpectedNonce:      nonce,
			CodeChallenge:      challenge,
			CodeVerifier:       verifier,
			SnapshotIdentities: snapshot,
		})
		require.ErrorIs(t, err, ErrRecoverySSOEmailUnverified)
	})
}

func TestHandlerRegistry(t *testing.T) {
	var nilHandler *Handler
	assert.Nil(t, nilHandler.Registry())

	reg := NewRegistry()
	h := NewHandler(HandlerDeps{Registry: reg})
	assert.Same(t, reg, h.Registry())
}
