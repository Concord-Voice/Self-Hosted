//go:build integration

package age

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func signV2Body(t *testing.T, key *rsa.PrivateKey, c Claim) string {
	t.Helper()
	msg, err := c.CanonicalBytes()
	require.NoError(t, err)
	h := sha256.Sum256(msg)
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	require.NoError(t, err)
	body := map[string]any{
		"canonical_version":       c.CanonicalVersion,
		"valid_age":               c.ValidAge,
		"nsfw_auth":               c.NSFWAuth,
		"jurisdiction_obligation": c.JurisdictionObligation,
		"obligation_sources":      c.ObligationSources,
		"confidence":              c.Confidence,
		"conflict_flag":           c.ConflictFlag,
		"claim_kind":              c.ClaimKind,
		"assurance_provider":      c.AssuranceProvider,
		"assured_date":            c.AssuredDate,
		"assurance_sub_hash":      c.AssuranceSubHash,
		"attestation_date":        c.AttestationDate,
		"nonce":                   c.Nonce,
		"timestamp":               c.Timestamp,
		"key_version":             c.KeyVersion,
		"client_version":          c.ClientVersion,
		"signature":               base64.StdEncoding.EncodeToString(sig),
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return string(b)
}

// TestAgeReenable_RoundTripClearsPrecedence proves that re-enabling an
// age-disabled user via admin.ReenableAgeAccount returns GET /api/v1/age/status
// to verified=false and allows a fresh signed claim with valid_age=true on a
// new login family without hitting Model A precedence lock or account_disabled.
func TestAgeReenable_RoundTripClearsPrecedence(t *testing.T) {
	env, cleanup := setupAgeIT(t, true)
	defer cleanup()

	userUUID, err := uuid.Parse(env.userID)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = env.db.ExecContext(context.Background(), `DELETE FROM admin_audit_log WHERE detail->>'target_user_id' = $1`, env.userID)
		_, _ = env.db.ExecContext(context.Background(), `DELETE FROM user_sso_identities WHERE user_id = $1`, env.userID)
	})

	// Link an SSO identity so the initial disabling claim is high-precedence assurance.
	const provider = "apple"
	const providerUserID = "apple-sub-reenable-it"
	_, err = env.db.ExecContext(context.Background(), `
		INSERT INTO user_sso_identities (user_id, provider, provider_user_id, provider_email)
		VALUES ($1, $2, $3, $4)`,
		env.userID, provider, providerUserID, "reenable@test.local")
	require.NoError(t, err)

	underage := env.freshClaim()
	underage.CanonicalVersion = CanonicalVersionV2
	underage.ValidAge = false
	underage.NSFWAuth = false
	underage.ClaimKind = ClaimKindAssurance
	underage.AssuranceProvider = provider
	underage.AssuredDate = time.Now().UTC().Format(time.RFC3339)
	underage.AssuranceSubHash = ComputeAssuranceSubHash(provider, providerUserID)
	underage.Confidence = ConfidenceHigh
	underage.ObligationSources = []string{"sso"}

	w := env.submit(t, signV2Body(t, env.key, underage))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, env.userDisabled(t))

	// Claim submission must be blocked by the handler's fail-closed denylist check while disabled.
	blockedClaim := env.submit(t, env.signBody(t, env.freshClaim(), nil))
	assert.Equal(t, http.StatusForbidden, blockedClaim.Code)
	assert.Equal(t, "account_disabled", env.errorCode(t, blockedClaim))

	res, err := admin.ReenableAgeAccount(
		context.Background(),
		admin.NewAuditLog(env.db),
		env.rdb,
		logger.NewWithWriter(&bytes.Buffer{}),
		admin.AgeReenableRequest{
			UserID:    userUUID,
			Reason:    admin.AgeReenableReasonAgedIn,
			TicketRef: "IT-62",
			Actor:     "integration-op",
			SourceRef: "adminctl",
		},
	)
	require.NoError(t, err)
	assert.True(t, res.Reenabled)
	assert.True(t, res.PreviousRecordCleared)
	assert.True(t, res.DenylistCleared)
	assert.False(t, env.userDisabled(t))

	// Prior login family was revoked at disablement; user signs in on a fresh family.
	env.actor = dbtest.ActorContext(context.Background(), t, env.db, env.userID)

	statusW := env.getStatus(t)
	require.Equal(t, http.StatusOK, statusW.Code, statusW.Body.String())
	sb := env.statusBody(t, statusW)
	assert.False(t, sb.Verified)

	// Fresh lower-precedence attestation claim succeeds because the old assurance row was deleted.
	fresh := env.freshClaim()
	fresh.ValidAge = true
	fresh.NSFWAuth = false
	freshW := env.submit(t, env.signBody(t, fresh, nil))
	require.Equal(t, http.StatusOK, freshW.Code, freshW.Body.String())

	afterW := env.getStatus(t)
	require.Equal(t, http.StatusOK, afterW.Code, afterW.Body.String())
	after := env.statusBody(t, afterW)
	assert.True(t, after.Verified)
	assert.True(t, after.ValidAge)
}
