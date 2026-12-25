package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// The overlap through the real endpoints is in internal/mfa/pre_mfa_overlap_test.go.
// These cases drive each mint with the stale mfa_enabled_at it would have read.

func enableMFA(t *testing.T, rig familyTestRig) sql.NullTime {
	t.Helper()
	var at sql.NullTime
	require.NoError(t, rig.db.QueryRow(`UPDATE users SET mfa_enabled = TRUE, mfa_methods = '{totp}', mfa_enabled_at = clock_timestamp()
		WHERE id = $1 RETURNING mfa_enabled_at`, rig.user).Scan(&at))
	return at
}

func tokenRevoked(t *testing.T, rig familyTestRig, refresh string) bool {
	t.Helper()
	var revoked bool
	require.NoError(t, rig.db.QueryRow(`SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE token_hash = $1`,
		HashRefreshToken(refresh)).Scan(&revoked))
	return revoked
}

// liveTokens counts the user's unrevoked refresh tokens.
func liveTokens(t *testing.T, rig familyTestRig) int {
	t.Helper()
	var live int
	require.NoError(t, rig.db.QueryRow(`SELECT count(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL`, rig.user).Scan(&live))
	return live
}

// refreshOnce refreshes and returns the replacement secret, empty on a refusal.
func refreshOnce(t *testing.T, rig familyTestRig, refresh string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	c, w := familyTestContext()
	c.Request.Header.Set("X-Refresh-Token", refresh)
	rig.h.Refresh(c)
	var out struct {
		Refresh string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out), w.Body.String())
	return w, out.Refresh
}

func TestGraceRecoveryJudgesTheSuccessorOnMFA(t *testing.T) {
	for _, preMFA := range []bool{true, false} {
		t.Run(map[bool]string{true: "pre-MFA session ends", false: "post-MFA session recovers"}[preMFA], func(t *testing.T) {
			rig := newFamilyTestRig(t)
			mint, _ := familyTestContext()
			_, first, _, err := rig.h.IssueTokenPair(mint, rig.user, "")
			require.NoError(t, err)
			w, lost := refreshOnce(t, rig, first)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			older := `UPDATE users SET mfa_enabled_at = NOW() - INTERVAL '1 hour' WHERE id = $1`
			if preMFA {
				older = `UPDATE refresh_tokens SET created_at = NOW() - INTERVAL '1 hour' WHERE user_id = $1`
				_, err = rig.db.Exec(`UPDATE users SET mfa_enabled_at = NOW() WHERE id = $1`, rig.user)
				require.NoError(t, err)
			}
			_, err = rig.db.Exec(older, rig.user)
			require.NoError(t, err)
			mfa := &mfaMethodsStub{loginMethods: []string{"totp"}, enabledMethods: []string{"totp"}, challengeTok: "upgrade-token"}
			rig.h.SetMFAChecker(mfa)
			rec := &securityEventRecorder{}
			rig.h.SetSecurityEvents(rec)

			w, _ = refreshOnce(t, rig, first)

			assert.Empty(t, mfa.upgradeSession, "recovery never offers a challenge")
			assert.Equal(t, 1, liveTokens(t, rig))
			if !preMFA {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				return
			}
			// A plain 401: no challenge and no replay alert.
			require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
			assert.NotContains(t, w.Body.String(), "mfa_upgrade_required")
			for _, e := range rec.events {
				assert.NotEqual(t, securityevent.ReasonRefreshReplay, e.ReasonCode)
			}
			assert.False(t, tokenRevoked(t, rig, lost), "the successor stays live")
		})
	}
}

func TestRotationJudgesMFAEnabledAfterTheCheck(t *testing.T) {
	for _, proved := range []bool{false, true} {
		t.Run(map[bool]string{false: "owes the upgrade", true: "already proved"}[proved], func(t *testing.T) {
			rig := newFamilyTestRig(t)
			_, secret, sid, err := rig.h.IssueAccessAndRefresh(t.Context(), rig.user)
			require.NoError(t, err)
			source, err := rig.h.fetchActiveRefreshToken(HashRefreshToken(secret))
			require.NoError(t, err)
			enabledAt := enableMFA(t, rig)
			mfa := &mfaMethodsStub{loginMethods: []string{"totp"}, enabledMethods: []string{"totp"}, challengeTok: "upgrade-token"}
			rig.h.SetMFAChecker(mfa)
			if proved {
				require.NoError(t, rig.h.redis.Set(t.Context(), MFAUpgradeBypassKey(rig.user, sid), MFAUpgradeBypassValue(enabledAt.Time), time.Minute).Err())
			}

			c, w := familyTestContext()
			rig.h.rotateAndRespond(c, source, "", sql.NullTime{})

			assert.Equal(t, 1, liveTokens(t, rig))
			revoked := tokenRevoked(t, rig, secret)
			if proved {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.True(t, revoked, "the source was rotated")
				assert.Zero(t, rig.h.redis.Exists(t.Context(), MFAUpgradeBypassKey(rig.user, sid)).Val(), "the re-check spent the bypass")
				return
			}
			require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "mfa_upgrade_required")
			assert.Equal(t, sid, mfa.upgradeSession)
			assert.False(t, revoked, "the source stays live")
		})
	}
}

// Without an MFA checker there is nothing to repeat, so the refresh must not loop.
func TestRotationWithoutMFACheckerDoesNotRejudge(t *testing.T) {
	rig := newFamilyTestRig(t)
	_, secret, _, err := rig.h.IssueAccessAndRefresh(t.Context(), rig.user)
	require.NoError(t, err)
	source, err := rig.h.fetchActiveRefreshToken(HashRefreshToken(secret))
	require.NoError(t, err)
	enableMFA(t, rig)
	rig.h.mfaChecker = nil

	c, w := familyTestContext()
	rig.h.rotateAndRespond(c, source, "", sql.NullTime{})

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestMFAEnabledSince(t *testing.T) {
	first := sql.NullTime{Time: time.Unix(1, 0), Valid: true}
	second := sql.NullTime{Time: time.Unix(2, 0), Valid: true}
	assert.False(t, mfaEnabledSince(sql.NullTime{}, sql.NullTime{}), "off throughout")
	assert.True(t, mfaEnabledSince(sql.NullTime{}, first), "turned on")
	assert.False(t, mfaEnabledSince(first, first), "on throughout")
	assert.True(t, mfaEnabledSince(first, second), "turned off and on again")
	assert.False(t, mfaEnabledSince(first, sql.NullTime{}), "turned off")
}

func TestMintWithoutMFARefusesWhenMFAWasTurnedOn(t *testing.T) {
	rig := newFamilyTestRig(t)
	at := enableMFA(t, rig)

	_, _, _, err := rig.h.IssueAccessAndRefreshWithoutMFA(t.Context(), rig.user, sql.NullTime{})
	require.ErrorIs(t, err, ErrMFARequired)
	require.Zero(t, liveTokens(t, rig))

	// MFA was already on when no factor was owed (a legacy sms entry).
	_, _, _, err = rig.h.IssueAccessAndRefreshWithoutMFA(t.Context(), rig.user, at)
	require.NoError(t, err)
	require.Equal(t, 1, liveTokens(t, rig))

	tx, err := rig.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	require.ErrorIs(t, rig.h.noMFAEnabledSince(rig.user, at)(t.Context(), tx), ErrMFAProofUnavailable)
}
