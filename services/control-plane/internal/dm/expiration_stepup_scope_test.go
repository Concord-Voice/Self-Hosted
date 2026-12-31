package dm

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/backuphash"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

func (hs *softLockHarness) patchExpirationAs(t *testing.T, userID, convID, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PATCH("/dm/conversations/:id/expiration", func(c *gin.Context) {
		c.Set("user_id", userID)
		claims := jwt.MapClaims{"cred_epoch": hs.epoch}
		c.Set(middleware.JWTClaimsContextKey, claims)
		hs.withIdentity(c, userID)
		hs.handler.UpdateExpiration(c)
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/dm/conversations/"+convID+"/expiration", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	return w
}

func (hs *softLockHarness) seedGroupConv(t *testing.T) (convID, adminID, memberID string) {
	t.Helper()
	adminID, memberID = hs.actor, hs.peer
	require.NoError(t, hs.db.QueryRow(
		`INSERT INTO dm_conversations (is_group, is_personal, created_by) VALUES (true, false, $1) RETURNING id`,
		adminID,
	).Scan(&convID))
	t.Cleanup(func() {
		_, _ = hs.db.Exec(`DELETE FROM dm_conversations WHERE id = $1`, convID)
	})
	for uid, role := range map[string]string{adminID: "admin", memberID: "member"} {
		_, err := hs.db.Exec(
			`INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, $3)`,
			convID, uid, role,
		)
		require.NoError(t, err)
	}
	return convID, adminID, memberID
}

func TestDMExpiration_OneToOneRetroactiveApplyScopesToActorOnly(t *testing.T) {
	hs := newSoftLockHarness(t)
	hs.handler.SetPinnedExpirer(nil)
	actorMsg := insertUpdateTestMessage(t, hs.db, hs.convID, hs.actor, "actor-msg")
	peerMsg := insertUpdateTestMessage(t, hs.db, hs.convID, hs.peer, "peer-msg")

	// Reject current_password and non-string step-up fields with 400.
	bad := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply","current_password":"secret"}`) // pragma: allowlist secret
	require.Equal(t, http.StatusBadRequest, bad.Code, bad.Body.String())
	badMFA := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply","mfa_code":123}`)
	require.Equal(t, http.StatusBadRequest, badMFA.Code, badMFA.Body.String())
	badTok := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply","step_up_token":123}`)
	require.Equal(t, http.StatusBadRequest, badTok.Code, badTok.Body.String())
	badType := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":"not-an-int","retroactive":"apply"}`)
	require.Equal(t, http.StatusBadRequest, badType.Code, badType.Body.String())

	// Without step-up, retroactive apply requires password token.
	refused := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply"}`)
	require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(refused.Body.Bytes(), &body))
	assert.Equal(t, true, body["password_required"])

	// Foreign purpose token (dm.clear) is refused.
	wrongTok := hs.mintToken(t, stepup.PurposeDMClear)
	wrong := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply","step_up_token":"`+wrongTok+`"}`)
	require.Equal(t, http.StatusForbidden, wrong.Code, wrong.Body.String())
	require.NoError(t, json.Unmarshal(wrong.Body.Bytes(), &body))
	assert.Equal(t, true, body["step_up_token_invalid"])

	// Valid dm.expiration token succeeds and stamps ONLY actor's message.
	okTok := hs.mintToken(t, stepup.PurposeDMExpiration)
	ok := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply","step_up_token":"`+okTok+`"}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	var actorExp, peerExp sql.NullTime
	require.NoError(t, hs.db.QueryRow(`SELECT expires_at FROM dm_messages WHERE id = $1`, actorMsg).Scan(&actorExp))
	require.NoError(t, hs.db.QueryRow(`SELECT expires_at FROM dm_messages WHERE id = $1`, peerMsg).Scan(&peerExp))
	assert.True(t, actorExp.Valid, "actor's own message should be stamped")
	assert.False(t, peerExp.Valid, "peer's message must remain unstamped in a 1:1 DM")
}

func TestDMExpiration_OneToOneIncludePinnedTransitionDropsPeerHeldWithoutExpiring(t *testing.T) {
	hs := newSoftLockHarness(t)
	hs.handler.SetPinnedExpirer(nil)
	hs.setOwnRule(t, false)

	actorPin := insertUpdateTestMessage(t, hs.db, hs.convID, hs.actor, "actor-pin")
	peerPin := insertUpdateTestMessage(t, hs.db, hs.convID, hs.peer, "peer-pin")
	_, err := hs.db.Exec(`UPDATE dm_messages SET pinned_at = NOW(), pinned_by = user_id WHERE id = ANY($1::uuid[])`,
		"{"+actorPin+","+peerPin+"}")
	require.NoError(t, err)

	// Start timer keeping pins (K).
	w := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply","include_pinned":false}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// Seed held_expires_at on peerPin to simulate a pin created under K.
	_, err = hs.db.Exec(`UPDATE dm_messages SET held_expires_at = NOW() + INTERVAL '2 hours', expires_at = NULL WHERE id = $1`, peerPin)
	require.NoError(t, err)

	// Re-enable step-up and switch include_pinned false -> true (K -> !K) with new_only.
	hs.setOwnRule(t, true)
	refused := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"new_only","include_pinned":true}`)
	require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())

	okTok := hs.mintToken(t, stepup.PurposeDMExpiration)
	ok := hs.patchExpirationAs(t, hs.actor, hs.convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"new_only","include_pinned":true,"step_up_token":"`+okTok+`"}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	var actorExp, actorHeld, peerExp, peerHeld sql.NullTime
	require.NoError(t, hs.db.QueryRow(`SELECT expires_at, held_expires_at FROM dm_messages WHERE id = $1`, actorPin).Scan(&actorExp, &actorHeld))
	require.NoError(t, hs.db.QueryRow(`SELECT expires_at, held_expires_at FROM dm_messages WHERE id = $1`, peerPin).Scan(&peerExp, &peerHeld))
	assert.True(t, actorExp.Valid, "actor's held pin is released to expires_at")
	assert.False(t, actorHeld.Valid)
	assert.False(t, peerExp.Valid, "peer's pin must NOT expire on 1:1 transition")
	assert.False(t, peerHeld.Valid, "peer's held stamp must be cleared to preserve I-HELD")
}

func TestDMExpiration_GroupApplyAllMembersAndMFABusyRefund(t *testing.T) {
	hs := newSoftLockHarness(t)
	hs.handler.SetPinnedExpirer(nil)
	hs.enrollMFA(t)
	convID, adminID, memberID := hs.seedGroupConv(t)
	adminMsg := insertUpdateTestMessage(t, hs.db, convID, adminID, "admin-msg")
	memberMsg := insertUpdateTestMessage(t, hs.db, convID, memberID, "member-msg")

	hs.verifier.err = backuphash.ErrBusy
	busy := hs.patchExpirationAs(t, adminID, convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply","mfa_code":"`+softLockGoodCode+`"}`)
	hs.verifier.err = nil
	require.Equal(t, http.StatusServiceUnavailable, busy.Code, busy.Body.String())

	ok := hs.patchExpirationAs(t, adminID, convID,
		`{"mode":"set","window_seconds":3600,"retroactive":"apply","mfa_code":"`+softLockGoodCode+`"}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	var adminExp, memberExp sql.NullTime
	require.NoError(t, hs.db.QueryRow(`SELECT expires_at FROM dm_messages WHERE id = $1`, adminMsg).Scan(&adminExp))
	require.NoError(t, hs.db.QueryRow(`SELECT expires_at FROM dm_messages WHERE id = $1`, memberMsg).Scan(&memberExp))
	assert.True(t, adminExp.Valid)
	assert.True(t, memberExp.Valid, "group admin apply covers all members")

	// Confirm author marker stayed NULL for group DM.
	var marker sql.NullString
	require.NoError(t, hs.db.QueryRow(`SELECT expiration_backfill_author_id FROM dm_conversations WHERE id = $1`, convID).Scan(&marker))
	assert.False(t, marker.Valid)

	// Confirm non-destructive new_only without include_pinned change skips step-up.
	nonDestructive := hs.patchExpirationAs(t, adminID, convID,
		`{"mode":"set","window_seconds":86400,"retroactive":"new_only"}`)
	require.Equal(t, http.StatusOK, nonDestructive.Code, nonDestructive.Body.String())
}

func TestDMExpiration_MFABudgetExhaustedReturns429(t *testing.T) {
	hs := newSoftLockHarness(t)
	hs.handler.SetPinnedExpirer(nil)
	hs.enrollMFA(t)

	var last *httptest.ResponseRecorder
	for range 12 {
		last = hs.patchExpirationAs(t, hs.actor, hs.convID,
			`{"mode":"set","window_seconds":3600,"retroactive":"apply","mfa_code":"000000"}`)
		if last.Code == http.StatusTooManyRequests {
			break
		}
	}
	require.NotNil(t, last)
	require.Equal(t, http.StatusTooManyRequests, last.Code, last.Body.String())
	assert.NotEmpty(t, last.Header().Get("Retry-After"))
}
