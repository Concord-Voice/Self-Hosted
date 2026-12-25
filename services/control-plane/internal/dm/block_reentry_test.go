package dm_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmblock"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// DM re-entry after a block (spec §4.7, AC6; plan Task 8 step 6). A re-entering
// user always reaches the conversation's current epoch, with no admin and no
// rotation budget.

const pathE2EEKeysPrefix = "/api/v1/e2ee/keys/"

// reentryGroup: O (admin, creator), M and B, all at epoch 1. O is friends with
// M and B, so O can re-add either.
type reentryGroup struct {
	ts      *testhelpers.TestServer
	convID  string
	o, m, b testhelpers.TestUser
}

func newReentryGroup(t *testing.T, prefix string) reentryGroup {
	t.Helper()
	ts := setupTS(t)
	g := reentryGroup{ts: ts,
		o: ts.CreateTestUser(t, prefix+"_o"),
		m: ts.CreateTestUser(t, prefix+"_m"),
		b: ts.CreateTestUser(t, prefix+"_b"),
	}
	ts.CreateFriendship(t, g.o.ID, g.m.ID, statusAccepted)
	ts.CreateFriendship(t, g.o.ID, g.b.ID, statusAccepted)
	g.convID = ts.CreateGroupDMConversation(t, g.o.ID, g.m.ID, g.b.ID)
	_, err := ts.DB.Exec(`UPDATE dm_participants SET role = 'admin' WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.o.ID)
	require.NoError(t, err)
	for _, u := range []testhelpers.TestUser{g.o, g.m, g.b} {
		ts.SeedDMKey(t, g.convID, u.ID, 1)
	}
	return g
}

// blockAndReconcile: B blocks M and the reconciler removes B, fencing 1 -> 2.
func (g reentryGroup) blockAndReconcile(t *testing.T) {
	t.Helper()
	w := g.ts.DoRequest(http.MethodPost, "/api/v1/friends/"+g.m.ID+"/block", nil, testhelpers.AuthHeaders(g.b.AccessToken))
	require.Less(t, w.Code, 300, w.Body.String())
	reconciler := dmblock.New(g.ts.DB, nil)
	reconciler.SetVoiceEject(func(context.Context, string, uuid.UUID) error { return nil })
	_, err := reconciler.ReconcileDue(context.Background(), 10)
	require.NoError(t, err)
	require.Zero(t, g.count(t, `SELECT COUNT(*) FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.b.ID),
		"the block removed B")
	require.Zero(t, g.count(t, `SELECT COUNT(*) FROM dm_channel_keys WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.b.ID),
		"B holds no wrap")
	require.Equal(t, 1, g.count(t, `SELECT COUNT(*) FROM dm_key_revocations
		WHERE conversation_id = $1 AND revoked_epoch = 1 AND successor_epoch = 2 AND reason = 'user_blocked'`, g.convID))
}

// unblockForTest stands in for an unblock: no route exists (spec §1). It
// removes the blocked friendship row after the reconciler acknowledged the
// obligation, and with restoreFriendship makes B and M friends again. A
// future unblock route must keep these tests passing.
func (g reentryGroup) unblockForTest(t *testing.T, restoreFriendship bool) {
	t.Helper()
	_, err := g.ts.DB.Exec(`DELETE FROM friendships WHERE status = 'blocked'
		AND ((requester_id = $1 AND addressee_id = $2) OR (requester_id = $2 AND addressee_id = $1))`, g.b.ID, g.m.ID)
	require.NoError(t, err)
	if restoreFriendship {
		g.ts.CreateFriendship(t, g.b.ID, g.m.ID, statusAccepted)
	}
}

func (g reentryGroup) count(t *testing.T, query string, args ...interface{}) int {
	t.Helper()
	var n int
	require.NoError(t, g.ts.DB.QueryRow(query, args...).Scan(&n))
	return n
}

func (g reentryGroup) setBudget(t *testing.T, n int) {
	t.Helper()
	require.NoError(t, g.ts.Redis.Set(context.Background(), fmt.Sprintf("ratelimit:dm_rotate:%s", g.convID), n, 24*time.Hour).Err())
}

func (g reentryGroup) budget(t *testing.T) int {
	t.Helper()
	n, err := g.ts.Redis.Get(context.Background(), fmt.Sprintf("ratelimit:dm_rotate:%s", g.convID)).Int()
	require.NoError(t, err)
	return n
}

func (g reentryGroup) claim(t *testing.T, by testhelpers.TestUser, version int, users ...testhelpers.TestUser) (int, string) {
	t.Helper()
	wrapped := make(map[string]string, len(users))
	for _, u := range users {
		wrapped[u.ID] = fmt.Sprintf("wrapped-%s-v%d", u.ID, version)
	}
	w := g.ts.DoRequest(http.MethodPost, pathE2EEKeysPrefix+g.convID,
		g.ts.WithWrappedKeyVersions(t, map[string]interface{}{"wrapped_keys": wrapped, "key_version": version}), testhelpers.AuthHeaders(by.AccessToken))
	return w.Code, w.Body.String()
}

func (g reentryGroup) readd(t *testing.T) {
	t.Helper()
	w := g.ts.DoRequest(http.MethodPost, pathDMConversationsPrefix+g.convID+pathMembers,
		map[string]interface{}{"user_id": g.b.ID}, testhelpers.AuthHeaders(g.o.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func (g reentryGroup) currentKey(t *testing.T, by testhelpers.TestUser) (int, map[string]interface{}) {
	t.Helper()
	w := g.ts.DoRequest(http.MethodGet, pathE2EEKeysPrefix+g.convID, nil, testhelpers.AuthHeaders(by.AccessToken))
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	return w.Code, body
}

// sendWS sends a DM message over the user's WebSocket at keyVersion and
// waits for the hub's ack.
func (g reentryGroup) sendWS(t *testing.T, conn *gorillaWS.Conn, keyVersion int, nonce string) {
	t.Helper()
	require.NoError(t, conn.WriteJSON(map[string]interface{}{
		"type": "dm_message",
		"data": map[string]interface{}{
			"conversation_id": g.convID,
			"content":         testhelpers.ValidCiphertext(),
			"key_version":     keyVersion,
			"nonce":           nonce,
		},
	}))
	readVisibilityFrame(t, conn, "dm_message_ack")
}

// requireBothReadEachOther: each user's message list holds both messages
// at keyVersion.
func (g reentryGroup) requireBothReadEachOther(t *testing.T, keyVersion int) {
	t.Helper()
	for _, reader := range []testhelpers.TestUser{g.b, g.m} {
		w := g.ts.DoRequest(http.MethodGet, pathDMConversationsPrefix+g.convID+"/messages", nil, testhelpers.AuthHeaders(reader.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var listed []map[string]interface{}
		var wrapped map[string]interface{}
		testhelpers.ParseJSON(t, w, &wrapped)
		raw, ok := wrapped["messages"].([]interface{})
		require.True(t, ok, w.Body.String())
		for _, item := range raw {
			if m, ok := item.(map[string]interface{}); ok && m["type"] != "system" {
				listed = append(listed, m)
			}
		}
		authors := map[string]bool{}
		for _, m := range listed {
			if v, ok := m["key_version"].(float64); ok && int(v) == keyVersion {
				if id, ok := m["user_id"].(string); ok {
					authors[id] = true
				}
			}
		}
		assert.True(t, authors[g.b.ID] && authors[g.m.ID], "%s reads both messages at epoch %d: %s", reader.Username, keyVersion, w.Body.String())
	}
}

func (g reentryGroup) requireEpochRevokedOnEdit(t *testing.T, author testhelpers.TestUser, keyVersion, current int) {
	t.Helper()
	messageID := insertDMMessage(t, g.ts, g.convID, author.ID, testhelpers.ValidCiphertext())
	w := g.ts.DoRequest(http.MethodPatch, pathDMConversationsPrefix+g.convID+pathMsgSlash+messageID,
		map[string]interface{}{"content": testhelpers.ValidCiphertext(), "key_version": keyVersion},
		testhelpers.AuthHeaders(author.AccessToken))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, "epoch_revoked", body["code"])
	assert.EqualValues(t, current, body["current_epoch"])
}

func TestBlockFenceUnblockReaddBothSidesShareEpoch(t *testing.T) {
	g := newReentryGroup(t, "reentry_share")
	g.blockAndReconcile(t)

	g.requireEpochRevokedOnEdit(t, g.m, 1, 2)
	code, body := g.claim(t, g.m, 2, g.o, g.m)
	require.Equal(t, http.StatusOK, code, "M's fenced claim: %s", body)

	g.unblockForTest(t, false)
	g.setBudget(t, dmlimits.MaxGroupParticipants)
	g.readd(t)

	code, body = g.claim(t, g.o, 3, g.o, g.m, g.b)
	require.Equal(t, http.StatusTooManyRequests, code, "an unfenced claim with the budget spent: %s", body)

	code, key := g.currentKey(t, g.b)
	require.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, "NO_KEY_YET", key["code"])
	assert.Equal(t, true, key["pending"])

	code, body = g.claim(t, g.m, 2, g.b)
	require.Equal(t, http.StatusOK, code, "a non-admin holder rewraps the current epoch for B: %s", body)
	assert.Equal(t, dmlimits.MaxGroupParticipants, g.budget(t), "a rewrap spends no budget")

	code, key = g.currentKey(t, g.b)
	require.Equal(t, http.StatusOK, code)
	keyBody, ok := key["key"].(map[string]interface{})
	require.True(t, ok)
	assert.EqualValues(t, 2, keyBody["key_version"])

	bConn := connectVisibilityWS(t, g.ts, g.b.AccessToken, g.convID, true)
	mConn := connectVisibilityWS(t, g.ts, g.m.AccessToken, g.convID, true)
	g.sendWS(t, bConn, 2, "reentry-b")
	g.sendWS(t, mConn, 2, "reentry-m")
	g.requireBothReadEachOther(t, 2)
}

func TestReaddWhileFenceUnmintedCompletesFencedSuccessor(t *testing.T) {
	g := newReentryGroup(t, "reentry_unminted")
	g.blockAndReconcile(t)
	g.unblockForTest(t, false)
	g.setBudget(t, dmlimits.MaxGroupParticipants)
	g.readd(t)

	code, body := g.claim(t, g.m, 1, g.b)
	require.Equal(t, http.StatusOK, code, "B is rewrapped at the epoch the holders still hold: %s", body)
	code, key := g.currentKey(t, g.b)
	require.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, "REVOKED_EPOCH", key["code"])
	assert.EqualValues(t, 2, key["successor_epoch"])

	code, body = g.claim(t, g.b, 2, g.o, g.m, g.b)
	require.Equal(t, http.StatusOK, code, "B (non-admin) completes the fenced successor: %s", body)
	assert.Equal(t, dmlimits.MaxGroupParticipants, g.budget(t), "a fenced claim spends no budget")

	bConn := connectVisibilityWS(t, g.ts, g.b.AccessToken, g.convID, true)
	mConn := connectVisibilityWS(t, g.ts, g.m.AccessToken, g.convID, true)
	g.sendWS(t, bConn, 2, "unminted-b")
	g.sendWS(t, mConn, 2, "unminted-m")
	g.requireBothReadEachOther(t, 2)
}

func TestStaleReaddedClientIsRefusedWithoutSideEffects(t *testing.T) {
	g := newReentryGroup(t, "reentry_stale")
	g.blockAndReconcile(t)
	code, body := g.claim(t, g.m, 2, g.o, g.m)
	require.Equal(t, http.StatusOK, code, body)
	g.unblockForTest(t, false)
	g.readd(t)

	g.requireEpochRevokedOnEdit(t, g.b, 1, 2)
	before := g.count(t, `SELECT COUNT(*) FROM dm_channel_keys WHERE conversation_id = $1`, g.convID)
	code, body = g.claim(t, g.b, 3, g.o, g.m, g.b)
	require.GreaterOrEqual(t, code, 400, "B is no holder of epoch 2, so its claim of 3 is refused: %s", body)
	require.Less(t, code, 500, body)
	assert.Equal(t, before, g.count(t, `SELECT COUNT(*) FROM dm_channel_keys WHERE conversation_id = $1`, g.convID),
		"the refused claim writes nothing")
	assert.Zero(t, g.count(t, `SELECT COUNT(*) FROM dm_key_revocations WHERE conversation_id = $1 AND revoked_epoch >= 2`, g.convID))

	code, key := g.currentKey(t, g.b)
	require.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, "NO_KEY_YET", key["code"])
	code, body = g.claim(t, g.m, 2, g.b)
	require.Equal(t, http.StatusOK, code, body)
	code, _ = g.currentKey(t, g.b)
	require.Equal(t, http.StatusOK, code)
}

func TestUnblockedOneToOneOpensFreshConversation(t *testing.T) {
	ts := setupTS(t)
	b := ts.CreateTestUser(t, "reentry_dm_b")
	m := ts.CreateTestUser(t, "reentry_dm_m")
	ts.CreateFriendship(t, b.ID, m.ID, statusAccepted)
	oldConv := ts.CreateDMConversation(t, b.ID, m.ID)
	ts.SeedDMKey(t, oldConv, b.ID, 1)
	ts.SeedDMKey(t, oldConv, m.ID, 1)
	g := reentryGroup{ts: ts, convID: oldConv, b: b, m: m}

	w := ts.DoRequest(http.MethodPost, "/api/v1/friends/"+m.ID+"/block", nil, testhelpers.AuthHeaders(b.AccessToken))
	require.Less(t, w.Code, 300, w.Body.String())
	reconciler := dmblock.New(ts.DB, nil)
	reconciler.SetVoiceEject(func(context.Context, string, uuid.UUID) error { return nil })
	_, err := reconciler.ReconcileDue(context.Background(), 10)
	require.NoError(t, err)
	g.unblockForTest(t, true)

	w = ts.DoRequest(http.MethodPost, "/api/v1/dm/conversations", map[string]interface{}{"user_id": m.ID}, testhelpers.AuthHeaders(b.AccessToken))
	require.Less(t, w.Code, 300, w.Body.String())
	var opened map[string]interface{}
	testhelpers.ParseJSON(t, w, &opened)
	newConv, _ := opened["id"].(string)
	if newConv == "" {
		if conv, ok := opened["conversation"].(map[string]interface{}); ok {
			newConv, _ = conv["id"].(string)
		}
	}
	require.NotEmpty(t, newConv, w.Body.String())
	require.NotEqual(t, oldConv, newConv, "the open after unblock is a new conversation")

	g.convID = newConv
	code, body := g.claim(t, b, 1, b, m)
	require.Equal(t, http.StatusOK, code, "both establish epoch 1: %s", body)
	bConn := connectVisibilityWS(t, ts, b.AccessToken, newConv, true)
	mConn := connectVisibilityWS(t, ts, m.AccessToken, newConv, true)
	g.sendWS(t, bConn, 1, "fresh-b")
	g.sendWS(t, mConn, 1, "fresh-m")
	g.requireBothReadEachOther(t, 1)
}
