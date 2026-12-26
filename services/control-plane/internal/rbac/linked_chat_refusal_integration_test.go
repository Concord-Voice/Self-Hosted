//go:build integration

package rbac_test

// #467 write refusals (spec §6.6, D8). A voice channel's linked chat has no
// authority of its own, so every write that would give it some is refused with
// one 400: an override upsert, an override delete, and enabling category sync.
// Each route decides the refusal twice, after its own authorization: on the
// pool, before the gate charge and the presence capture, and again under the
// channel row lock inside the write transaction, before any write.
//
// The pool and locked stages share one body on purpose. They are the same rule
// decided twice, as #452's Stage B is, so a client cannot and need not tell
// them apart. The tests tell them apart by the capture instead: a pool refusal
// never reaches PrepareCapture, and a locked-stage refusal (reached with
// rbac.SkipLinkedChatPoolStageForTest) always does.
//
// Two filters, not refusals, keep a category write off a chat, because no
// request names the chat: the synced-set reads skip it, and the category copy
// skips it for the internal/channels callers that pass their own lists.

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// linkedVoiceChat400 is the refusal body, by value (spec §6.6).
const linkedVoiceChat400 = `{"error":"A voice channel's chat uses its voice channel's permissions","linked_voice_chat":true}`

// linkedChatCapturePlan is an empty presence plan: no sender, no work.
type linkedChatCapturePlan struct{}

func (linkedChatCapturePlan) HasWork() bool { return false }

// linkedChatCaptureRecorder records every PrepareCapture call. PrepareCapture
// runs right before the write transaction opens, so a call proves the request
// passed every pool check.
type linkedChatCaptureRecorder struct {
	mu       sync.Mutex
	prepared [][]string
}

func (r *linkedChatCaptureRecorder) PrepareCapture(_ context.Context, _ string, channelIDs []string, _ *string) (rbac.PresenceRecheckPlan, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prepared = append(r.prepared, append([]string{}, channelIDs...))
	return linkedChatCapturePlan{}, nil
}

func (*linkedChatCaptureRecorder) CaptureVisibility(context.Context, *sql.Tx, rbac.PresenceRecheckPlan) error {
	return nil
}

func (*linkedChatCaptureRecorder) Execute(rbac.PresenceRecheckPlan)         {}
func (*linkedChatCaptureRecorder) Abandon(rbac.PresenceRecheckPlan, string) {}

func (r *linkedChatCaptureRecorder) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.prepared)
}

// linkedChatFixture is a server with a category holding a voice channel and
// its linked chat, as channel creation makes them, plus an ordinary text
// channel. h is a handler of its own so the test can watch its capture and
// set its seams; it shares the test server's database, Redis and hub.
type linkedChatFixture struct {
	ts                      *testhelpers.TestServer
	owner, member           testhelpers.TestUser
	serverID, categoryID    string
	voiceID, chatID, textID string
	h                       *rbac.Handler
	capture                 *linkedChatCaptureRecorder
}

func newLinkedChatFixture(t *testing.T) *linkedChatFixture {
	t.Helper()
	ts, owner, member, serverID := setupOwnerAndMember(t)
	f := &linkedChatFixture{ts: ts, owner: owner, member: member, serverID: serverID}
	f.categoryID = createTestCategory(t, ts, serverID, "linked-refusal-category")
	f.voiceID = ts.CreateVoiceChannel(t, serverID, "linked-refusal-voice")
	_, err := ts.DB.Exec(`UPDATE channels SET group_id = $1 WHERE id = $2`, f.categoryID, f.voiceID)
	require.NoError(t, err)
	// The same row createLinkedTextChannel inserts for a new voice channel.
	f.chatID = uuid.NewString()
	_, err = ts.DB.Exec(`
		INSERT INTO channels (id, server_id, name, type, group_id, linked_voice_channel_id, position)
		VALUES ($1, $2, 'linked-refusal-voice', 'text', $3, $4, 1)`,
		f.chatID, serverID, f.categoryID, f.voiceID)
	require.NoError(t, err)
	f.textID = ts.CreateTestChannel(t, serverID, "linked-refusal-text")

	cache := rbac.NewPermissionCache(ts.Redis)
	f.h = rbac.NewHandler(ts.DB, logger.New("test"), ts.Redis, ts.Hub, rbac.NewResolver(ts.DB, cache, logger.New("test")), cache, nil)
	f.capture = &linkedChatCaptureRecorder{}
	f.h.SetPresenceRecheck(f.capture)
	return f
}

// request builds the handler's gin context for actor. It runs on the test
// goroutine, so a handler can then run on another one.
func (f *linkedChatFixture) request(t *testing.T, method string, params gin.Params, actor testhelpers.TestUser, body string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = params
	c.Set("user_id", actor.ID)
	c.Request = httptest.NewRequest(method, "/", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	f.ts.AttachActorIdentity(t, c, actor.ID)
	return c, w
}

func (f *linkedChatFixture) call(t *testing.T, handler func(*gin.Context), method string, params gin.Params, actor testhelpers.TestUser, body string) *httptest.ResponseRecorder {
	t.Helper()
	c, w := f.request(t, method, params, actor, body)
	handler(c)
	return w
}

// upsertBody is a user override for the member denying Send Messages, a bit
// both channel catalogs accept, so Stage B passes on every channel type.
func (f *linkedChatFixture) upsertBody() string {
	return fmt.Sprintf(`{"target_type":"user","target_id":%q,"allow":"0","deny":%q}`, f.member.ID, bitsJSON(int64(rbac.PermSendMessages)))
}

func (f *linkedChatFixture) upsert(t *testing.T, actor testhelpers.TestUser, channelID string) *httptest.ResponseRecorder {
	t.Helper()
	return f.call(t, f.h.UpsertChannelOverride, http.MethodPut, gin.Params{{Key: "id", Value: channelID}}, actor, f.upsertBody())
}

func (f *linkedChatFixture) deleteOverride(t *testing.T, actor testhelpers.TestUser, channelID, overrideID string) *httptest.ResponseRecorder {
	t.Helper()
	return f.call(t, f.h.DeleteChannelOverride, http.MethodDelete,
		gin.Params{{Key: "id", Value: channelID}, {Key: "override_id", Value: overrideID}}, actor, "")
}

func (f *linkedChatFixture) setSync(t *testing.T, actor testhelpers.TestUser, channelID string, enabled bool) *httptest.ResponseRecorder {
	t.Helper()
	return f.call(t, f.h.SetChannelPermissionSync, http.MethodPut, gin.Params{{Key: "id", Value: channelID}}, actor,
		fmt.Sprintf(`{"sync_permissions":%t}`, enabled))
}

// plantOverride writes a user override row by SQL, as a pre-#467 binary could
// have, and returns its id.
func (f *linkedChatFixture) plantOverride(t *testing.T, channelID string, deny rbac.Permission) string {
	t.Helper()
	id := uuid.NewString()
	_, err := f.ts.DB.Exec(`
		INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, 0, $4)`, id, channelID, f.member.ID, int64(deny))
	require.NoError(t, err)
	return id
}

func (f *linkedChatFixture) seedCategoryRow(t *testing.T, deny rbac.Permission) {
	t.Helper()
	_, err := f.ts.DB.Exec(`
		INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, 0, $4)`, uuid.NewString(), f.categoryID, f.member.ID, int64(deny))
	require.NoError(t, err)
}

// overrideRows reads a channel's override rows as "target_type:deny" strings.
func (f *linkedChatFixture) overrideRows(t *testing.T, channelID string) []string {
	t.Helper()
	rows, err := f.ts.DB.Query(`
		SELECT target_type || ':' || deny::text FROM channel_permission_overrides
		WHERE channel_id = $1 ORDER BY id`, channelID)
	require.NoError(t, err)
	defer rows.Close() //nolint:errcheck
	out := []string{}
	for rows.Next() {
		var row string
		require.NoError(t, rows.Scan(&row))
		out = append(out, row)
	}
	require.NoError(t, rows.Err())
	return out
}

func (f *linkedChatFixture) syncFlag(t *testing.T, channelID string) bool {
	t.Helper()
	var synced bool
	require.NoError(t, f.ts.DB.QueryRow(`SELECT sync_permissions FROM channels WHERE id = $1`, channelID).Scan(&synced))
	return synced
}

func requireLinkedVoiceChat400(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.JSONEq(t, linkedVoiceChat400, w.Body.String())
}

// requirePlainForbidden asserts the route's existing 403, with no trace of
// the linked-chat refusal in it.
func requirePlainForbidden(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"Insufficient permissions"}`, w.Body.String())
}

func sendMessagesDenyRow() string {
	return "user:" + bitsJSON(int64(rbac.PermSendMessages))
}

// ─────────────────────────────────────────────────────────────────────────────
// Override upsert
// ─────────────────────────────────────────────────────────────────────────────

func TestUpsertChannelOverride_LinkedChat_400(t *testing.T) {
	f := newLinkedChatFixture(t)

	requireLinkedVoiceChat400(t, f.upsert(t, f.owner, f.chatID))
	assert.Empty(t, f.overrideRows(t, f.chatID), "the refused upsert wrote no row on the chat")
	assert.Zero(t, f.capture.calls(), "the pool stage refused before any presence capture was prepared")

	// CONTROL: the same request on the voice channel is accepted and captured,
	// so the recorder above can see a capture.
	w := f.upsert(t, f.owner, f.voiceID)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, []string{sendMessagesDenyRow()}, f.overrideRows(t, f.voiceID))
	assert.Equal(t, 1, f.capture.calls(), "the accepted upsert prepared its capture")
	assert.Empty(t, f.overrideRows(t, f.chatID), "a voice channel write writes nothing on its chat")
}

// A caller without Manage Channels gets the route's existing 403 on the chat,
// the same document a text channel answers, so the refusal cannot be used to
// learn which channel is a chat. The owner's 400 on the same chat is the
// control: an always-403 handler fails it.
func TestUpsertChannelOverride_LinkedChat_UnauthorizedGets403(t *testing.T) {
	f := newLinkedChatFixture(t)

	requireLinkedVoiceChat400(t, f.upsert(t, f.owner, f.chatID))
	requirePlainForbidden(t, f.upsert(t, f.member, f.chatID))
	requirePlainForbidden(t, f.upsert(t, f.member, f.textID))
	assert.Empty(t, f.overrideRows(t, f.chatID))
}

func TestUpsertChannelOverride_LinkedChat_LockedStage400(t *testing.T) {
	f := newLinkedChatFixture(t)
	rbac.SkipLinkedChatPoolStageForTest(f.h)

	requireLinkedVoiceChat400(t, f.upsert(t, f.owner, f.chatID))
	assert.Equal(t, 1, f.capture.calls(), "with the pool stage skipped the request reached the write transaction")
	assert.Empty(t, f.overrideRows(t, f.chatID), "the locked stage refused before any write")
}

// The upsert on a voice channel locks its chat's row too, voice row first
// (#467 D7, D16): the key-revocation fence relies on holding both. A writer
// that holds the chat row must make the upsert wait.
func TestUpsertChannelOverride_VoiceChannelLocksItsChat(t *testing.T) {
	f := newLinkedChatFixture(t)

	tx, err := f.ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	var locked string
	require.NoError(t, tx.QueryRow(`SELECT id FROM channels WHERE id = $1 FOR UPDATE`, f.chatID).Scan(&locked))
	var holderPID int
	require.NoError(t, tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&holderPID))

	c, w := f.request(t, http.MethodPut, gin.Params{{Key: "id", Value: f.voiceID}}, f.owner, f.upsertBody())
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		f.h.UpsertChannelOverride(c)
		done <- w
	}()

	require.Eventually(t, func() bool {
		var n int
		err := f.ts.DB.QueryRow(`SELECT COUNT(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, holderPID).Scan(&n)
		return err == nil && n > 0
	}, 10*time.Second, 25*time.Millisecond, "the voice channel upsert never waited on its chat's row")
	require.NoError(t, tx.Rollback())

	select {
	case w := <-done:
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	case <-time.After(10 * time.Second):
		t.Fatal("the upsert did not finish after the chat row was released")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Any-rank bits on a chat
// ─────────────────────────────────────────────────────────────────────────────

// anyRankMoveDeny400 is the sub_permission_deny refusal of a deny that carries
// bit 35 (34359738368), by value. invalid_bits names the sub-bit only.
const anyRankMoveDeny400 = `{"error":"\"Any rank\" permissions cannot be denied","sub_permission_deny":true,"invalid_bits":"34359738368"}`

// anyRankMove is bits 20 and 35, Move Members and its any-rank flag.
const anyRankMove = rbac.PermMoveMembers | rbac.PermMoveMembersAnyRank

// upsertBits is a user override for the member with the given allow and deny.
func (f *linkedChatFixture) upsertBits(t *testing.T, actor testhelpers.TestUser, channelID string, allow, deny rbac.Permission) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"target_type":"user","target_id":%q,"allow":%q,"deny":%q}`,
		f.member.ID, bitsJSON(int64(allow)), bitsJSON(int64(deny)))
	return f.call(t, f.h.UpsertChannelOverride, http.MethodPut, gin.Params{{Key: "id", Value: channelID}}, actor, body)
}

// C holds the any-rank bits 33-35 since the any-rank work, so Stage A passes an
// allow of bits 20 and 35. The request then reaches the linked-chat refusal and
// answers its 400, not the catalog 400 Stage A gave before S joined C.
func TestUpsertChannelOverride_LinkedChat_AnyRankAllow400(t *testing.T) {
	f := newLinkedChatFixture(t)

	requireLinkedVoiceChat400(t, f.upsertBits(t, f.owner, f.chatID, anyRankMove, 0))
	assert.Empty(t, f.overrideRows(t, f.chatID), "the refused upsert wrote no row on the chat")
	assert.Zero(t, f.capture.calls(), "the pool stage refused before any presence capture was prepared")
}

// A caller without Manage Channels gets the route's existing 403 for the same
// allow, on the chat and on a text channel alike. The owner's 400 on the chat
// is the control: an always-403 handler fails it.
func TestUpsertChannelOverride_LinkedChat_AnyRankAllowUnauthorizedGets403(t *testing.T) {
	f := newLinkedChatFixture(t)

	requireLinkedVoiceChat400(t, f.upsertBits(t, f.owner, f.chatID, anyRankMove, 0))
	requirePlainForbidden(t, f.upsertBits(t, f.member, f.chatID, anyRankMove, 0))
	requirePlainForbidden(t, f.upsertBits(t, f.member, f.textID, anyRankMove, 0))
	assert.Empty(t, f.overrideRows(t, f.chatID))
}

// A deny that carries bit 35 answers the sub_permission_deny 400 before any
// database read. Every caller gets it on every channel ID: the chat, a text
// channel, and an ID no channel has. A read would answer that last ID with 404,
// which the control shows. Nothing is written and no capture is prepared.
func TestUpsertChannelOverride_LinkedChat_AnyRankDeny400(t *testing.T) {
	f := newLinkedChatFixture(t)
	unknownID := uuid.NewString()

	w := f.upsert(t, f.owner, unknownID)
	require.Equal(t, http.StatusNotFound, w.Code, "CONTROL: a request that reads the channel row gets 404: %s", w.Body.String())

	for name, channelID := range map[string]string{"chat": f.chatID, "text": f.textID, "unknown": unknownID} {
		for _, actor := range []testhelpers.TestUser{f.owner, f.member} {
			w := f.upsertBits(t, actor, channelID, 0, anyRankMove)
			require.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", name, w.Body.String())
			assert.JSONEq(t, anyRankMoveDeny400, w.Body.String(), name)
		}
	}
	assert.Empty(t, f.overrideRows(t, f.chatID), "the refused deny wrote no row on the chat")
	assert.Empty(t, f.overrideRows(t, f.textID), "the refused deny wrote no row on the text channel")
	assert.Zero(t, f.capture.calls(), "the deny refusal came before any presence capture was prepared")
}

// ─────────────────────────────────────────────────────────────────────────────
// Override delete
// ─────────────────────────────────────────────────────────────────────────────

func TestDeleteChannelOverride_LinkedChat_400(t *testing.T) {
	f := newLinkedChatFixture(t)
	planted := f.plantOverride(t, f.chatID, rbac.PermSendMessages)

	requireLinkedVoiceChat400(t, f.deleteOverride(t, f.owner, f.chatID, planted))
	assert.Equal(t, []string{sendMessagesDenyRow()}, f.overrideRows(t, f.chatID), "the refused delete removed nothing")
	assert.Zero(t, f.capture.calls(), "the pool stage refused before any presence capture was prepared")
	// Decided after authorization: a caller without Manage Channels gets the 403.
	requirePlainForbidden(t, f.deleteOverride(t, f.member, f.chatID, planted))

	// CONTROL: a delete on the voice channel is accepted and captured.
	voiceRow := f.plantOverride(t, f.voiceID, rbac.PermSendMessages)
	w := f.deleteOverride(t, f.owner, f.voiceID, voiceRow)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Empty(t, f.overrideRows(t, f.voiceID))
	assert.Equal(t, 1, f.capture.calls())
}

func TestDeleteChannelOverride_LinkedChat_LockedStage400(t *testing.T) {
	f := newLinkedChatFixture(t)
	planted := f.plantOverride(t, f.chatID, rbac.PermSendMessages)
	rbac.SkipLinkedChatPoolStageForTest(f.h)

	requireLinkedVoiceChat400(t, f.deleteOverride(t, f.owner, f.chatID, planted))
	assert.Equal(t, 1, f.capture.calls(), "with the pool stage skipped the request reached the write transaction")
	assert.Equal(t, []string{sendMessagesDenyRow()}, f.overrideRows(t, f.chatID), "the locked stage refused before any write")
}

// A member who manages permissions on the voice channel (bit 30, without
// Manage Channels on the server) takes #452's delegated path, and holds bit 30
// on the chat through T. The delegated upsert and delete on the chat answer the
// same 400 at both stages; the locked stage is authorizeDelegatedEntryTx's
// refusal on the row lockDelegatedChannelTx read. The delegate's write on the
// voice channel is the control: it is accepted, so the 400 is the chat's.
func TestChannelOverride_LinkedChat_Delegate400(t *testing.T) {
	for _, lockedStage := range []bool{false, true} {
		t.Run(fmt.Sprintf("locked_stage=%t", lockedStage), func(t *testing.T) {
			f := newLinkedChatFixture(t)
			delegateRole := grantPermToUser(t, f.ts, f.serverID, f.member.ID, 10, int64(rbac.BasePermissions))
			f.ts.CreateChannelOverride(t, f.voiceID, "role", delegateRole, int64(rbac.PermManageChannelPermissions), 0)
			lowRole := f.ts.CreateTestRole(t, f.serverID, "linked-delegate-low", 1, 0)
			invalidatePermCache(t, f.ts, f.serverID, f.member.ID)
			if lockedStage {
				rbac.SkipLinkedChatPoolStageForTest(f.h)
			}
			body := fmt.Sprintf(`{"target_type":"role","target_id":%q,"allow":"0","deny":%q}`, lowRole, bitsJSON(int64(rbac.PermSendMessages)))
			put := func(channelID string) *httptest.ResponseRecorder {
				return f.call(t, f.h.UpsertChannelOverride, http.MethodPut, gin.Params{{Key: "id", Value: channelID}}, f.member, body)
			}

			requireLinkedVoiceChat400(t, put(f.chatID))
			assert.Empty(t, f.overrideRows(t, f.chatID), "the refused upsert wrote no row on the chat")

			planted := uuid.NewString()
			_, err := f.ts.DB.Exec(`
				INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
				VALUES ($1, $2, 'role', $3, 0, $4)`, planted, f.chatID, lowRole, int64(rbac.PermSendMessages))
			require.NoError(t, err)
			requireLinkedVoiceChat400(t, f.deleteOverride(t, f.member, f.chatID, planted))
			assert.Equal(t, []string{"role:" + bitsJSON(int64(rbac.PermSendMessages))}, f.overrideRows(t, f.chatID),
				"the refused delete removed nothing")
			if lockedStage {
				assert.Equal(t, 2, f.capture.calls(), "with the pool stage skipped both requests reached the write transaction")
			} else {
				assert.Zero(t, f.capture.calls(), "the pool stage refused before any presence capture was prepared")
			}

			// CONTROL: the same delegate's upsert on the voice channel.
			w := put(f.voiceID)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		})
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Category sync enable
// ─────────────────────────────────────────────────────────────────────────────

func TestEnableChannelSync_LinkedChat_400(t *testing.T) {
	f := newLinkedChatFixture(t)
	f.seedCategoryRow(t, rbac.PermSendMessages)

	requireLinkedVoiceChat400(t, f.setSync(t, f.owner, f.chatID, true))
	assert.False(t, f.syncFlag(t, f.chatID), "the refused enable left the chat unsynced")
	assert.Empty(t, f.overrideRows(t, f.chatID), "the refused enable copied nothing onto the chat")
	assert.Zero(t, f.capture.calls(), "the pool stage refused before any presence capture was prepared")
	// Decided after authorization: a caller without Manage Channels gets the 403.
	requirePlainForbidden(t, f.setSync(t, f.member, f.chatID, true))

	t.Run("control: disabling sync on the chat writes no authority and is not refused", func(t *testing.T) {
		w := f.setSync(t, f.owner, f.chatID, false)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.False(t, f.syncFlag(t, f.chatID))
	})
	t.Run("control: enabling sync on the voice channel copies the category", func(t *testing.T) {
		w := f.setSync(t, f.owner, f.voiceID, true)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.True(t, f.syncFlag(t, f.voiceID))
		assert.Equal(t, []string{sendMessagesDenyRow()}, f.overrideRows(t, f.voiceID))
		assert.Empty(t, f.overrideRows(t, f.chatID), "a voice channel's sync copies nothing onto its chat")
	})
}

func TestEnableChannelSync_LinkedChat_LockedStage400(t *testing.T) {
	f := newLinkedChatFixture(t)
	f.seedCategoryRow(t, rbac.PermSendMessages)
	rbac.SkipLinkedChatPoolStageForTest(f.h)

	requireLinkedVoiceChat400(t, f.setSync(t, f.owner, f.chatID, true))
	assert.Equal(t, 1, f.capture.calls(), "with the pool stage skipped the request reached the write transaction")
	assert.False(t, f.syncFlag(t, f.chatID), "the locked stage refused before any write")
	assert.Empty(t, f.overrideRows(t, f.chatID))
}

// ─────────────────────────────────────────────────────────────────────────────
// Category filters
// ─────────────────────────────────────────────────────────────────────────────

// A chat whose sync flag is set anyway (by SQL, as an old binary or a restore
// could leave it) is not one of its category's synced channels: a category
// upsert does not touch it at all. Its own planted row is the observable, since
// the copy below would skip the chat even if the synced-set reads did not.
// The synced voice channel is the control and gets its copy.
func TestCategoryUpsert_SkipsLinkedChat(t *testing.T) {
	f := newLinkedChatFixture(t)
	_, err := f.ts.DB.Exec(`UPDATE channels SET sync_permissions = TRUE WHERE id = ANY($1::uuid[])`,
		"{"+f.voiceID+","+f.chatID+"}")
	require.NoError(t, err)
	f.plantOverride(t, f.chatID, rbac.PermAttachFiles)

	w := putOverride(f.ts, categoryOverridesPath(f.categoryID), f.owner.AccessToken, f.member.ID,
		"0", bitsJSON(int64(rbac.PermSendMessages)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, []string{sendMessagesDenyRow()}, f.overrideRows(t, f.voiceID), "CONTROL: the synced voice channel got the copy")
	assert.Equal(t, []string{"user:" + bitsJSON(int64(rbac.PermAttachFiles))}, f.overrideRows(t, f.chatID),
		"the category write neither deleted the chat's row nor copied onto it")
}

// internal/channels passes its own channel lists to the exported copy, so the
// copy itself skips a linked chat. The voice channel in the same list is the
// control.
func TestReplaceCategoryOverridesForChannelsTx_SkipsLinkedChat(t *testing.T) {
	f := newLinkedChatFixture(t)
	f.seedCategoryRow(t, rbac.PermSendMessages)

	tx, err := f.ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rbac.ReplaceCategoryOverridesForChannelsTx(context.Background(), tx, f.categoryID, []string{f.voiceID, f.chatID}, rbac.PermAdministrator))
	require.NoError(t, tx.Commit())

	assert.Equal(t, []string{sendMessagesDenyRow()}, f.overrideRows(t, f.voiceID), "CONTROL: the voice channel got the copy")
	assert.Empty(t, f.overrideRows(t, f.chatID), "the copy skipped the linked chat")
}
