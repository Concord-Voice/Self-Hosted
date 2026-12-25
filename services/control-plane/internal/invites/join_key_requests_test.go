package invites_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/invites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const (
	keyNeededType   = "key_needed"
	frameQuietSpell = 500 * time.Millisecond
)

type keyFrame struct {
	Type string                 `json:"type"`
	Data map[string]interface{} `json:"data"`
	raw  string
}

// keyFrameTap is a live observer: one goroutine owns every read on the socket
// and records each frame in arrival order, with its raw text. A read error
// other than the cleanup close is kept, so a dead observer fails the test
// instead of reading as "no more frames".
type keyFrameTap struct {
	mu     sync.Mutex
	frames []keyFrame
	err    error
	closed bool
}

func (f *keyFrameTap) record(frame keyFrame) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.frames = append(f.frames, frame)
}

func (f *keyFrameTap) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.err = err
	}
}

func (f *keyFrameTap) shutdown() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

func (f *keyFrameTap) keyNeeded() []keyFrame {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []keyFrame
	for _, frame := range f.frames {
		if frame.Type == keyNeededType {
			out = append(out, frame)
		}
	}
	return out
}

func (f *keyFrameTap) anyContains(needle string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, frame := range f.frames {
		if strings.Contains(frame.raw, needle) {
			return true
		}
	}
	return false
}

func (f *keyFrameTap) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.frames = nil
}

// settle waits out a quiet window and then requires the observer to still be
// alive, so a negative assertion made afterwards means something.
func (f *keyFrameTap) settle(t *testing.T) {
	t.Helper()
	time.Sleep(frameQuietSpell)
	f.mu.Lock()
	defer f.mu.Unlock()
	require.NoError(t, f.err, "the frame observer died before the window ended")
}

// dialKeyFrameTap opens a WebSocket for user. When serverID is set it
// subscribes to that server and waits on a barrier: an invalid
// subscribe_server sent afterwards is answered with an error frame, and the
// hub handles one client's frames in order, so the error proves the real
// subscription was applied.
func dialKeyFrameTap(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, serverID string) *keyFrameTap {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)
	conn, resp, err := gorillaWS.DefaultDialer.Dial(
		"ws"+strings.TrimPrefix(wsServer.URL, "http")+"/api/v1/ws",
		http.Header{"Authorization": []string{"Bearer " + user.AccessToken}})
	require.NoError(t, err)
	if resp != nil && resp.Body != nil {
		require.NoError(t, resp.Body.Close())
	}
	tap := &keyFrameTap{}
	t.Cleanup(func() {
		tap.shutdown()
		_ = conn.Close()
	})
	require.Eventually(t, func() bool {
		return ts.Hub.GetUserClientCount(uuid.MustParse(user.ID)) > 0
	}, 2*time.Second, 10*time.Millisecond)

	deadline := time.Now().Add(3 * time.Second)
	require.NoError(t, conn.SetReadDeadline(deadline))
	_, _, err = conn.ReadMessage() // connection bootstrap
	require.NoError(t, err)
	if serverID != "" {
		require.NoError(t, conn.WriteJSON(map[string]interface{}{
			"type": "subscribe_server", "data": map[string]string{"server_id": serverID}}))
		require.NoError(t, conn.WriteJSON(map[string]interface{}{
			"type": "subscribe_server", "data": map[string]string{"server_id": "not-a-uuid"}}))
		for {
			require.NoError(t, conn.SetReadDeadline(deadline))
			_, raw, readErr := conn.ReadMessage()
			require.NoError(t, readErr, "timed out waiting for the subscription barrier")
			var frame keyFrame
			require.NoError(t, json.Unmarshal(raw, &frame))
			if frame.Type == "error" {
				break
			}
		}
	}
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	go func() {
		for {
			_, raw, readErr := conn.ReadMessage()
			if readErr != nil {
				tap.fail(readErr)
				return
			}
			var frame keyFrame
			if json.Unmarshal(raw, &frame) == nil {
				frame.raw = string(raw)
				tap.record(frame)
			}
		}
	}()
	return tap
}

func frameChannelIDs(t *testing.T, frame keyFrame) []string {
	t.Helper()
	list, ok := frame.Data["channel_ids"].([]interface{})
	require.True(t, ok, "key_needed carries a channel_ids list: %s", frame.raw)
	ids := make([]string, 0, len(list))
	for _, item := range list {
		id, isString := item.(string)
		require.True(t, isString, "channel_ids holds strings: %s", frame.raw)
		ids = append(ids, id)
	}
	return ids
}

func pendingChannelsFor(t *testing.T, ts *testhelpers.TestServer, userID string) []string {
	t.Helper()
	rows, err := ts.DB.Query(`SELECT channel_id FROM pending_key_requests WHERE user_id = $1`, userID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var ids []string
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		ids = append(ids, id)
	}
	require.NoError(t, rows.Err())
	slices.Sort(ids)
	return ids
}

func allRoleID(t *testing.T, ts *testhelpers.TestServer, serverID string) string {
	t.Helper()
	var id string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID).Scan(&id))
	return id
}

func joinViaInvite(t *testing.T, ts *testhelpers.TestServer, code string, joiner testhelpers.TestUser) {
	t.Helper()
	w := ts.DoRequest("POST", pathInvitesJoin, map[string]interface{}{"code": code},
		testhelpers.AuthHeaders(joiner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, "join body: %s", w.Body.String())
}

func newKeyRequestHandler(ts *testhelpers.TestServer, db *sql.DB) *invites.Handler {
	log := logger.New("test")
	resolver := rbac.NewResolver(db, rbac.NewPermissionCache(ts.Redis), log)
	return invites.NewHandler(db, log, ts.Hub, resolver)
}

// newLoggedKeyRequestHandler is newKeyRequestHandler with its log output
// captured, so a test can tell which stage of the join step failed.
func newLoggedKeyRequestHandler(ts *testhelpers.TestServer, db *sql.DB) (*invites.Handler, *testhelpers.SyncBuffer) {
	logs := &testhelpers.SyncBuffer{}
	log := logger.NewWithWriter(logs)
	resolver := rbac.NewResolver(db, rbac.NewPermissionCache(ts.Redis), log)
	return invites.NewHandler(db, log, ts.Hub, resolver), logs
}

// requireFailedStage asserts the captured error log names the failing stage and
// none of the others.
func requireFailedStage(t *testing.T, logs *testhelpers.SyncBuffer, stage string) {
	t.Helper()
	out := logs.String()
	require.Contains(t, out, "Failed to create pending key requests")
	assert.Contains(t, out, stage, "the logged error must name the stage that failed")
	for _, other := range []string{"resolve visible channels", "insert pending key requests", "commit pending key requests"} {
		if other != stage {
			assert.NotContains(t, out, other, "the failure must not be attributed to another stage")
		}
	}
}

func sortedCopy(ids ...string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return out
}

func TestJoinKeyRequests_OnlyVisibleChannels(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrvisowner")
	joiner := ts.CreateTestUser(t, "jkrvisjoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Visible")
	channelA := ts.CreateTestChannel(t, serverID, "jkr-a")
	channelB := ts.CreateTestChannel(t, serverID, "jkr-b")
	ts.CreateChannelOverride(t, channelB, "role", allRoleID(t, ts, serverID), 0, int64(rbac.PermViewTextChannels))

	joinViaInvite(t, ts, createInvite(t, ts, serverID, owner.AccessToken), joiner)

	assert.Equal(t, []string{channelA}, pendingChannelsFor(t, ts, joiner.ID),
		"a join requests keys only for channels the joiner can view")
}

// A voice channel's chat takes its voice channel's permissions (#467), so a
// voice view deny hides both and the join requests no key for either.
func TestJoinKeyRequests_VoiceDenyHidesLinkedChat(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrvoiceowner")
	joiner := ts.CreateTestUser(t, "jkrvoicejoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Voice")
	voiceID := ts.CreateVoiceChannel(t, serverID, "jkr-voice")
	linkedID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id) VALUES ($1, $2, 'jkr-linked', 'text', $3)`,
		linkedID, serverID, voiceID)
	require.NoError(t, err)
	ts.CreateChannelOverride(t, voiceID, "role", allRoleID(t, ts, serverID), 0, int64(rbac.PermViewVoiceChannels))

	joinViaInvite(t, ts, createInvite(t, ts, serverID, owner.AccessToken), joiner)

	assert.Empty(t, pendingChannelsFor(t, ts, joiner.ID),
		"a voice view deny hides the voice channel and its linked chat")
}

func TestJoinKeyRequests_FramesReachViewersOnly(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrframeowner")
	joiner := ts.CreateTestUser(t, "jkrframejoiner")
	viewer := ts.CreateTestUser(t, "jkrframeviewer")
	nonViewer := ts.CreateTestUser(t, "jkrframenonviewer")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Frames")
	ts.AddMemberToServer(t, serverID, viewer.ID, "member")
	ts.AddMemberToServer(t, serverID, nonViewer.ID, "member")
	channelA := ts.CreateTestChannel(t, serverID, "jkr-frame-a")
	channelB := ts.CreateTestChannel(t, serverID, "jkr-frame-b")
	viewText := int64(rbac.PermViewTextChannels)
	// override target_id carries no foreign key, so the joiner's deny can exist
	// before the joiner is a member.
	ts.CreateChannelOverride(t, channelB, "user", joiner.ID, 0, viewText)
	ts.CreateChannelOverride(t, channelB, "user", viewer.ID, 0, viewText)
	ts.CreateChannelOverride(t, channelA, "user", nonViewer.ID, 0, viewText)
	ts.CreateChannelOverride(t, channelB, "user", nonViewer.ID, 0, viewText)
	code := createInvite(t, ts, serverID, owner.AccessToken)

	viewerTap := dialKeyFrameTap(t, ts, viewer, serverID)
	nonViewerTap := dialKeyFrameTap(t, ts, nonViewer, serverID)

	joinViaInvite(t, ts, code, joiner)
	require.Eventually(t, func() bool { return len(viewerTap.keyNeeded()) > 0 },
		3*time.Second, 10*time.Millisecond, "the viewer of A receives key_needed")
	for _, tap := range []*keyFrameTap{viewerTap, nonViewerTap} {
		tap.settle(t)
	}

	viewerFrames := viewerTap.keyNeeded()
	require.Len(t, viewerFrames, 1, "one key_needed per visible channel")
	assert.Equal(t, []string{channelA}, frameChannelIDs(t, viewerFrames[0]))
	assert.Equal(t, joiner.ID, viewerFrames[0].Data["user_id"])
	assert.Equal(t, serverID, viewerFrames[0].Data["server_id"])
	assert.Empty(t, nonViewerTap.keyNeeded(), "a non-viewer of A receives no key_needed")
	for name, tap := range map[string]*keyFrameTap{"viewer": viewerTap, "non-viewer": nonViewerTap} {
		assert.False(t, tap.anyContains(channelB), "the hidden channel's ID reached the %s", name)
	}
	assert.Equal(t, []string{channelA}, pendingChannelsFor(t, ts, joiner.ID))
}

func TestJoinKeyRequests_NoVisibleChannels(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrnoneowner")
	joiner := ts.CreateTestUser(t, "jkrnonejoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key None")
	roleID := allRoleID(t, ts, serverID)
	for _, name := range []string{"jkr-none-a", "jkr-none-b"} {
		ts.CreateChannelOverride(t, ts.CreateTestChannel(t, serverID, name), "role", roleID, 0, int64(rbac.PermViewTextChannels))
	}
	voiceID := ts.CreateVoiceChannel(t, serverID, "jkr-none-voice")
	ts.CreateChannelOverride(t, voiceID, "role", roleID, 0, int64(rbac.PermViewVoiceChannels))
	code := createInvite(t, ts, serverID, owner.AccessToken)
	ownerTap := dialKeyFrameTap(t, ts, owner, serverID)

	joinViaInvite(t, ts, code, joiner)
	ownerTap.settle(t)

	assert.Empty(t, pendingChannelsFor(t, ts, joiner.ID))
	assert.Empty(t, ownerTap.keyNeeded(), "no key_needed when the joiner can view no channel")
}

// TestJoinKeyRequests_ConstantStatementCount counts the statements
// createPendingKeyRequests sends. The hook's sequence of empty fragments
// matches every statement and never completes, so its seen count is the
// statement count.
func TestJoinKeyRequests_ConstantStatementCount(t *testing.T) {
	ts := setupTS(t)
	hook, hookDB := stmthook.Open(t)
	handler := newKeyRequestHandler(ts, hookDB)
	countEveryStatement := make([]string, 1000)

	statementsFor := func(t *testing.T, channels int) int {
		t.Helper()
		owner := ts.CreateTestUser(t, fmt.Sprintf("jkrcountowner%d", channels))
		joiner := ts.CreateTestUser(t, fmt.Sprintf("jkrcountjoiner%d", channels))
		serverID := ts.CreateTestServer(t, owner.ID, fmt.Sprintf("Join Key Count %d", channels))
		for i := range channels {
			ts.CreateTestChannel(t, serverID, fmt.Sprintf("jkr-count-%d", i))
		}
		ts.AddMemberToServer(t, serverID, joiner.ID, "member")

		hook.Arm(countEveryStatement, nil, nil)
		handler.CreatePendingKeyRequestsForTest(context.Background(), serverID, joiner.ID)
		seen, betweenErr := hook.Report()
		require.NoError(t, betweenErr)
		require.Less(t, seen, len(countEveryStatement), "the counting hook must not complete")
		require.Len(t, pendingChannelsFor(t, ts, joiner.ID), channels, "every visible channel got a request")
		return seen
	}

	few := statementsFor(t, 3)
	many := statementsFor(t, 30)
	assert.Positive(t, few)
	assert.Equal(t, few, many, "the statement count must not grow with the channel count")
}

func TestJoinKeyRequests_RejoinAfterLeave(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrrejoinowner")
	joiner := ts.CreateTestUser(t, "jkrrejoinjoiner")
	viewer := ts.CreateTestUser(t, "jkrrejoinviewer")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Rejoin")
	ts.AddMemberToServer(t, serverID, viewer.ID, "member")
	channelA := ts.CreateTestChannel(t, serverID, "jkr-rejoin-a")
	code := createInvite(t, ts, serverID, owner.AccessToken)
	viewerTap := dialKeyFrameTap(t, ts, viewer, serverID)

	joinViaInvite(t, ts, code, joiner)
	require.Equal(t, []string{channelA}, pendingChannelsFor(t, ts, joiner.ID))
	require.Eventually(t, func() bool { return len(viewerTap.keyNeeded()) == 1 },
		3*time.Second, 10*time.Millisecond, "the first join prompts the viewer")

	leave := ts.DoRequest("DELETE", pathServers+serverID+"/members/"+joiner.ID, nil,
		testhelpers.AuthHeaders(joiner.AccessToken))
	require.Equal(t, http.StatusOK, leave.Code, "leave body: %s", leave.Body.String())
	require.Empty(t, pendingChannelsFor(t, ts, joiner.ID), "leaving purges the joiner's pending requests")
	viewerTap.settle(t)
	viewerTap.reset()

	joinViaInvite(t, ts, code, joiner)
	assert.Equal(t, []string{channelA}, pendingChannelsFor(t, ts, joiner.ID), "the rejoin requests keys again")
	require.Eventually(t, func() bool { return len(viewerTap.keyNeeded()) > 0 },
		3*time.Second, 10*time.Millisecond, "the rejoin prompts the viewer again")
	viewerTap.settle(t)
	frames := viewerTap.keyNeeded()
	require.Len(t, frames, 1)
	assert.Equal(t, []string{channelA}, frameChannelIDs(t, frames[0]))
}

func TestCreatePendingKeyRequests_CancelledParentStillInserts(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrcancelowner")
	joiner := ts.CreateTestUser(t, "jkrcanceljoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Cancel")
	channelA := ts.CreateTestChannel(t, serverID, "jkr-cancel-a")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")

	parent, cancel := context.WithCancel(context.Background())
	cancel()
	newKeyRequestHandler(ts, ts.DB).CreatePendingKeyRequestsForTest(parent, serverID, joiner.ID)

	assert.Equal(t, []string{channelA}, pendingChannelsFor(t, ts, joiner.ID),
		"a client that hung up after the join commit still gets its key requests")
}

func TestCreatePendingKeyRequests_VisibilityFailureCreatesNothing(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrfailowner")
	joiner := ts.CreateTestUser(t, "jkrfailjoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Failure")
	ts.CreateTestChannel(t, serverID, "jkr-fail-a")
	ts.CreateTestChannel(t, serverID, "jkr-fail-b")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")
	ownerTap := dialKeyFrameTap(t, ts, owner, serverID)
	handler, logs := newLoggedKeyRequestHandler(ts, ts.DB)

	restore := testhelpers.HideTable(t, ts.DB, "channel_permission_overrides")
	handler.CreatePendingKeyRequestsForTest(context.Background(), serverID, joiner.ID)
	restore()
	ownerTap.settle(t)

	requireFailedStage(t, logs, "resolve visible channels")

	assert.Empty(t, pendingChannelsFor(t, ts, joiner.ID), "a failed visibility read creates no request")
	assert.Empty(t, ownerTap.keyNeeded(), "a failed visibility read sends no key_needed")
}

func TestCreatePendingKeyRequests_WaitsForConcurrentViewRemoval(t *testing.T) {
	t.Run("default isolation", func(t *testing.T) { runJoinViewRemovalRace(t, false) })
	// The join pins READ COMMITTED, so a REPEATABLE READ default cannot make
	// the visibility read miss a removal that committed during the lock wait.
	t.Run("repeatable read default", func(t *testing.T) { runJoinViewRemovalRace(t, true) })
}

// repeatableReadDB opens a pool whose sessions default to REPEATABLE READ.
func repeatableReadDB(t *testing.T) *sql.DB {
	t.Helper()
	db := testhelpers.OpenDBWithParams(t, "default_transaction_isolation=repeatable%20read")
	var iso string
	require.NoError(t, db.QueryRow(`SHOW default_transaction_isolation`).Scan(&iso))
	require.Equal(t, "repeatable read", iso)
	return db
}

func runJoinViewRemovalRace(t *testing.T, repeatableRead bool) {
	ts := setupTS(t)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "jkrraceowner")
	joiner := ts.CreateTestUser(t, "jkrracejoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Race")
	channelA := ts.CreateTestChannel(t, serverID, "jkr-race-a")
	channelB := ts.CreateTestChannel(t, serverID, "jkr-race-b")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")
	handlerDB := ts.DB
	if repeatableRead {
		handlerDB = repeatableReadDB(t)
	}
	handler := newKeyRequestHandler(ts, handlerDB)
	lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)

	blocker, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	done := make(chan struct{})
	started := false
	defer func() {
		// Release the blocker before joining the worker, so a failed
		// assertion cannot leave it waiting on the lock.
		if rbErr := blocker.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback blocker: %v", rbErr)
		}
		if started {
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Errorf("createPendingKeyRequests did not return")
			}
		}
	}()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, blocker, serverID))
	_, err = blocker.ExecContext(ctx,
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES ($1, $2, 'user', $3, 0, $4)`,
		uuid.New().String(), channelA, joiner.ID, int64(rbac.PermViewTextChannels))
	require.NoError(t, err)

	started = true
	go func() {
		defer close(done)
		handler.CreatePendingKeyRequestsForTest(ctx, serverID, joiner.ID)
	}()
	testhelpers.RequireAdvisoryLockWaiters(t, ts.DB, lockKey, 1, "createPendingKeyRequests never waited on the visibility lock")
	select {
	case <-done:
		t.Fatal("createPendingKeyRequests returned while the visibility lock was held")
	default:
	}

	require.NoError(t, blocker.Commit())
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("createPendingKeyRequests did not finish after the lock was released")
	}

	assert.Equal(t, []string{channelB}, pendingChannelsFor(t, ts, joiner.ID),
		"a view removal that commits while the join waits leaves no request for the removed channel")
}

func TestCreatePendingKeyRequests_ForeignChannelIgnored(t *testing.T) {
	ts := setupTS(t)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "jkrforeignowner")
	otherOwner := ts.CreateTestUser(t, "jkrforeignother")
	joiner := ts.CreateTestUser(t, "jkrforeignjoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Foreign")
	otherServerID := ts.CreateTestServer(t, otherOwner.ID, "Join Key Foreign Other")
	channelA := ts.CreateTestChannel(t, serverID, "jkr-foreign-a")
	foreignID := ts.CreateTestChannel(t, otherServerID, "jkr-foreign-x")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback: %v", rbErr)
		}
	}()
	onlyForeign, err := invites.InsertVisiblePendingKeyRequestsForTest(ctx, tx, serverID, joiner.ID, []string{foreignID})
	require.NoError(t, err)
	assert.Empty(t, onlyForeign, "another server's channel is never inserted")
	mixed, err := invites.InsertVisiblePendingKeyRequestsForTest(ctx, tx, serverID, joiner.ID, []string{foreignID, channelA})
	require.NoError(t, err)
	assert.Equal(t, []string{channelA}, mixed, "the joined server's channel is still inserted")
	require.NoError(t, tx.Commit())

	assert.Equal(t, sortedCopy(channelA), pendingChannelsFor(t, ts, joiner.ID))
}

func TestCreatePendingKeyRequests_InsertFailureSendsNothing(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrinsfailowner")
	joiner := ts.CreateTestUser(t, "jkrinsfailjoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Insert Failure")
	ts.CreateTestChannel(t, serverID, "jkr-insfail")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")
	ownerTap := dialKeyFrameTap(t, ts, owner, serverID)
	handler, logs := newLoggedKeyRequestHandler(ts, ts.DB)

	restore := testhelpers.HideTable(t, ts.DB, "pending_key_requests")
	handler.CreatePendingKeyRequestsForTest(context.Background(), serverID, joiner.ID)
	restore()
	ownerTap.settle(t)

	requireFailedStage(t, logs, "insert pending key requests")

	assert.Empty(t, pendingChannelsFor(t, ts, joiner.ID), "a failed insert creates no request")
	assert.Empty(t, ownerTap.keyNeeded(), "a failed insert sends no key_needed")
}

func TestCreatePendingKeyRequests_CommitFailureSendsNothing(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrcommitowner")
	joiner := ts.CreateTestUser(t, "jkrcommitjoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Commit Failure")
	ts.CreateTestChannel(t, serverID, "jkr-commitfail")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")
	ownerTap := dialKeyFrameTap(t, ts, owner, serverID)
	handler, logs := newLoggedKeyRequestHandler(ts, ts.DB)

	restore := testhelpers.RefusePendingKeyRequestInserts(t, ts.DB, true)
	handler.CreatePendingKeyRequestsForTest(context.Background(), serverID, joiner.ID)
	restore()
	ownerTap.settle(t)

	requireFailedStage(t, logs, "commit pending key requests")

	assert.Empty(t, pendingChannelsFor(t, ts, joiner.ID), "a failed commit creates no request")
	assert.Empty(t, ownerTap.keyNeeded(), "a failed commit sends no key_needed")
}

func TestCreatePendingKeyRequests_NoTransactionCreatesNothing(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrnotxowner")
	joiner := ts.CreateTestUser(t, "jkrnotxjoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key No Transaction")
	ts.CreateTestChannel(t, serverID, "jkr-notx")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")

	t.Run("nil resolver", func(t *testing.T) {
		handler := invites.NewHandler(ts.DB, logger.New("test"), ts.Hub, nil)
		handler.CreatePendingKeyRequestsForTest(context.Background(), serverID, joiner.ID)
		assert.Empty(t, pendingChannelsFor(t, ts, joiner.ID))
	})
	t.Run("closed database", func(t *testing.T) {
		closed, err := sql.Open("postgres", os.Getenv("DATABASE_URL"))
		require.NoError(t, err)
		require.NoError(t, closed.Close())
		newKeyRequestHandler(ts, closed).CreatePendingKeyRequestsForTest(context.Background(), serverID, joiner.ID)
		assert.Empty(t, pendingChannelsFor(t, ts, joiner.ID))
	})
}

// The requests commit before any prompt is sent, so a hub that refuses every
// key_needed leaves them for the key holders' next pending-request read.
func TestCreatePendingKeyRequests_StoppedHubKeepsRequests(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "jkrstoppedowner")
	joiner := ts.CreateTestUser(t, "jkrstoppedjoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Stopped Hub")
	channelID := ts.CreateTestChannel(t, serverID, "jkr-stopped")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")
	stopped := websocket.NewHub(ts.DB, ts.Redis)
	go stopped.Run()
	stopped.Shutdown()
	select {
	case <-stopped.Stopped():
	case <-time.After(5 * time.Second):
		t.Fatal("the hub did not stop")
	}
	logs := &testhelpers.SyncBuffer{}
	log := logger.NewWithWriter(logs)
	handler := invites.NewHandler(ts.DB, log, stopped, rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), log))

	handler.CreatePendingKeyRequestsForTest(context.Background(), serverID, joiner.ID)

	assert.Contains(t, pendingChannelsFor(t, ts, joiner.ID), channelID)
	assert.Contains(t, logs.String(), "key_needed_not_queued", "the stopped hub refused the broadcast")
}
