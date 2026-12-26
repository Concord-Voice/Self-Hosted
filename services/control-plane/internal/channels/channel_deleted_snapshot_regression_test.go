package channels_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type channelFrameTap struct {
	mu     sync.Mutex
	frames []map[string]any
	closed bool
}

func (f *channelFrameTap) record(frame map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.frames = append(f.frames, frame)
	}
}

func (f *channelFrameTap) shutdown() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}

func (f *channelFrameTap) find(wantType string) (map[string]any, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, frame := range f.frames {
		if frame["type"] == wantType {
			return frame, true
		}
	}
	return nil, false
}

func dialChannelFrameTap(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, serverID string) *channelFrameTap {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)
	conn, resp, err := gorillaWS.DefaultDialer.Dial(
		"ws"+strings.TrimPrefix(wsServer.URL, "http")+"/api/v1/ws",
		http.Header{"Authorization": []string{"Bearer " + user.AccessToken}},
	)
	require.NoError(t, err)
	if resp != nil && resp.Body != nil {
		require.NoError(t, resp.Body.Close())
	}
	tap := &channelFrameTap{}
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
	require.NoError(t, conn.WriteJSON(map[string]any{
		"type": "subscribe_server", "data": map[string]string{"server_id": serverID},
	}))
	require.NoError(t, conn.WriteJSON(map[string]any{
		"type": "subscribe_server", "data": map[string]string{"server_id": "not-a-uuid"},
	}))
	for {
		require.NoError(t, conn.SetReadDeadline(deadline))
		_, raw, readErr := conn.ReadMessage()
		require.NoError(t, readErr, "timed out waiting for subscription barrier")
		var frame map[string]any
		require.NoError(t, json.Unmarshal(raw, &frame))
		if frame["type"] == "error" {
			break
		}
	}
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	go func() {
		for {
			_, raw, readErr := conn.ReadMessage()
			if readErr != nil {
				return
			}
			var frame map[string]any
			if json.Unmarshal(raw, &frame) == nil {
				tap.record(frame)
			}
		}
	}()
	return tap
}

func TestChannelMetadataAndDeleteViewGate_HidesFromNonViewer(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "metagateowner")
	viewer := ts.CreateTestUser(t, "metagateok")
	hidden := ts.CreateTestUser(t, "metagateno")
	serverID := ts.CreateTestServer(t, owner.ID, "Meta Gate Server")
	ts.AddMemberToServer(t, serverID, viewer.ID, "member")
	ts.AddMemberToServer(t, serverID, hidden.ID, "member")

	publicCh := ts.CreateTestChannel(t, serverID, "public-ch")
	secretCh := ts.CreateTestChannel(t, serverID, "secret-ch")
	ts.CreateChannelOverride(t, secretCh, "user", hidden.ID, 0, int64(rbac.PermViewTextChannels))

	viewerTap := dialChannelFrameTap(t, ts, viewer, serverID)
	hiddenTap := dialChannelFrameTap(t, ts, hidden, serverID)

	// Update secret channel -> only viewer receives channel_updated.
	w := ts.DoRequest(http.MethodPatch, "/api/v1/channels/"+secretCh, map[string]any{
		"name": "secret-renamed",
		"type": "text",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Eventually(t, func() bool {
		_, ok := viewerTap.find("channel_updated")
		return ok
	}, 2*time.Second, 15*time.Millisecond, "viewer must receive channel_updated")
	time.Sleep(150 * time.Millisecond)
	_, gotHiddenUpdate := hiddenTap.find("channel_updated")
	assert.False(t, gotHiddenUpdate, "non-viewer must not receive channel_updated")

	// Reorder public + secret -> hidden sees only public.
	w = ts.DoRequest(http.MethodPut, "/api/v1/servers/"+serverID+"/channels/reorder", map[string]any{
		"channels": []map[string]any{
			{"channel_id": publicCh, "group_id": nil, "position": 0},
			{"channel_id": secretCh, "group_id": nil, "position": 1},
		},
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Eventually(t, func() bool {
		_, ok := viewerTap.find("channels_reordered")
		return ok
	}, 2*time.Second, 15*time.Millisecond)
	require.Eventually(t, func() bool {
		_, ok := hiddenTap.find("channels_reordered")
		return ok
	}, 2*time.Second, 15*time.Millisecond)
	viewerReorder, _ := viewerTap.find("channels_reordered")
	hiddenReorder, _ := hiddenTap.find("channels_reordered")
	viewerData, ok := viewerReorder["data"].(map[string]any)
	require.True(t, ok)
	viewerEntries, ok := viewerData["channels"].([]any)
	require.True(t, ok)
	assert.Len(t, viewerEntries, 2)
	hiddenData, ok := hiddenReorder["data"].(map[string]any)
	require.True(t, ok)
	hiddenEntries, ok := hiddenData["channels"].([]any)
	require.True(t, ok)
	require.Len(t, hiddenEntries, 1)
	firstHidden, ok := hiddenEntries[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, publicCh, firstHidden["channel_id"])

	// Delete secret channel -> only pre-delete viewer receives channel_deleted.
	w = ts.DoRequest(http.MethodDelete, "/api/v1/channels/"+secretCh, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Eventually(t, func() bool {
		_, ok := viewerTap.find("channel_deleted")
		return ok
	}, 2*time.Second, 15*time.Millisecond, "pre-delete viewer must receive channel_deleted")
	time.Sleep(150 * time.Millisecond)
	_, gotHiddenDel := hiddenTap.find("channel_deleted")
	assert.False(t, gotHiddenDel, "non-viewer must not receive channel_deleted")
}
