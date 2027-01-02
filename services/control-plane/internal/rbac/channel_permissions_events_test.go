package rbac

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContainsString(t *testing.T) {
	assert.True(t, containsString([]string{"a", "b", "c"}, "b"))
	assert.False(t, containsString([]string{"a", "b", "c"}, "d"))
	assert.False(t, containsString(nil, "a"))
}

func TestExpandChannelIDsWithLinkedChats(t *testing.T) {
	ch1 := uuid.NewString()
	ch2 := uuid.NewString()
	linkedChat := uuid.NewString()
	serverID := uuid.NewString()

	origLookup := linkedChatIDsLookup
	t.Cleanup(func() { linkedChatIDsLookup = origLookup })

	t.Run("deduplicates invalid filtered and appends linked chats", func(t *testing.T) {
		linkedChatIDsLookup = func(_ context.Context, _ interface{ QueryContext(context.Context, string, ...any) (*sql.Rows, error) }, gotServerID string, gotIDs []string) ([]string, error) {
			assert.Equal(t, serverID, gotServerID)
			assert.Equal(t, []string{ch1, ch2}, gotIDs)
			return []string{linkedChat, ch1}, nil
		}
		h := &Handler{db: &sql.DB{}}
		got := h.expandChannelIDsWithLinkedChats(context.Background(), serverID, []string{ch1, "not-a-uuid", ch1, ch2})
		assert.Equal(t, []string{ch1, ch2, linkedChat}, got)
	})

	t.Run("falls back to base IDs on lookup error", func(t *testing.T) {
		linkedChatIDsLookup = func(_ context.Context, _ interface{ QueryContext(context.Context, string, ...any) (*sql.Rows, error) }, _ string, _ []string) ([]string, error) {
			return nil, errors.New("db down")
		}
		h := &Handler{db: &sql.DB{}, log: logger.New("test")}
		got := h.expandChannelIDsWithLinkedChats(context.Background(), serverID, []string{ch1, ch2})
		assert.Equal(t, []string{ch1, ch2}, got)
	})
}

func TestAnnounceChannelPermissionsUpdated_NilHubOrEmptyNoop(t *testing.T) {
	h := &Handler{}
	assert.NotPanics(t, func() {
		h.AnnounceChannelPermissionsUpdated(context.Background(), "not-a-uuid", []string{"also-not"})
		h.AnnounceChannelPermissionsUpdated(context.Background(), "00000000-0000-0000-0000-000000000001", nil)
	})
}

func TestAnnounceChannelPermissionsUpdated_AsyncExpandsDedupsAndRecovers(t *testing.T) {
	serverID := uuid.NewString()
	ch1 := uuid.NewString()
	ch2 := uuid.NewString()
	linked := uuid.NewString()

	origLookup := linkedChatIDsLookup
	origBroadcast := broadcastChannelListFn
	t.Cleanup(func() {
		linkedChatIDsLookup = origLookup
		broadcastChannelListFn = origBroadcast
	})

	linkedChatIDsLookup = func(_ context.Context, _ interface{ QueryContext(context.Context, string, ...any) (*sql.Rows, error) }, _ string, _ []string) ([]string, error) {
		return []string{linked, ch1}, nil
	}

	called := make(chan websocket.ChannelListEvent, 1)
	broadcastChannelListFn = func(_ *websocket.Hub, _ context.Context, gotServerID uuid.UUID, event websocket.ChannelListEvent) bool {
		assert.Equal(t, serverID, gotServerID.String())
		called <- event
		return true
	}

	h := &Handler{hub: &websocket.Hub{}, db: &sql.DB{}, log: logger.New("test")}
	h.AnnounceChannelPermissionsUpdated(context.Background(), serverID, []string{ch1, ch1, "bad-id", ch2})

	select {
	case event := <-called:
		assert.Equal(t, "channel_permissions_updated", event.Type)
		assert.Equal(t, "channel_ids", event.ListKey)
		assert.Equal(t, serverID, event.Data["server_id"])
		values := make([]string, 0, len(event.Entries))
		for _, e := range event.Entries {
			s, ok := e.Value.(string)
			require.True(t, ok)
			values = append(values, s)
		}
		assert.Equal(t, []string{ch1, ch2, linked}, values)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async announcement")
	}

	// Panic inside broadcast is recovered without crashing.
	donePanic := make(chan struct{}, 1)
	broadcastChannelListFn = func(_ *websocket.Hub, _ context.Context, _ uuid.UUID, _ websocket.ChannelListEvent) bool {
		donePanic <- struct{}{}
		panic("boom")
	}
	assert.NotPanics(t, func() {
		h.AnnounceChannelPermissionsUpdated(context.Background(), serverID, []string{ch1})
	})
	select {
	case <-donePanic:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for panic-recovery goroutine")
	}
}

func TestAnnounceChannelPermissionsUpdated_SerializedBoundedCoalescing(t *testing.T) {
	serverID := uuid.NewString()
	ch1 := uuid.NewString()
	ch2 := uuid.NewString()
	ch3 := uuid.NewString()
	ch4 := uuid.NewString()

	origLookup := linkedChatIDsLookup
	origBroadcast := broadcastChannelListFn
	t.Cleanup(func() {
		linkedChatIDsLookup = origLookup
		broadcastChannelListFn = origBroadcast
	})

	linkedChatIDsLookup = func(_ context.Context, _ interface{ QueryContext(context.Context, string, ...any) (*sql.Rows, error) }, _ string, _ []string) ([]string, error) {
		return nil, nil
	}

	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var active atomic.Int32
	var maxActive atomic.Int32
	batches := make(chan []string, 4)
	callNum := atomic.Int32{}

	broadcastChannelListFn = func(_ *websocket.Hub, _ context.Context, _ uuid.UUID, event websocket.ChannelListEvent) bool {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer active.Add(-1)

		n := callNum.Add(1)
		ids := make([]string, 0, len(event.Entries))
		for _, e := range event.Entries {
			s, ok := e.Value.(string)
			require.True(t, ok)
			ids = append(ids, s)
		}
		batches <- ids
		if n == 1 {
			close(firstEntered)
			<-releaseFirst
		}
		if n == 2 {
			panic("boom during coalesced batch")
		}
		return true
	}

	h := &Handler{hub: &websocket.Hub{}}
	h.AnnounceChannelPermissionsUpdated(context.Background(), serverID, []string{ch1})
	select {
	case <-firstEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first announcement")
	}

	// Enqueue two more updates while the first is still running: they must coalesce.
	h.AnnounceChannelPermissionsUpdated(context.Background(), serverID, []string{ch2})
	h.AnnounceChannelPermissionsUpdated(context.Background(), serverID, []string{ch3})
	close(releaseFirst)

	select {
	case b1 := <-batches:
		assert.Equal(t, []string{ch1}, b1)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for batch 1")
	}
	select {
	case b2 := <-batches:
		assert.Equal(t, []string{ch2, ch3}, b2)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for coalesced batch 2")
	}

	// Worker must recover from the panic in batch 2 and continue draining batch 3.
	h.AnnounceChannelPermissionsUpdated(context.Background(), serverID, []string{ch4})
	select {
	case b3 := <-batches:
		assert.Equal(t, []string{ch4}, b3)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-panic batch 3")
	}

	assert.Equal(t, int32(1), maxActive.Load(), "announcer must never run concurrently")
}

func TestCaptureConnectedChannelViewersTx(t *testing.T) {
	serverID := uuid.NewString()
	ch1 := uuid.NewString()
	ch2 := uuid.NewString()
	u1 := uuid.NewString()
	u2 := uuid.NewString()

	origSubs := serverSubscriberUserIDsLookup
	origVisible := visibleChannelsLookup
	t.Cleanup(func() {
		serverSubscriberUserIDsLookup = origSubs
		visibleChannelsLookup = origVisible
	})

	t.Run("nil hub returns empty", func(t *testing.T) {
		h := &Handler{}
		snap, err := h.CaptureConnectedChannelViewersTx(context.Background(), nil, serverID, []string{ch1})
		assert.NoError(t, err)
		assert.Empty(t, snap.before)
		assert.Empty(t, snap.userIDs)
	})

	t.Run("hub snapshot unavailable returns empty without error", func(t *testing.T) {
		serverSubscriberUserIDsLookup = func(_ *websocket.Hub, _ uuid.UUID) ([]string, bool) {
			return nil, false
		}
		h := &Handler{hub: &websocket.Hub{}, log: logger.New("test")}
		snap, err := h.CaptureConnectedChannelViewersTx(context.Background(), nil, serverID, []string{ch1})
		assert.NoError(t, err)
		assert.Empty(t, snap.before)
		assert.Empty(t, snap.userIDs)
	})

	t.Run("builds before viewer map", func(t *testing.T) {
		serverSubscriberUserIDsLookup = func(_ *websocket.Hub, _ uuid.UUID) ([]string, bool) {
			return []string{u1, u2}, true
		}
		visibleChannelsLookup = func(_ context.Context, _ channelperm.Queryer, gotServerID string, gotUsers, gotChannels []string) (map[string][]string, error) {
			assert.Equal(t, serverID, gotServerID)
			assert.Equal(t, []string{u1, u2}, gotUsers)
			assert.Equal(t, []string{ch1, ch2}, gotChannels)
			return map[string][]string{
				u1: {ch1, ch2},
				u2: {ch1},
			}, nil
		}
		h := &Handler{hub: &websocket.Hub{}}
		snap, err := h.CaptureConnectedChannelViewersTx(context.Background(), nil, serverID, []string{ch1, ch2})
		require.NoError(t, err)
		assert.Equal(t, []string{u1, u2}, snap.userIDs)
		assert.Contains(t, snap.before[ch1], u1)
		assert.Contains(t, snap.before[ch1], u2)
		assert.Contains(t, snap.before[ch2], u1)
		assert.NotContains(t, snap.before[ch2], u2)
	})

	t.Run("propagates query error", func(t *testing.T) {
		serverSubscriberUserIDsLookup = func(_ *websocket.Hub, _ uuid.UUID) ([]string, bool) {
			return []string{u1}, true
		}
		visibleChannelsLookup = func(_ context.Context, _ channelperm.Queryer, _ string, _, _ []string) (map[string][]string, error) {
			return nil, errors.New("query failed")
		}
		h := &Handler{hub: &websocket.Hub{}}
		_, err := h.CaptureConnectedChannelViewersTx(context.Background(), nil, serverID, []string{ch1})
		assert.EqualError(t, err, "query failed")
	})
}

func TestMergeLostConnectedViewersTx(t *testing.T) {
	origVisible := visibleChannelsLookup
	t.Cleanup(func() { visibleChannelsLookup = origVisible })

	t.Run("empty snapshot preserves denied map", func(t *testing.T) {
		h := &Handler{}
		existing := map[string][]string{"ch-1": {"u-1"}}
		got, err := h.MergeLostConnectedViewersTx(context.Background(), nil, "s-1", ConnectedChannelViewers{}, existing)
		assert.NoError(t, err)
		assert.Equal(t, existing, got)
	})

	t.Run("merges only lost viewers and deduplicates", func(t *testing.T) {
		visibleChannelsLookup = func(_ context.Context, _ channelperm.Queryer, _ string, _, _ []string) (map[string][]string, error) {
			// u-1 retained ch-1; u-2 and u-3 lost ch-1.
			return map[string][]string{
				"u-1": {"ch-1"},
			}, nil
		}
		snap := ConnectedChannelViewers{
			channelIDs: []string{"ch-1"},
			userIDs:    []string{"u-1", "u-2", "u-3"},
			before: map[string]map[string]struct{}{
				"ch-1": {"u-1": {}, "u-2": {}, "u-3": {}},
			},
		}
		h := &Handler{}
		got, err := h.MergeLostConnectedViewersTx(context.Background(), nil, "s-1", snap, map[string][]string{
			"ch-1": {"u-2"},
		})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"u-2", "u-3"}, got["ch-1"])
	})

	t.Run("initializes nil deniedByChannel map", func(t *testing.T) {
		visibleChannelsLookup = func(_ context.Context, _ channelperm.Queryer, _ string, _, _ []string) (map[string][]string, error) {
			return map[string][]string{}, nil
		}
		snap := ConnectedChannelViewers{
			channelIDs: []string{"ch-1"},
			userIDs:    []string{"u-1"},
			before: map[string]map[string]struct{}{
				"ch-1": {"u-1": {}},
			},
		}
		h := &Handler{}
		got, err := h.MergeLostConnectedViewersTx(context.Background(), nil, "s-1", snap, nil)
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"ch-1": {"u-1"}}, got)
	})

	t.Run("propagates query error", func(t *testing.T) {
		visibleChannelsLookup = func(_ context.Context, _ channelperm.Queryer, _ string, _, _ []string) (map[string][]string, error) {
			return nil, errors.New("boom")
		}
		snap := ConnectedChannelViewers{
			channelIDs: []string{"ch-1"},
			userIDs:    []string{"u-1"},
			before: map[string]map[string]struct{}{
				"ch-1": {"u-1": {}},
			},
		}
		h := &Handler{}
		_, err := h.MergeLostConnectedViewersTx(context.Background(), nil, "s-1", snap, nil)
		assert.EqualError(t, err, "boom")
	})
}

func TestCompleteChannelAuthorityMutationWithRotations_NilHubNoop(t *testing.T) {
	// Guard: empty rotations with non-empty deniedByChannel and nil hub returns cleanly without panicking.
	h := &Handler{resolver: &Resolver{}}
	assert.NotPanics(t, func() {
		h.CompleteChannelAuthorityMutationWithRotations(
			context.Background(),
			"00000000-0000-0000-0000-000000000001",
			nil,
			nil,
			nil,
			map[string][]string{"00000000-0000-0000-0000-000000000002": {"00000000-0000-0000-0000-000000000003"}},
		)
	})
}

func TestCompleteChannelAuthorityMutationWithRotations_KeylessEmitsRevocationFrames(t *testing.T) {
	serverID := uuid.NewString()
	voiceChID := uuid.NewString()
	linkedChatID := uuid.NewString()
	lostUserID := uuid.NewString()
	retainedUserID := uuid.NewString()
	neverAuthUserID := uuid.NewString()

	origSubs := serverSubscriberUserIDsLookup
	origVisible := visibleChannelsLookup
	origBroadcastUser := broadcastToUserFn
	t.Cleanup(func() {
		serverSubscriberUserIDsLookup = origSubs
		visibleChannelsLookup = origVisible
		broadcastToUserFn = origBroadcastUser
	})

	// Before mutation: lostUser and retainedUser can view both voice + linked chat; neverAuthUser cannot.
	serverSubscriberUserIDsLookup = func(_ *websocket.Hub, _ uuid.UUID) ([]string, bool) {
		return []string{lostUserID, retainedUserID, neverAuthUserID}, true
	}
	visibleChannelsLookup = func(_ context.Context, _ channelperm.Queryer, _ string, _, _ []string) (map[string][]string, error) {
		return map[string][]string{
			lostUserID:     {voiceChID, linkedChatID},
			retainedUserID: {voiceChID, linkedChatID},
		}, nil
	}

	h := &Handler{hub: &websocket.Hub{}, resolver: &Resolver{}}
	snap, err := h.CaptureConnectedChannelViewersTx(context.Background(), nil, serverID, []string{voiceChID, linkedChatID})
	require.NoError(t, err)

	// After mutation: lostUser lost VIEW on both voice + linked chat; retainedUser kept both.
	visibleChannelsLookup = func(_ context.Context, _ channelperm.Queryer, _ string, _, _ []string) (map[string][]string, error) {
		return map[string][]string{
			retainedUserID: {voiceChID, linkedChatID},
		}, nil
	}
	deniedByChannel, err := h.MergeLostConnectedViewersTx(context.Background(), nil, serverID, snap, nil)
	require.NoError(t, err)

	type emittedFrame struct {
		userID string
		msg    websocket.OutgoingMessage
	}
	var frames []emittedFrame
	broadcastToUserFn = func(_ *websocket.Hub, _ context.Context, userID uuid.UUID, msg websocket.OutgoingMessage) bool {
		frames = append(frames, emittedFrame{userID: userID.String(), msg: msg})
		return true
	}

	// Empty rotations (keyless / voice channel path) must still emit channel_access_revoked to lostUser only.
	h.CompleteChannelAuthorityMutationWithRotations(
		context.Background(),
		serverID,
		nil,
		nil,
		nil,
		deniedByChannel,
	)

	require.Len(t, frames, 2)
	revokedChannels := make([]string, 0, 2)
	for _, f := range frames {
		assert.Equal(t, lostUserID, f.userID)
		assert.Equal(t, "channel_access_revoked", f.msg.Type)
		assert.Equal(t, serverID, f.msg.Data["server_id"])
		chID, ok := f.msg.Data["channel_id"].(string)
		require.True(t, ok)
		revokedChannels = append(revokedChannels, chID)
	}
	assert.ElementsMatch(t, []string{voiceChID, linkedChatID}, revokedChannels)
}

func TestChannelPermissionsEvents_EdgeCases(t *testing.T) {
	ch1 := uuid.NewString()
	serverUUID := uuid.New()
	serverID := serverUUID.String()

	origSubs := serverSubscriberUserIDsLookup
	origVisible := visibleChannelsLookup
	origBroadcast := broadcastChannelListFn
	t.Cleanup(func() {
		serverSubscriberUserIDsLookup = origSubs
		visibleChannelsLookup = origVisible
		broadcastChannelListFn = origBroadcast
	})

	t.Run("announce ignores invalid server ID with non-nil hub", func(t *testing.T) {
		called := false
		broadcastChannelListFn = func(_ *websocket.Hub, _ context.Context, _ uuid.UUID, _ websocket.ChannelListEvent) bool {
			called = true
			return true
		}
		h := &Handler{hub: &websocket.Hub{}}
		h.AnnounceChannelPermissionsUpdated(context.Background(), "not-a-uuid", []string{ch1})
		assert.False(t, called)
	})

	t.Run("sync announce skips broadcast when all channel IDs are invalid", func(t *testing.T) {
		called := false
		broadcastChannelListFn = func(_ *websocket.Hub, _ context.Context, _ uuid.UUID, _ websocket.ChannelListEvent) bool {
			called = true
			return true
		}
		h := &Handler{hub: &websocket.Hub{}}
		h.announceChannelPermissionsUpdatedSync(context.Background(), serverUUID, []string{"not-a-uuid", "also-invalid"})
		assert.False(t, called)
	})

	t.Run("expand returns base IDs when db is nil", func(t *testing.T) {
		h := &Handler{}
		assert.Equal(t, []string{ch1}, h.expandChannelIDsWithLinkedChats(context.Background(), serverID, []string{ch1}))
	})

	t.Run("capture handles invalid server ID empty subscribers and empty visibility", func(t *testing.T) {
		h := &Handler{hub: &websocket.Hub{}}

		snap, err := h.CaptureConnectedChannelViewersTx(context.Background(), nil, "not-a-uuid", []string{ch1})
		require.NoError(t, err)
		assert.Empty(t, snap.before)

		serverSubscriberUserIDsLookup = func(_ *websocket.Hub, _ uuid.UUID) ([]string, bool) {
			return nil, true
		}
		snap, err = h.CaptureConnectedChannelViewersTx(context.Background(), nil, serverID, []string{ch1})
		require.NoError(t, err)
		assert.Empty(t, snap.before)

		serverSubscriberUserIDsLookup = func(_ *websocket.Hub, _ uuid.UUID) ([]string, bool) {
			return []string{uuid.NewString()}, true
		}
		visibleChannelsLookup = func(_ context.Context, _ channelperm.Queryer, _ string, _, _ []string) (map[string][]string, error) {
			return map[string][]string{}, nil
		}
		snap, err = h.CaptureConnectedChannelViewersTx(context.Background(), nil, serverID, []string{ch1})
		require.NoError(t, err)
		assert.Empty(t, snap.before)
	})
}
