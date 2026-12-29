package voice_test

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const dmCallHistoryEvidencePrefix = "dm_voice_call_history:"

func TestHandleRoomEmpty_DMHistoryRequiresTerminalCallEvidence(t *testing.T) {
	t.Run("invalid current roster leaves the admitted call intact", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		caller := ts.CreateTestUser(t, "history_current_caller")
		peer := ts.CreateTestUser(t, "history_current_peer")
		conversation := ts.CreateDMConversation(t, caller.ID, peer.ID)
		call := uuid.NewString()
		authorizeDMCallHistory(t, ts, conversation, caller.ID, call, call)
		insertDMVoiceParticipant(t, ts.DB, conversation, peer.ID)
		summary := dmRoomEmptySummary(t, conversation, call, caller.ID, []string{caller.ID, uuid.NewString()})
		newTestSubscriber(ts).HandleRoomEmptyAt(summary, time.Now().UTC())
		lease, found, err := dm.LookupDMVoiceCallLease(context.Background(), ts.Redis, uuid.MustParse(conversation))
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, uuid.MustParse(call), lease.CallID)
		assert.True(t, dmVoiceParticipantExists(t, ts.DB, conversation, peer.ID))
		assert.Zero(t, dmCallEventCount(t, ts, call))
	})

	t.Run("persists an eligible prior call without changing its replacement", func(t *testing.T) {
		ts, sub, conversationID, caller, callee, priorCallID, replacementCallID := setupTerminalDMCallWithReplacement(t)

		evidenceKey := dmCallHistoryEvidenceKey(conversationID, priorCallID)
		require.Equal(t, int64(1), ts.Redis.Exists(context.Background(), evidenceKey).Val())

		frames := 0
		sub.SetPrivateVoiceDurabilityHooksForTest(nil, nil, func(_, _ uuid.UUID, action string) {
			if action == "room_empty" {
				frames++
			}
		})
		insertDMVoiceParticipant(t, ts.DB, conversationID, callee.ID)
		summary := dmRoomEmptySummary(t, conversationID, priorCallID, caller.ID, []string{caller.ID, callee.ID})
		sub.HandleRoomEmptyAt(summary, time.Now().UTC())
		sub.HandleRoomEmptyAt(summary, time.Now().UTC())

		assert.Zero(t, frames, "the old call must not broadcast over a replacement")
		assert.Equal(t, 1, dmCallEventCount(t, ts, priorCallID))
		assert.Equal(t, 0, dmCallEventCount(t, ts, replacementCallID))
		lease, found, err := dm.LookupDMVoiceCallLease(context.Background(), ts.Redis, uuid.MustParse(conversationID))
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, uuid.MustParse(replacementCallID), lease.CallID)
		assert.Equal(t, 1, countDMVoiceParticipants(t, ts.DB, conversationID))
	})

	t.Run("refuses a summary after its evidence expires", func(t *testing.T) {
		ts, sub, conversationID, caller, callee, priorCallID, _ := setupTerminalDMCallWithReplacement(t)
		require.NoError(t, ts.Redis.Del(context.Background(), dmCallHistoryEvidenceKey(conversationID, priorCallID)).Err())

		sub.HandleRoomEmptyAt(dmRoomEmptySummary(t, conversationID, priorCallID, caller.ID, []string{caller.ID, callee.ID}), time.Now().UTC())

		assert.Zero(t, dmCallEventCount(t, ts, priorCallID))
	})

	t.Run("does not treat a closed-call marker as admission evidence", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		sub := newTestSubscriber(ts)
		caller := ts.CreateTestUser(t, "history_closed_only_caller")
		callee := ts.CreateTestUser(t, "history_closed_only_callee")
		conversationID := ts.CreateDMConversation(t, caller.ID, callee.ID)
		callID := uuid.New().String()
		require.NoError(t, ts.Redis.Set(context.Background(), "dm_voice_call_closed:"+callID, "1", dm.DMVoiceCallLeaseTTL).Err())

		sub.HandleRoomEmptyAt(dmRoomEmptySummary(t, conversationID, callID, caller.ID, []string{caller.ID, callee.ID}), time.Now().UTC())

		assert.Zero(t, dmCallEventCount(t, ts, callID))
	})

	t.Run("requires every listed participant to belong to the conversation", func(t *testing.T) {
		ts, sub, conversationID, caller, _, priorCallID, successor := setupTerminalDMCallWithReplacement(t)
		// Remove the successor so only the membership check prevents replay.
		require.NoError(t, dm.DeleteDMVoiceCallLease(context.Background(), ts.Redis, uuid.MustParse(conversationID), uuid.MustParse(successor)))
		sub.SetPrivateVoiceDurabilityHooksForTest(nil, nil, func(_, _ uuid.UUID, action string) {
			assert.NotEqual(t, "room_empty", action)
		})

		sub.HandleRoomEmptyAt(dmRoomEmptySummary(t, conversationID, priorCallID, caller.ID, []string{caller.ID, uuid.New().String()}), time.Now().UTC())

		assert.Zero(t, dmCallEventCount(t, ts, priorCallID))
	})
}

func TestRoomEmptyReplaysLocalRosterAfterPeerCleanup(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		winnerRows, peerRows int
	}{
		{"duplicate history", 1, 1},
		{"quota exhausted on both replicas", 0, 0},
		{"quota restored before peer delivery", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			winner := newTestSubscriber(ts)
			replicaHub, replicaURL := newVoiceReplicaHub(t, ts)
			peer := newTestSubscriberWithHub(ts, replicaHub)
			caller := ts.CreateTestUser(t, "ended_roster_caller")
			member := ts.CreateTestUser(t, "ended_roster_peer")
			conversation := ts.CreateDMConversation(t, caller.ID, member.ID)
			call := uuid.NewString()
			authorizeDMCallHistory(t, ts, conversation, caller.ID, call, call)
			insertDMVoiceParticipant(t, ts.DB, conversation, member.ID)
			summary := dmRoomEmptySummary(t, conversation, call, caller.ID, []string{caller.ID, member.ID})
			if tc.winnerRows == 0 {
				_, err := testhelpers.AdminDB(t).Exec(`UPDATE message_id_reservation_quota SET max_issued = issued`)
				require.NoError(t, err)
			}
			winner.HandleRoomEmptyAt(summary, time.Now().UTC())
			require.Zero(t, countDMVoiceParticipants(t, ts.DB, conversation))
			require.Equal(t, tc.winnerRows, dmCallEventCount(t, ts, call))
			if tc.peerRows > tc.winnerRows {
				_, err := testhelpers.AdminDB(t).Exec(`UPDATE message_id_reservation_quota SET max_issued = issued + 1`)
				require.NoError(t, err)
			}

			// Only the peer can supply this frame, regardless of which
			// replica, if any, was able to write the history row.
			conn := connectVoiceWireClientAtURL(t, ts, replicaHub, replicaURL, member)
			synchronizeVoiceWireClient(t, conn)
			peer.HandleRoomEmptyAt(summary, time.Now().UTC())
			require.Equal(t, tc.peerRows, dmCallEventCount(t, ts, call))
			frame := waitForVoiceWireType(t, conn, "dm_voice_state_update")
			require.Equal(t, "room_empty", frame.Data["action"])
			require.Equal(t, conversation, frame.Data["conversation_id"])
			require.Equal(t, call, frame.Data["call_id"])
		})
	}
}

// Hold the first replica immediately after its history lookup. The other
// replica can now claim the very same call before the first one resumes.
type peerCleanupBarrier struct {
	historyKey, guardKey     string
	current, resume, waiting chan struct{}
	paused                   atomic.Bool
}

func (*peerCleanupBarrier) DialHook(next redis.DialHook) redis.DialHook { return next }
func (*peerCleanupBarrier) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (b *peerCleanupBarrier) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if err := next(ctx, cmd); err != nil {
			return err
		}
		args := cmd.Args()
		switch cmd.Name() {
		case "eval", "evalsha":
			if len(args) > 4 && args[4] == b.historyKey && b.paused.CompareAndSwap(false, true) {
				close(b.current)
				select {
				case <-b.resume:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		case "get":
			if args[1] == b.guardKey {
				select {
				case b.waiting <- struct{}{}:
				default:
				}
			}
		}
		return nil
	}
}

func TestRoomEmptyConcurrentPeerCleanup(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	winner := newTestSubscriber(ts)
	hub, url := newVoiceReplicaHub(t, ts)
	peer := newTestSubscriberWithHub(ts, hub)
	caller := ts.CreateTestUser(t, "overlap_caller")
	member := ts.CreateTestUser(t, "overlap_member")
	conversation := ts.CreateDMConversation(t, caller.ID, member.ID)
	convID := uuid.MustParse(conversation)
	call := uuid.NewString()
	authorizeDMCallHistory(t, ts, conversation, caller.ID, call, call)
	insertDMVoiceParticipant(t, ts.DB, conversation, member.ID)
	summary := dmRoomEmptySummary(t, conversation, call, caller.ID, []string{caller.ID, member.ID})
	conn := connectVoiceWireClientAtURL(t, ts, hub, url, member)
	synchronizeVoiceWireClient(t, conn)

	barrier := &peerCleanupBarrier{
		historyKey: dmCallHistoryEvidenceKey(conversation, call),
		guardKey:   "dm_voice_call_cleanup:" + conversation,
		current:    make(chan struct{}), resume: make(chan struct{}), waiting: make(chan struct{}, 1),
	}
	ts.Redis.AddHook(barrier)
	resume := sync.OnceFunc(func() { close(barrier.resume) })
	defer resume()
	done := make(chan struct{})
	go func() {
		defer close(done)
		peer.HandleDMRoomEmptyReplicaForTest(summary, convID, time.Now())
	}()
	select {
	case <-barrier.current:
	case <-time.After(5 * time.Second):
		t.Fatal("peer did not observe the current call")
	}
	// The winner has removed the roster and still holds the cleanup guard.
	// Let the peer contend before the winner releases it.
	winner.SetDMRoomEmptyVerificationHookForTest(func() error {
		resume()
		select {
		case <-barrier.waiting:
		case <-done:
			t.Error("peer dropped the current summary while cleanup was in progress")
		case <-time.After(5 * time.Second):
			t.Error("peer did not observe the held guard")
		}
		return nil
	})
	require.True(t, winner.HandleDMRoomEmptyReplicaForTest(summary, convID, time.Now()))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("peer did not finish after guard release")
	}
	if t.Failed() {
		return
	}
	frame := waitForVoiceWireType(t, conn, "dm_voice_state_update")
	require.Equal(t, "room_empty", frame.Data["action"])
	require.Equal(t, call, frame.Data["call_id"])
	require.Equal(t, conversation, frame.Data["conversation_id"])
	require.Equal(t, 1, dmCallEventCount(t, ts, call))
	require.Zero(t, countDMVoiceParticipants(t, ts.DB, conversation))
}

func setupTerminalDMCallWithReplacement(t *testing.T) (*testhelpers.TestServer, *voice.NATSSubscriber, string, testhelpers.TestUser, testhelpers.TestUser, string, string) {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)
	caller := ts.CreateTestUser(t, "history_prior_caller")
	callee := ts.CreateTestUser(t, "history_prior_callee")
	conversationID := ts.CreateDMConversation(t, caller.ID, callee.ID)
	conversationUUID := uuid.MustParse(conversationID)
	priorCallUUID := uuid.New()
	authorizeDMCallHistory(t, ts, conversationID, caller.ID, priorCallUUID.String(), priorCallUUID.String())
	ctx := context.Background()
	require.NoError(t, dm.DeleteDMVoiceCallLease(ctx, ts.Redis, conversationUUID, priorCallUUID))

	replacementCallUUID := uuid.New()
	require.NoError(t, dm.RefreshDMVoiceCallLease(ctx, ts.Redis, dm.VoiceCallLease{
		ConversationID: conversationUUID,
		CallID:         replacementCallUUID,
		CallerUserID:   uuid.MustParse(caller.ID),
	}, dm.DMVoiceCallLeaseTTL, true))

	return ts, sub, conversationID, caller, callee, priorCallUUID.String(), replacementCallUUID.String()
}

func authorizeDMCallHistory(t *testing.T, ts *testhelpers.TestServer, conversationID, callerID, callID, ringID string) {
	t.Helper()
	conversationUUID := uuid.MustParse(conversationID)
	callUUID := uuid.MustParse(callID)
	ringUUID := uuid.MustParse(ringID)
	ctx := context.Background()
	require.NoError(t, dm.RefreshDMVoiceCallLease(ctx, ts.Redis, dm.VoiceCallLease{
		ConversationID: conversationUUID,
		CallID:         callUUID,
		RingID:         ringUUID,
		CallerUserID:   uuid.MustParse(callerID),
	}, dm.DMVoiceCallLeaseTTL, true))
	require.NoError(t, dm.MarkDMVoiceCallMediaAuthorized(ctx, ts.Redis, conversationUUID, callUUID))
	if ringUUID != uuid.Nil {
		require.NoError(t, dm.ActivateAcceptedDMVoiceCallLease(ctx, ts.Redis, conversationUUID, callUUID, dm.DMVoiceCallLeaseTTL))
	}
}

func dmRoomEmptySummary(t *testing.T, conversationID, callID, callerID string, participantIDs []string) []byte {
	t.Helper()
	now := time.Now().UTC()
	payload, err := json.Marshal(map[string]any{
		"channelId":          conversationID,
		"callId":             callID,
		"ringId":             callID,
		"callerUserId":       callerID,
		"participantUserIds": participantIDs,
		"startedAt":          now.Add(-time.Minute).Format(time.RFC3339Nano),
		"timestamp":          now.Format(time.RFC3339Nano),
	})
	require.NoError(t, err)
	return payload
}

func dmCallHistoryEvidenceKey(conversationID, callID string) string {
	return dmCallHistoryEvidencePrefix + conversationID + ":" + callID
}

func dmCallEventCount(t *testing.T, ts *testhelpers.TestServer, callID string) int {
	t.Helper()
	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM dm_messages WHERE id = $1`, callID).Scan(&count))
	return count
}

// A former group member remains part of the historical call only after
// committed server presence. The terminal roster alone cannot establish it.
func TestRoomEmptyGroupDeparture(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		replacement  bool
	}{
		{"committed join permits current cleanup", "join", false},
		{"committed heartbeat survives replacement", "heartbeat", true},
		{"unconfirmed departure leaves current call intact", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			ts := testhelpers.SetupTestServer(t)
			sub := newTestSubscriber(ts)
			caller := ts.CreateTestUser(t, "roster_caller")
			peer := ts.CreateTestUser(t, "roster_peer")
			former := ts.CreateTestUser(t, "roster_former")
			conversation := ts.CreateGroupDMConversation(t, caller.ID, peer.ID, former.ID)
			convID, callID := uuid.MustParse(conversation), uuid.New()
			call := callID.String()
			authorizeDMCallHistory(t, ts, conversation, caller.ID, call, call)
			now := time.Now().UTC().Add(-time.Second)
			event := map[string]any{
				"channelId": conversation, "callId": call, "ringId": call,
				"callerUserId": caller.ID, "timestamp": now.Format(time.RFC3339Nano),
			}
			switch tc.source {
			case "join":
				event["userId"], event["username"] = former.ID, former.Username
				sub.HandleJoinedAt(mustJSON(t, event), now)
			case "heartbeat":
				event["userIds"] = []string{former.ID}
				sub.HandleHeartbeatAt(mustJSON(t, event), now)
			}
			require.Equal(t, tc.source != "", dmVoiceParticipantExists(t, ts.DB, conversation, former.ID))
			w := ts.DoRequest(http.MethodDelete, "/api/v1/dm/conversations/"+conversation+"/members/"+former.ID, nil, testhelpers.AuthHeaders(former.AccessToken))
			require.Equal(t, http.StatusOK, w.Code)
			liveID := callID
			if tc.replacement {
				require.NoError(t, dm.DeleteDMVoiceCallLease(ctx, ts.Redis, convID, callID))
				liveID = uuid.New()
				authorizeDMCallHistory(t, ts, conversation, caller.ID, liveID.String(), liveID.String())
			}
			insertDMVoiceParticipant(t, ts.DB, conversation, peer.ID)
			terminal := dmRoomEmptySummary(t, conversation, call, caller.ID, []string{caller.ID, former.ID})
			sub.HandleRoomEmptyAt(terminal, time.Now().UTC())
			sub.HandleRoomEmptyAt(terminal, time.Now().UTC())
			lease, found, err := dm.LookupDMVoiceCallLease(ctx, ts.Redis, convID)
			require.NoError(t, err)
			keepLive := tc.replacement || tc.source == ""
			require.Equal(t, keepLive, found)
			if keepLive {
				require.Equal(t, liveID, lease.CallID)
			}
			require.Equal(t, keepLive, dmVoiceParticipantExists(t, ts.DB, conversation, peer.ID))
			if tc.source == "" {
				require.Zero(t, dmCallEventCount(t, ts, call))
				return
			}
			require.Equal(t, 1, dmCallEventCount(t, ts, call))
			var named bool
			require.NoError(t, ts.DB.QueryRow(
				"SELECT (call_event_payload->'participant_user_ids') ? $2 FROM dm_messages WHERE id = $1", callID, former.ID,
			).Scan(&named))
			require.True(t, named)
			if tc.replacement {
				require.Zero(t, dmCallEventCount(t, ts, liveID.String()))
			}
		})
	}
}
