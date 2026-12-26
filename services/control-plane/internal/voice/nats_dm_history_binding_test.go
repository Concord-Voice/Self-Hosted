package voice_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/google/uuid"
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

		insertDMVoiceParticipant(t, ts.DB, conversationID, callee.ID)
		summary := dmRoomEmptySummary(t, conversationID, priorCallID, caller.ID, []string{caller.ID, callee.ID})
		sub.HandleRoomEmptyAt(summary, time.Now().UTC())
		sub.HandleRoomEmptyAt(summary, time.Now().UTC())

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
		ts, sub, conversationID, caller, _, priorCallID, _ := setupTerminalDMCallWithReplacement(t)

		sub.HandleRoomEmptyAt(dmRoomEmptySummary(t, conversationID, priorCallID, caller.ID, []string{caller.ID, uuid.New().String()}), time.Now().UTC())

		assert.Zero(t, dmCallEventCount(t, ts, priorCallID))
	})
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
