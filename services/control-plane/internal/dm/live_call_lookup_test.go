package dm

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// A ring that is being ended stays in the map until its row is stored, so the
// snapshot must stop calling it live as soon as the end is claimed.
func TestLiveDMCallEvent_EndingRingIsNotLive(t *testing.T) {
	t.Cleanup(ResetPendingDMCallsForTest)
	convID := uuid.New()
	ring := newPendingCall(convID, uuid.New(), []uuid.UUID{uuid.New()}, 0)
	pendingDMCalls.Store(convID, ring)
	h := &Handler{}

	event, known := h.liveDMCallEvent(context.Background(), convID.String(), nil)
	require.True(t, known)
	assert.Equal(t, CallEventStarted, event.Payload.Status)

	require.True(t, ring.tryTerminate())
	event, known = h.liveDMCallEvent(context.Background(), convID.String(), nil)
	assert.False(t, known)
	assert.Nil(t, event)

	ring.rollbackTerminate()
	ring.mu.Lock()
	_, known = h.liveDMCallEvent(context.Background(), convID.String(), nil)
	ring.mu.Unlock()
	assert.False(t, known, "a transition in progress must not block the read")

	_, known = h.liveDMCallEvent(context.Background(), convID.String(), nil)
	assert.True(t, known, "an end that did not commit leaves the ring live")
}

// The timeout gives up while a cancel owns the ring. If that cancel then fails
// after the deadline, the ring must still time out.
func TestRollbackTerminate_RunsAMissedTimeoutAgain(t *testing.T) {
	t.Cleanup(ResetPendingDMCallsForTest)
	convID := uuid.New()
	ring := newPendingCall(convID, uuid.New(), []uuid.UUID{uuid.New()}, 0)
	pendingDMCalls.Store(convID, ring)
	attempts := make(chan bool, 2)
	require.True(t, ring.tryTerminate())
	ring.StartTimer(0, func() { attempts <- ring.tryTerminate() })
	require.False(t, <-attempts, "the cancel owns the ring")

	ring.RingStartedAt = time.Now().Add(-2 * DefaultRingTimeoutSeconds * time.Second)
	ring.rollbackTerminate()
	select {
	case claimed := <-attempts:
		assert.True(t, claimed)
	case <-time.After(5 * time.Second):
		t.Fatal("the ring has no timeout left")
	}
}

func TestLiveDMCallEvent_UnknownWhenRedisIsUnavailable(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	h, _ := newDMHandlerWithRail(t, db, "")
	h.redis = closedRedisForTest(t)

	event, known := h.liveDMCallEvent(context.Background(), uuid.NewString(), nil)
	assert.False(t, known)
	assert.Nil(t, event)
}

// Another control plane process can own the pending ring. Only the shared marker
// shows it here, until the ring's row is stored.
func TestLiveDMCallEvent_RingPendingInAnotherProcess(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	h, _ := newDMHandlerWithRail(t, db, "")
	h.redis = redistest.Client(t)
	ctx := context.Background()
	require.NoError(t, redistest.Reset(ctx, h.redis))
	convID, caller, _ := seedHiddenConv(t, db)
	convUUID, callerID, ringID := uuid.MustParse(convID), uuid.MustParse(caller), uuid.New()

	_, known := h.liveDMCallEvent(ctx, convID, nil)
	require.True(t, known, "an idle conversation confirms that no call is live")

	require.NoError(t, MarkDMPendingVoiceCall(ctx, h.redis, convUUID, ringID))
	event, known := h.liveDMCallEvent(ctx, convID, nil)
	assert.False(t, known, "the marker means a ring may be pending elsewhere")
	assert.Nil(t, event)

	require.NoError(t, RefreshDMVoiceCallLease(ctx, h.redis, VoiceCallLease{
		ConversationID: convUUID, CallID: uuid.New(), CallerUserID: callerID,
	}, time.Minute, true))
	_, known = h.liveDMCallEvent(ctx, convID, nil)
	assert.False(t, known, "a direct join here does not end a ring that is pending elsewhere")
	require.NoError(t, h.redis.Del(ctx, dmVoiceCallLeaseKey(convUUID)).Err())

	now := time.Now().UTC()
	require.NoError(t, h.insertCallEvent(ctx, convUUID, CallEventPayload{
		RingID: ringID, CallerUserID: callerID, ParticipantUserIDs: []uuid.UUID{callerID},
		StartedAt: now.Add(-time.Second), EndedAt: now, Status: CallEventCanceled,
	}))
	event, known = h.liveDMCallEvent(ctx, convID, nil)
	assert.True(t, known, "a stored row proves that the marked ring ended")
	assert.Nil(t, event)

	require.NoError(t, h.redis.Set(ctx, dmVoicePendingCallKey(convUUID), "corrupt", time.Minute).Err())
	_, known = h.liveDMCallEvent(ctx, convID, nil)
	assert.False(t, known, "an unreadable marker is not proof")

	require.NoError(t, MarkDMPendingVoiceCall(ctx, h.redis, convUUID, ringID))
	closedDB, err := sql.Open("postgres", "")
	require.NoError(t, err)
	require.NoError(t, closedDB.Close())
	h.db = closedDB
	_, known = h.liveDMCallEvent(ctx, convID, nil)
	assert.False(t, known, "a failed row lookup is not proof")
}
