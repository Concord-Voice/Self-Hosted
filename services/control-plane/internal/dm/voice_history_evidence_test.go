package dm

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestCallHistoryEvidenceLifetime(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	lease := VoiceCallLease{ConversationID: uuid.New(), CallID: uuid.New(), CallerUserID: uuid.New(), RingID: uuid.New()}
	check := func(l VoiceCallLease, expected CallHistoryEligibility) {
		t.Helper()
		result, err := CheckCallHistoryEligibility(ctx, client, l.ConversationID, l.CallID, l.CallerUserID, l.RingID)
		require.NoError(t, err)
		require.Equal(t, expected, result)
	}
	require.NoError(t, RefreshDMVoiceCallLease(ctx, client, lease, DMVoiceCallReservationTTL, true))
	check(lease, HistoryUnavailable)
	require.NoError(t, MarkDMVoiceCallMediaAuthorized(ctx, client, lease.ConversationID, lease.CallID))
	check(lease, HistoryUnavailable)
	require.NoError(t, RefreshDMVoiceCallLease(ctx, client, lease, DMVoiceCallLeaseTTL, false))
	check(lease, HistoryCurrent)
	require.NoError(t, DeleteDMVoiceCallLease(ctx, client, lease.ConversationID, lease.CallID))
	check(lease, HistoryPrevious)
	for _, field := range []string{"conversation", "call", "caller", "ring"} {
		other := lease
		switch field {
		case "conversation":
			other.ConversationID = uuid.New()
		case "call":
			other.CallID = uuid.New()
		case "caller":
			other.CallerUserID = uuid.New()
		case "ring":
			other.RingID = uuid.Nil
		}
		check(other, HistoryUnavailable)
	}
	server.FastForward(89 * time.Second)
	// A second replica observes the same cleanup. It cannot renew eligibility.
	require.NoError(t, DeleteDMVoiceCallLease(ctx, client, lease.ConversationID, lease.CallID))
	check(lease, HistoryPrevious)
	server.FastForward(time.Second)
	check(lease, HistoryUnavailable)
}

func TestTerminalReservationDoesNotEstablishCallHistory(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	for _, promoted := range []bool{true, false} {
		lease := VoiceCallLease{ConversationID: uuid.New(), CallID: uuid.New(), CallerUserID: uuid.New()}
		if promoted {
			// A refresh without server authorization is insufficient.
			require.NoError(t, RefreshDMVoiceCallLease(ctx, client, lease, DMVoiceCallLeaseTTL, true))
		} else {
			require.NoError(t, RefreshDMVoiceCallLease(ctx, client, lease, DMVoiceCallReservationTTL, true))
			require.NoError(t, MarkDMVoiceCallMediaAuthorized(ctx, client, lease.ConversationID, lease.CallID))
		}
		require.NoError(t, DeleteDMVoiceCallLease(ctx, client, lease.ConversationID, lease.CallID))
		got, err := CheckCallHistoryEligibility(ctx, client, lease.ConversationID, lease.CallID, lease.CallerUserID, uuid.Nil)
		require.NoError(t, err)
		require.Equal(t, HistoryUnavailable, got)
	}
}

func TestCallParticipationFollowsExactAuthorizedLease(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	lease := VoiceCallLease{ConversationID: uuid.New(), CallID: uuid.New(), CallerUserID: uuid.New()}
	peer, unknown := uuid.New(), uuid.New()
	summary := CompletedCallSummary{CallID: lease.CallID, CallerUserID: lease.CallerUserID, ParticipantUserIDs: []uuid.UUID{peer, unknown}}
	verify := func(want CallHistoryEligibility, hasPeer bool) {
		t.Helper()
		state, err := summary.VerifyHistory(ctx, client, lease.ConversationID)
		require.NoError(t, err)
		require.Equal(t, want, state)
		require.Equal(t, hasPeer, summary.proof.users[peer])
		require.False(t, summary.proof.users[unknown])
	}
	require.NoError(t, RefreshDMVoiceCallLease(ctx, client, lease, DMVoiceCallReservationTTL, true))
	require.NoError(t, MarkDMVoiceCallMediaAuthorized(ctx, client, lease.ConversationID, lease.CallID))
	require.NoError(t, RecordCallParticipants(ctx, client, lease.ConversationID, lease.CallID, []uuid.UUID{unknown}))
	require.NoError(t, RefreshDMVoiceCallLease(ctx, client, lease, DMVoiceCallLeaseTTL, false))
	verify(HistoryCurrent, false)
	require.NoError(t, RecordCallParticipants(ctx, client, lease.ConversationID, lease.CallID, []uuid.UUID{peer, lease.CallerUserID}))
	verify(HistoryCurrent, true)
	require.True(t, summary.proof.users[lease.CallerUserID])
	require.NoError(t, DeleteDMVoiceCallLease(ctx, client, lease.ConversationID, lease.CallID))
	replacement := lease
	replacement.CallID = uuid.New()
	require.NoError(t, RefreshDMVoiceCallLease(ctx, client, replacement, DMVoiceCallLeaseTTL, true))
	require.NoError(t, MarkDMVoiceCallMediaAuthorized(ctx, client, replacement.ConversationID, replacement.CallID))
	require.NoError(t, RecordCallParticipants(ctx, client, lease.ConversationID, lease.CallID, []uuid.UUID{peer, unknown}))
	summary.CallID = replacement.CallID
	verify(HistoryCurrent, false)
	summary.CallID = lease.CallID
	server.FastForward(89 * time.Second)
	verify(HistoryPrevious, true)
	require.NoError(t, DeleteDMVoiceCallLease(ctx, client, lease.ConversationID, lease.CallID))
	server.FastForward(time.Second)
	verify(HistoryUnavailable, false)
}
