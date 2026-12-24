package voice_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// A heartbeat takes its people out of the other calls they were last seen in,
// and locks those calls' members too. Many people of a full group coming from
// other full calls must not fail it: a failed heartbeat orders everyone out of
// the call and closes every client on the process.
func TestHeartbeatOfFullGroupFromOtherFullCalls(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)
	disconnects := 0
	sub.SetDisconnectAllRichPresenceClientsHookForTest(func() { disconnects++ })
	seq := 0
	newUser := func() string {
		seq++
		return ts.CreateTestUser(t, fmt.Sprintf("hbcap%d", seq)).ID
	}
	at := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	beat := func(conv string, people []string) {
		at = at.Add(time.Second)
		sub.HandleHeartbeat(mustJSON(t, map[string]interface{}{
			"channelId": conv, "callId": uuid.NewString(), "callerUserId": people[0],
			"userIds": people, "timestamp": at.Format(time.RFC3339Nano),
		}))
		require.Equal(t, len(people), countDMVoiceParticipants(t, ts.DB, conv))
	}

	ids := make([]string, dmlimits.MaxGroupParticipants)
	for i := range ids {
		ids[i] = newUser()
	}
	target := ts.CreateGroupDMConversation(t, ids...)
	// The worst case: each of them in another full call, of other people.
	for _, id := range ids {
		people := []string{id}
		for len(people) < dmlimits.MaxGroupParticipants {
			people = append(people, newUser())
		}
		beat(ts.CreateGroupDMConversation(t, people...), people)
	}

	beat(target, ids)
	require.Zero(t, disconnects)
}

// The work after a heartbeat's commit has its own time. When the commit took
// nearly all of the event's 10 seconds, the calls its people left are still
// refreshed and no client is closed.
func TestHeartbeatAfterCommitHasItsOwnBudget(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)
	disconnects := 0
	sub.SetDisconnectAllRichPresenceClientsHookForTest(func() { disconnects++ })
	mover := ts.CreateTestUser(t, "hbbudget1").ID
	stays := ts.CreateTestUser(t, "hbbudget2").ID
	oldCall := ts.CreateGroupDMConversation(t, mover, stays)
	target := ts.CreateGroupDMConversation(t, mover, ts.CreateTestUser(t, "hbbudget3").ID)
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	beat := func(conv string, people ...string) {
		at = at.Add(time.Second)
		sub.HandleHeartbeat(mustJSON(t, map[string]interface{}{
			"channelId": conv, "callId": uuid.NewString(), "callerUserId": people[0],
			"userIds": people, "timestamp": at.Format(time.RFC3339Nano),
		}))
	}
	beat(oldCall, mover, stays)
	require.Zero(t, disconnects)

	committed := false
	sub.SetPrivateVoiceDurabilityHooksForTest(nil, func() {
		committed = true
		time.Sleep(10100 * time.Millisecond)
	}, nil)
	beat(target, mover)
	require.True(t, committed)
	require.Equal(t, 1, countDMVoiceParticipants(t, ts.DB, target))
	require.Equal(t, 1, countDMVoiceParticipants(t, ts.DB, oldCall))
	require.Zero(t, disconnects)
}
