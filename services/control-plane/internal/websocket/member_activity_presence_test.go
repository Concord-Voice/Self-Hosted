package websocket_test

import (
	"context"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/memberactivity"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemberActivityPruneRequiresReadyRecorder(t *testing.T) {
	memberID := uuid.New()
	assertBlocked := func(hub *websocket.Hub) {
		t.Helper()
		assert.False(t, hub.MemberPruningReady())
		assert.True(t, hub.IsUserVisiblyOnline(memberID), "unknown visibility must block removal")
		seal, release, ok := hub.GuardMemberPrune(memberID)
		assert.False(t, ok)
		assert.Nil(t, seal)
		assert.Nil(t, release)
	}

	var hub *websocket.Hub
	service := memberactivity.NewService(nil)
	hub.SetMemberActivityService(service)
	assertBlocked(hub)
	hub = &websocket.Hub{}
	assertBlocked(hub)
	hub.SetMemberActivityService(service)
	assertBlocked(hub)
}

func TestMemberActivityPresenceRecordsOnlyPublicIntervals(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "presence-owner")
	member := ts.CreateTestUser(t, "presence-member")
	serverID := ts.CreateTestServer(t, owner.ID, "Presence activity")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	_, err := ts.DB.Exec(`UPDATE server_members SET joined_at=$3 WHERE server_id=$1 AND user_id=$2`, serverID, member.ID, time.Now().UTC().Add(-48*time.Hour))
	require.NoError(t, err)
	memberID := uuid.MustParse(member.ID)

	service := memberactivity.NewService(ts.DB)
	require.NoError(t, service.Start(context.Background()))
	require.NoError(t, service.EnableBasis(context.Background(), memberactivity.BasisVisibleOnline))
	require.NoError(t, service.EnableBasis(context.Background(), memberactivity.BasisServerActivity))
	require.NoError(t, service.EnablePruning(context.Background(), memberactivity.Config{SingleWriterPruningEnabled: true}))
	t.Cleanup(func() { require.NoError(t, service.Stop(context.Background())) })
	hub := websocket.NewHub(ts.DB, ts.Redis)
	hub.SetMemberActivityService(service)

	// A hidden connect/disconnect is indistinguishable from offline and must not
	// create a visible-online aggregate or make an unknown member look inactive.
	websocket.NotePublicMemberPresenceForTest(hub, memberID, false, time.Now().UTC().Add(-time.Minute))
	assert.Never(t, func() bool {
		var records int
		require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&records))
		return records != 0
	}, 120*time.Millisecond, 10*time.Millisecond, "hidden-only presence must not be recorded")

	observed := time.Now().UTC().Truncate(time.Microsecond)
	websocket.NotePublicMemberPresenceForTest(hub, memberID, true, observed)
	require.Eventually(t, func() bool {
		var at time.Time
		err := ts.DB.QueryRow(`SELECT last_visible_online_at FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&at)
		return err == nil && !at.Before(observed)
	}, 6*time.Second, 20*time.Millisecond, "a public Online or DND transition must record an observation")

	assert.True(t, hub.IsUserVisiblyOnline(memberID), "a current public interval blocks pruning")
	websocket.NotePublicMemberPresenceForTest(hub, memberID, false, observed.Add(time.Second))
	require.Eventually(t, func() bool {
		return !hub.IsUserVisiblyOnline(memberID) && !service.VisibleObservationPending(memberID)
	}, 6*time.Second, 20*time.Millisecond, "the final public observation must settle before pruning can proceed")
}

// A guard is an observation fence, not merely a point-in-time offline check.
// A public transition that begins while a destructive transaction holds the
// guard must invalidate its final seal even after the peer goes offline and the
// coalesced observation has been persisted.
func TestMemberActivityPruneGuardSealsVisibilityGeneration(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "guard-owner")
	member := ts.CreateTestUser(t, "guard-member")
	serverID := ts.CreateTestServer(t, owner.ID, "Guard visibility")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	_, err := ts.DB.Exec(`UPDATE server_members SET joined_at=$3 WHERE server_id=$1 AND user_id=$2`, serverID, member.ID, time.Now().UTC().Add(-48*time.Hour))
	require.NoError(t, err)
	memberID := uuid.MustParse(member.ID)

	service := memberactivity.NewService(ts.DB)
	require.NoError(t, service.Start(context.Background()))
	require.NoError(t, service.EnableBasis(context.Background(), memberactivity.BasisVisibleOnline))
	require.NoError(t, service.EnableBasis(context.Background(), memberactivity.BasisServerActivity))
	require.NoError(t, service.EnablePruning(context.Background(), memberactivity.Config{SingleWriterPruningEnabled: true}))
	t.Cleanup(func() { require.NoError(t, service.Stop(context.Background())) })
	hub := websocket.NewHub(ts.DB, ts.Redis)
	hub.SetMemberActivityService(service)

	seal, release, ok := hub.GuardMemberPrune(memberID)
	require.True(t, ok, "a stable offline member with settled coverage can be guarded")
	require.NotNil(t, seal)
	require.NotNil(t, release)

	_, secondRelease, secondOK := hub.GuardMemberPrune(memberID)
	assert.False(t, secondOK, "one member cannot have two concurrent destructive guards")
	if secondRelease != nil {
		secondRelease()
	}

	observed := time.Now().UTC().Truncate(time.Microsecond)
	websocket.NotePublicMemberPresenceForTest(hub, memberID, true, observed)
	websocket.NotePublicMemberPresenceForTest(hub, memberID, false, observed.Add(time.Second))
	require.Eventually(t, func() bool {
		return !hub.IsUserVisiblyOnline(memberID) && !service.VisibleObservationPending(memberID)
	}, 6*time.Second, 20*time.Millisecond, "the transition may complete before the mutation reaches its final check")
	assert.False(t, seal(), "a public transition during the guarded mutation must invalidate final removal")
	release()

	stableSeal, stableRelease, stableOK := hub.GuardMemberPrune(memberID)
	require.True(t, stableOK, "releasing the first guard permits a new stable transaction")
	assert.True(t, stableSeal(), "a stable offline member can pass the final visibility check")
	assert.False(t, stableSeal(), "a reservation can only be sealed once")
	stableRelease()

	require.True(t, hub.MemberPruningReady())
	detachedSeal, detachedRelease, ok := hub.GuardMemberPrune(memberID)
	require.True(t, ok)
	defer detachedRelease()
	hub.SetMemberActivityService(nil)
	assert.False(t, hub.MemberPruningReady())
	assert.False(t, detachedSeal(), "losing the recorder invalidates an outstanding offline guard")
}
