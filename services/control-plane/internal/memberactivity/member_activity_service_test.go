package memberactivity_test

import (
	"context"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/memberactivity"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func memberActivityFixture(t *testing.T) (*memberactivity.Service, *testhelpers.TestServer, string, string) {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "activity-owner")
	member := ts.CreateTestUser(t, "activity-member")
	serverID := ts.CreateTestServer(t, owner.ID, "Activity coverage")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	// Membership must predate every observation. A just-joined account has no
	// observation history and is deliberately excluded from pruning.
	_, err := ts.DB.Exec(`UPDATE server_members SET joined_at=$3 WHERE server_id=$1 AND user_id=$2`, serverID, member.ID, time.Now().UTC().Add(-48*time.Hour))
	require.NoError(t, err)
	service := memberactivity.NewService(ts.DB)
	require.NoError(t, service.Start(context.Background()))
	require.NoError(t, service.EnableBasis(context.Background(), memberactivity.BasisVisibleOnline))
	require.NoError(t, service.EnableBasis(context.Background(), memberactivity.BasisServerActivity))
	t.Cleanup(func() { require.NoError(t, service.Stop(context.Background())) })
	return service, ts, serverID, member.ID
}

func TestServiceVisibleObservationIsMembershipBoundAndMonotonic(t *testing.T) {
	service, ts, serverID, memberID := memberActivityFixture(t)
	memberUUID := uuid.MustParse(memberID)
	first := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	second := first.Add(time.Minute)

	service.RecordVisible(memberUUID, first)
	require.Eventually(t, func() bool {
		var got time.Time
		err := ts.DB.QueryRow(`SELECT last_visible_online_at FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, memberID).Scan(&got)
		return err == nil && !got.Before(first)
	}, 6*time.Second, 20*time.Millisecond, "a public visible observation must be durably recorded")

	service.RecordVisible(memberUUID, second)
	require.Eventually(t, func() bool {
		var got time.Time
		err := ts.DB.QueryRow(`SELECT last_visible_online_at FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, memberID).Scan(&got)
		return err == nil && !got.Before(second)
	}, 6*time.Second, 20*time.Millisecond, "a newer visible observation must advance the aggregate")
	assert.False(t, service.VisibleObservationPending(memberUUID), "a flushed observation must not leave a prune race pending")
}

func TestServiceCoverageAndSingleWriterLeaseFailClosed(t *testing.T) {
	service, ts, _, _ := memberActivityFixture(t)
	ctx := context.Background()
	assert.False(t, service.PruningReady(memberactivity.BasisVisibleOnline))
	require.NoError(t, service.EnablePruning(ctx, memberactivity.Config{SingleWriterPruningEnabled: true}))
	assert.True(t, service.PruningReady(memberactivity.BasisVisibleOnline))

	second := memberactivity.NewService(ts.DB)
	require.NoError(t, second.Start(ctx))
	require.NoError(t, second.EnableBasis(ctx, memberactivity.BasisVisibleOnline))
	require.NoError(t, second.EnableBasis(ctx, memberactivity.BasisServerActivity))
	assert.Error(t, second.EnablePruning(ctx, memberactivity.Config{SingleWriterPruningEnabled: true}), "a second process must not certify the same single-writer lease")
	assert.False(t, second.PruningReady(memberactivity.BasisVisibleOnline))
	require.NoError(t, second.Stop(ctx))
}
