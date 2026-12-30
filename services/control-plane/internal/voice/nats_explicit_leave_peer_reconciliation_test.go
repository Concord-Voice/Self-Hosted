package voice_test

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExplicitLeavePeerTerminalReconcilesRoomEmpty(t *testing.T) {
	f := newBootBindingFixture(t)
	loser := newTestSubscriber(f.ts)
	loserHooks := &atomic.Int32{}
	loser.SetDisconnectAllRichPresenceClientsHookForTest(func() { loserHooks.Add(1) })

	f.seedRow(t, f.owner.ID, f.bootX, 5*time.Second)
	now := bootBindingNow()
	f.subscriber.HandleLeftAt(f.left(t, f.bootX, now, f.owner.ID), now)

	assert.Zero(t, countVoiceParticipants(t, f.ts.DB, f.channelID))
	stone, found := f.tombstone(t)
	require.True(t, found, "a confirmed explicit leave wrote no terminal evidence")
	assert.Equal(t, f.bootX, stone.boot)
	assert.Equal(t, f.subscriber.ReplicaIDForTest(), stone.recordedBy)
	assert.Equal(t, 1, stone.removedCount)

	loser.HandleRoomEmptyAt(f.roomEmpty(t, f.bootX, now.Add(time.Millisecond)), now.Add(time.Millisecond))
	assert.Equal(t, int32(1), loserHooks.Load(), "the peer must reconcile its local roster after an explicit leave")
}

func TestExplicitLeaveTerminalDoesNotReconcileNewerBoot(t *testing.T) {
	f := newBootBindingFixture(t)
	f.seedRow(t, f.owner.ID, f.bootX, 5*time.Second)
	now := bootBindingNow()
	f.subscriber.HandleLeftAt(f.left(t, f.bootX, now, f.owner.ID), now)
	stone, found := f.tombstone(t)
	require.True(t, found)
	assert.Equal(t, f.bootX, stone.boot)

	loser := newTestSubscriber(f.ts)
	loserHooks := &atomic.Int32{}
	loser.SetDisconnectAllRichPresenceClientsHookForTest(func() { loserHooks.Add(1) })

	loser.HandleRoomEmptyAt(f.roomEmpty(t, f.bootY, now.Add(time.Millisecond)), now.Add(time.Millisecond))
	assert.Zero(t, loserHooks.Load(), "terminal evidence from an older boot must not reconcile a newer boot")
}

func TestNoopExplicitLeaveDoesNotWriteTerminalEvidence(t *testing.T) {
	f := newBootBindingFixture(t)
	now := bootBindingNow()
	f.subscriber.HandleLeftAt(f.left(t, f.bootX, now, f.owner.ID), now)
	_, found := f.tombstone(t)
	assert.False(t, found, "a no-op explicit leave wrote terminal evidence")
}
