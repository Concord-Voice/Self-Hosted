package rbac

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainsString(t *testing.T) {
	assert.True(t, containsString([]string{"a", "b", "c"}, "b"))
	assert.False(t, containsString([]string{"a", "b", "c"}, "d"))
	assert.False(t, containsString(nil, "a"))
}

func TestAnnounceChannelPermissionsUpdated_NilHubOrEmptyNoop(t *testing.T) {
	h := &Handler{}
	assert.NotPanics(t, func() {
		h.AnnounceChannelPermissionsUpdated(context.Background(), "not-a-uuid", []string{"also-not"})
		h.AnnounceChannelPermissionsUpdated(context.Background(), "00000000-0000-0000-0000-000000000001", nil)
	})
}

func TestCaptureConnectedChannelViewersTx_NilHubReturnsEmpty(t *testing.T) {
	h := &Handler{}
	snap, err := h.CaptureConnectedChannelViewersTx(context.Background(), nil, "00000000-0000-0000-0000-000000000001", []string{"00000000-0000-0000-0000-000000000002"})
	assert.NoError(t, err)
	assert.Empty(t, snap.before)
	assert.Empty(t, snap.userIDs)
}

func TestMergeLostConnectedViewersTx_EmptySnapshotPreservesDenied(t *testing.T) {
	h := &Handler{}
	existing := map[string][]string{"ch-1": {"u-1"}}
	got, err := h.MergeLostConnectedViewersTx(context.Background(), nil, "s-1", ConnectedChannelViewers{}, existing)
	assert.NoError(t, err)
	assert.Equal(t, existing, got)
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
