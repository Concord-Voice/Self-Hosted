package voice

import (
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerVoiceMutationReplayKey_RejectsInvalidIdentity(t *testing.T) {
	validTime := time.UnixMicro(1)
	for _, tc := range []struct {
		name     string
		senderID uuid.UUID
		eventAt  time.Time
	}{
		{name: "nil sender", senderID: uuid.Nil, eventAt: validTime},
		{name: "invalid event time", senderID: uuid.New(), eventAt: time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := serverVoiceMutationReplayKey(tc.senderID, tc.eventAt)
			require.Error(t, err)
		})
	}
}

func TestValidateServerVoiceMutationReplay_EnforcesCanonicalRemovalList(t *testing.T) {
	target := uuid.New()
	removed := uuid.New()
	valid, err := validateServerVoiceMutationReplay(serverVoiceMutationReplay{
		TargetRoomID:   target.String(),
		Added:          true,
		RemovedRoomIDs: []string{removed.String()},
	}, target)
	require.NoError(t, err)
	assert.True(t, valid.applied)
	assert.True(t, valid.duplicate)
	assert.Equal(t, []uuid.UUID{removed}, valid.removedRoomIDs)

	for _, tc := range []struct {
		name    string
		removal []string
	}{
		{name: "nil list", removal: nil},
		{name: "target room", removal: []string{target.String()}},
		{name: "duplicate room", removal: []string{removed.String(), removed.String()}},
		{name: "non-canonical room", removal: []string{"{" + removed.String()[1:]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateServerVoiceMutationReplay(serverVoiceMutationReplay{
				TargetRoomID: target.String(), RemovedRoomIDs: tc.removal,
			}, target)
			assert.Error(t, err)
		})
	}
}

func TestVoiceLifecycleAdvisoryKey_RejectsInvalidSender(t *testing.T) {
	_, err := voiceLifecycleAdvisoryKey(presence.CategoryServerVoice, uuid.Nil)
	assert.Error(t, err)
}

func TestServerVoiceMutationReplay_ValidatesReclaimAndEventTimeAndParsesRejections(t *testing.T) {
	target := uuid.New()
	validEventAt := time.Now().UTC().Truncate(time.Microsecond)

	validReclaim, err := validateServerVoiceMutationReplay(serverVoiceMutationReplay{
		TargetRoomID:       target.String(),
		Added:              false,
		Reclaimed:          true,
		RemovedRoomIDs:     []string{},
		LifecycleEventAtUs: validEventAt.UnixMicro(),
	}, target)
	require.NoError(t, err)
	assert.True(t, validReclaim.reclaimed)
	assert.True(t, validEventAt.Equal(validReclaim.lifecycleEventAt))

	for _, tc := range []struct {
		name   string
		replay serverVoiceMutationReplay
	}{
		{
			name: "added and reclaimed mutually exclusive",
			replay: serverVoiceMutationReplay{
				TargetRoomID: target.String(), Added: true, Reclaimed: true, RemovedRoomIDs: []string{},
			},
		},
		{
			name: "negative lifecycle_event_at_us",
			replay: serverVoiceMutationReplay{
				TargetRoomID: target.String(), RemovedRoomIDs: []string{}, LifecycleEventAtUs: -1,
			},
		},
		{
			name: "out of range future lifecycle_event_at_us",
			replay: serverVoiceMutationReplay{
				TargetRoomID: target.String(), RemovedRoomIDs: []string{},
				LifecycleEventAtUs: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC).UnixMicro(),
			},
		},
	} {
		t.Run("validate/"+tc.name, func(t *testing.T) {
			_, err := validateServerVoiceMutationReplay(tc.replay, target)
			require.Error(t, err)
		})
	}

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{
			name:    "non-boolean reclaimed",
			payload: `{"target_room_id":"` + target.String() + `","added":false,"removed_room_ids":[],"reclaimed":"yes"}`,
		},
		{
			name:    "non-integer lifecycle_event_at_us",
			payload: `{"target_room_id":"` + target.String() + `","added":false,"removed_room_ids":[],"lifecycle_event_at_us":"not-a-num"}`,
		},
		{
			name:    "unexpected field",
			payload: `{"target_room_id":"` + target.String() + `","added":false,"removed_room_ids":[],"extra":1}`,
		},
		{
			name:    "missing required field with optional present",
			payload: `{"target_room_id":"` + target.String() + `","added":false,"reclaimed":true}`,
		},
	} {
		t.Run("parse/"+tc.name, func(t *testing.T) {
			_, err := parseServerVoiceMutationReplay([]byte(tc.payload))
			require.Error(t, err)
		})
	}
}
