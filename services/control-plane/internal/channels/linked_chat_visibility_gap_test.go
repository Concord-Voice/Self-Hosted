//go:build integration

package channels_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLinkedVoiceChat_FollowsVoiceVisibility checks that a voice channel's
// linked text chat is hidden from a member who cannot see the voice channel.
// The hidden member holds View Text Channels through @all but has View Voice
// (bit 9) denied on the voice channel by a user override. The control member
// can see the voice channel. Both must get the same answer on the voice
// channel and on its linked chat, through every read path: message history,
// the SQL viewer filter, and key-distribution eligibility.
func TestLinkedVoiceChat_FollowsVoiceVisibility(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "linked-gap-owner")
	hidden := ts.CreateTestUser(t, "linked-gap-hidden")
	control := ts.CreateTestUser(t, "linked-gap-control")
	serverID := ts.CreateTestServer(t, owner.ID, "linked-gap-server")
	ts.AddMemberToServer(t, serverID, hidden.ID, roleMember)
	ts.AddMemberToServer(t, serverID, control.ID, roleMember)

	w := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]interface{}{
		keyServerID:    serverID,
		"name":         "private-voice",
		"type":         "voice",
		keyWrappedKeys: map[string]string{owner.ID: testhelpers.ValidCiphertext()},
	}), testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created struct {
		Channel struct {
			ID string `json:"id"`
		} `json:"channel"`
		LinkedTextChannel struct {
			ID string `json:"id"`
		} `json:"linked_text_channel"`
	}
	testhelpers.ParseJSON(t, w, &created)
	voiceID, chatID := created.Channel.ID, created.LinkedTextChannel.ID
	require.NotEmpty(t, voiceID)
	require.NotEmpty(t, chatID, "a voice channel must create its linked chat")

	ts.CreateChannelOverride(t, voiceID, "user", hidden.ID, 0, int64(rbac.PermViewVoiceChannels))
	ts.CreateTestMessage(t, chatID, owner, "voice-only chatter")

	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		user    testhelpers.TestUser
		canView bool
	}{
		{"denied view voice", hidden, false},
		{"control", control, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Precondition: the voice channel itself gives the expected answer.
			voiceViewers, err := resolver.FilterVisibleUserIDsForChannelFresh(ctx, serverID, voiceID, []string{tc.user.ID})
			require.NoError(t, err)
			require.Equal(t, tc.canView, len(voiceViewers) == 1, "voice channel visibility precondition")

			wantStatus := http.StatusForbidden
			if tc.canView {
				wantStatus = http.StatusOK
			}
			w := ts.DoRequest(http.MethodGet, pathChannelsPrefix+chatID+"/messages", nil, testhelpers.AuthHeaders(tc.user.AccessToken))
			assert.Equal(t, wantStatus, w.Code, "linked chat message read: %s", w.Body.String())

			chatViewers, err := resolver.FilterVisibleUserIDsForChannelFresh(ctx, serverID, chatID, []string{tc.user.ID})
			require.NoError(t, err)
			assert.Equal(t, tc.canView, len(chatViewers) == 1, "linked chat SQL viewer filter")

			tx, err := ts.DB.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			canDistribute, err := resolver.CanDistributeChannelKeyTx(ctx, tx, serverID, chatID, tc.user.ID)
			require.NoError(t, err)
			assert.Equal(t, tc.canView, canDistribute, "linked chat key-distribution eligibility")
		})
	}
}
