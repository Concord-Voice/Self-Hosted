//go:build integration

package channels_test

// This test depends on PR #460 refusing every channel type change (#452, spec
// L9). #467 relies on that refusal: a linked chat's parent must stay a voice
// channel, and a chat must stay a text channel, or the fixed mapping and the
// shared cache entry break. If #460 lacks the refusal this test fails, and that
// blocks merge. Do not skip it.

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestUpdateChannel_TypeChangeRefused_DependsOn460(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "linked-type-owner")
	serverID := ts.CreateTestServer(t, owner.ID, "linked-type-server")

	w := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]interface{}{
		keyServerID:    serverID,
		"name":         "linked-type-voice",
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

	// Both rows keep their type and the chat keeps its link.
	requireLinkUnchanged := func(t *testing.T) {
		t.Helper()
		var voiceType, chatType, link string
		require.NoError(t, ts.DB.QueryRow(`SELECT type FROM channels WHERE id = $1`, voiceID).Scan(&voiceType))
		require.NoError(t, ts.DB.QueryRow(
			`SELECT type, COALESCE(linked_voice_channel_id::text, '') FROM channels WHERE id = $1`, chatID).Scan(&chatType, &link))
		assert.Equal(t, "voice", voiceType)
		assert.Equal(t, "text", chatType)
		assert.Equal(t, voiceID, link)
	}

	t.Run("voice channel with a chat to text", func(t *testing.T) {
		w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+voiceID, map[string]interface{}{
			"name": "linked-type-voice", "type": "text",
		}, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		requireLinkUnchanged(t)
	})
	t.Run("linked chat to voice", func(t *testing.T) {
		w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+chatID, map[string]interface{}{
			"name": "linked-type-voice", "type": "voice",
		}, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		requireLinkUnchanged(t)
	})
}
