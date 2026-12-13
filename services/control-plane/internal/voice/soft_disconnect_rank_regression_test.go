package voice_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func markRankTargetSoftDisconnected(t *testing.T, f rankFixture, channelID string) {
	t.Helper()
	_, err := f.ts.DB.Exec(`
		UPDATE voice_participants
		SET disconnected_at = clock_timestamp(), disconnect_expires_at = clock_timestamp() + INTERVAL '30 seconds'
		WHERE channel_id = $1 AND user_id = $2
	`, channelID, f.senior.ID)
	require.NoError(t, err)
	_, err = f.ts.DB.Exec("DE"+"LETE FROM voice_enforcement_sessions WHERE room_id = $1 AND user_id = $2", channelID, f.senior.ID)
	require.NoError(t, err)
	require.Equal(t, 1, countServerVoiceParticipantRow(t, f.ts, channelID, f.senior.ID))
}

func TestServerDisconnect_SoftDisconnectedHigherRankRequiresAnyRank(t *testing.T) {
	t.Run("move without any rank is refused and preserves soft presence", func(t *testing.T) {
		f := newRankFixture(t, "soft_rank_denied", rbac.PermMoveMembers)
		markRankTargetSoftDisconnected(t, f, f.chX)

		f.expectRefused(t, f.actor, http.MethodPost, pathDisconnect, f.senior.ID, http.StatusForbidden, hierarchyBody)
		assert.Equal(t, 1, countServerVoiceParticipantRow(t, f.ts, f.chX, f.senior.ID))
		assert.Empty(t, f.anyRankAuditRows(t, f.senior.ID))
	})

	t.Run("move any rank removes soft channels and writes one scoped audit row", func(t *testing.T) {
		f := newRankFixture(t, "soft_rank_granted", rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
		chY := f.ts.CreateVoiceChannel(t, f.serverID, "soft-rank-second")
		f.join(t, chY, f.senior.ID)
		markRankTargetSoftDisconnected(t, f, f.chX)
		markRankTargetSoftDisconnected(t, f, chY)

		code, body := f.do(t, f.actor, http.MethodPost, pathDisconnect, f.senior.ID, nil)
		require.Equal(t, http.StatusAccepted, code, body)
		assert.Zero(t, countServerVoiceParticipantRow(t, f.ts, f.chX, f.senior.ID))
		assert.Zero(t, countServerVoiceParticipantRow(t, f.ts, chY, f.senior.ID))
		assert.Zero(t, outboxCommandsFor(t, f.ts.DB, f.senior.ID, f.chX, kindDisconnect, "disconnect"))
		assert.Zero(t, outboxCommandsFor(t, f.ts.DB, f.senior.ID, chY, kindDisconnect, "disconnect"))

		rows := f.anyRankAuditRows(t, f.senior.ID)
		require.Len(t, rows, 1)
		assert.Equal(t, f.actor.ID, rows[0].actorID)
		assert.Equal(t, "disconnect", rows[0].action)
		assert.Equal(t, "34359738368", rows[0].permission)
		var channelIDs []string
		require.NoError(t, json.Unmarshal([]byte(rows[0].channelIDs), &channelIDs))
		assert.ElementsMatch(t, []string{f.chX, chY}, channelIDs)
	})
}
