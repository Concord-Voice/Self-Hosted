package dm_test

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetVoiceParticipants_EnforcesDMParticipantMembershipSQLGuard(t *testing.T) {
	source, err := os.ReadFile("handlers.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)

	start := strings.Index(text, "func (h *Handler) GetVoiceParticipants(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(text[start+1:], "\nfunc ")
	require.Greater(t, end, 0)
	body := text[start : start+1+end]

	assert.Contains(t, body, "INNER JOIN dm_participants dp_p",
		"GetVoiceParticipants must inner-join dm_participants on the participant user_id")
}

// TestGetVoiceParticipants_ExcludesNonMemberLingeringVoiceRow is an adversarial
// integration test proving a lingering dm_voice_participants row for a user who
// is no longer in dm_participants is excluded from GET /dm/conversations/:id/voice/participants.
func TestGetVoiceParticipants_ExcludesNonMemberLingeringVoiceRow(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	viewer := ts.CreateTestUser(t, "dmvp_mem_viewer")
	activePeer := ts.CreateTestUser(t, "dmvp_mem_active")
	exMember := ts.CreateTestUser(t, "dmvp_mem_removed")

	convID := ts.CreateGroupDMConversation(t, viewer.ID, activePeer.ID)

	// Insert both activePeer (current member) and exMember (NOT in dm_participants).
	_, err := ts.DB.Exec(
		`INSERT INTO dm_voice_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`,
		convID, activePeer.ID, exMember.ID,
	)
	require.NoError(t, err)

	resp := ts.DoRequest(http.MethodGet, "/api/v1/dm/conversations/"+convID+"/voice/participants", nil,
		testhelpers.AuthHeaders(viewer.AccessToken))
	require.Equal(t, http.StatusOK, resp.Code)

	var body struct {
		Participants []struct {
			UserID string `json:"user_id"`
		} `json:"participants"`
	}
	testhelpers.ParseJSON(t, resp, &body)
	require.Len(t, body.Participants, 1, "ex-member lingering dm_voice_participants row must be excluded")
	assert.Equal(t, activePeer.ID, body.Participants[0].UserID)
}
