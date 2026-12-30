package members_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemberPrunePreviewRespectsVoiceVisibility(t *testing.T) {
	for _, visibility := range []string{"visible", "hidden", "age restricted"} {
		t.Run(visibility, func(t *testing.T) {
			f := newEligibleServerActivityPreview(t)
			mod := f.ts.CreateTestUser(t, "prune-mod-"+uuid.NewString()[:6])
			f.ts.AddMemberToServer(t, f.serverID, mod.ID, "member")
			role := f.ts.CreateTestRole(t, f.serverID, "prune-mod", 2, int64(rbac.PermKick|rbac.PermViewMemberActivity|rbac.PermViewVoiceChannels))
			f.ts.AssignRoleToUser(t, f.serverID, mod.ID, role)
			channel := f.ts.CreateVoiceChannel(t, f.serverID, "prune-voice")
			switch visibility {
			case "hidden":
				f.ts.CreateChannelOverride(t, channel, "user", mod.ID, 0, int64(rbac.PermViewVoiceChannels))
			case "age restricted":
				_, err := f.ts.DB.Exec(`UPDATE channels SET is_nsfw=true WHERE id=$1`, channel)
				require.NoError(t, err)
				_, err = f.ts.DB.Exec(`UPDATE privacy_settings SET nsfw_access_enabled=false WHERE user_id=$1`, mod.ID)
				require.NoError(t, err)
			}
			_, do := managementRouter(t, f.ts, f.h, mod.ID)
			endpoint := "/servers/" + f.serverID + "/member-prune/"
			type result struct {
				ID         string         `json:"preview_id"`
				Eligible   int            `json:"eligible_total"`
				Excluded   map[string]int `json:"excluded"`
				Candidates []struct {
					UserID string `json:"user_id"`
				} `json:"candidates"`
			}
			preview := func() result {
				w := do(http.MethodPost, endpoint+"preview", `{"basis":"server_activity","period":"30d"}`)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				var r result
				testhelpers.ParseJSON(t, w, &r)
				return r
			}
			before := preview()
			require.Equal(t, 1, before.Eligible)
			require.Len(t, before.Candidates, 1)
			require.Equal(t, f.targetID, before.Candidates[0].UserID)
			// Isolate current occupancy from the activity observation at join.
			seedVoiceParticipant(t, f.ts, channel, f.targetID)
			after := preview()
			previewID := before.ID
			if visibility == "visible" {
				assert.Zero(t, after.Eligible)
				assert.Empty(t, after.Candidates)
				assert.Equal(t, before.Excluded["protected"]+1, after.Excluded["protected"])
			} else {
				assert.Equal(t, before.Eligible, after.Eligible)
				assert.Equal(t, before.Excluded, after.Excluded)
				assert.Equal(t, before.Candidates, after.Candidates)
				previewID = after.ID
			}
			confirmed := do(http.MethodPost, endpoint+"confirm", `{"preview_id":"`+previewID+`","user_ids":["`+f.targetID+`"]}`)
			require.Equal(t, http.StatusOK, confirmed.Code, confirmed.Body.String())
			assert.Contains(t, confirmed.Body.String(), `"outcome":"skipped"`)
			assert.NotContains(t, confirmed.Body.String(), "voice")
			var remains bool
			require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id=$1 AND user_id=$2)`, f.serverID, f.targetID).Scan(&remains))
			assert.True(t, remains)
		})
	}
}
