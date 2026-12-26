package voice_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerEnforcementWritesAudit(t *testing.T) {
	cases := []struct {
		name     string
		method   string
		suffix   string
		action   string
		seedMute bool
		seedDeaf bool
	}{
		{"mute", http.MethodPost, "/mute", "member_server_muted", false, false},
		{"unmute", http.MethodDelete, "/mute", "member_server_unmuted", true, false},
		{"deafen", http.MethodPost, "/deafen", "member_server_deafened", false, false},
		{"undeafen", http.MethodDelete, "/deafen", "member_server_undeafened", true, true},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/success", func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			owner := ts.CreateTestUser(t, "venfown")
			target := ts.CreateTestUser(t, "venftgt")
			serverID := ts.CreateTestServer(t, owner.ID, "Voice Enforce Audit")
			ts.AddMemberToServer(t, serverID, target.ID, "member")
			if tc.seedMute || tc.seedDeaf {
				_, err := ts.DB.Exec(
					`UPDATE server_members SET server_muted = $1, server_deafened = $2 WHERE server_id = $3 AND user_id = $4`,
					tc.seedMute, tc.seedDeaf, serverID, target.ID,
				)
				require.NoError(t, err)
			}

			path := "/api/v1/servers/" + serverID + "/voice/" + target.ID + tc.suffix
			w := ts.DoRequest(tc.method, path, nil, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			var audits int
			require.NoError(t, ts.DB.QueryRow(
				`SELECT COUNT(*) FROM audit_log WHERE server_id = $1 AND action = $2 AND target_id = $3`,
				serverID, tc.action, target.ID,
			).Scan(&audits))
			assert.Equal(t, 1, audits)
		})

		t.Run(tc.name+"/audit_failure_rolls_back", func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			owner := ts.CreateTestUser(t, "venffown")
			target := ts.CreateTestUser(t, "venfftgt")
			serverID := ts.CreateTestServer(t, owner.ID, "Voice Enforce Fail")
			ts.AddMemberToServer(t, serverID, target.ID, "member")
			if tc.seedMute || tc.seedDeaf {
				_, err := ts.DB.Exec(
					`UPDATE server_members SET server_muted = $1, server_deafened = $2 WHERE server_id = $3 AND user_id = $4`,
					tc.seedMute, tc.seedDeaf, serverID, target.ID,
				)
				require.NoError(t, err)
			}
			testhelpers.FailAuditInserts(t, testdb.AdminDB(t), tc.action)

			path := "/api/v1/servers/" + serverID + "/voice/" + target.ID + tc.suffix
			w := ts.DoRequest(tc.method, path, nil, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

			var muted, deafened bool
			require.NoError(t, ts.DB.QueryRow(
				`SELECT server_muted, server_deafened FROM server_members WHERE server_id = $1 AND user_id = $2`,
				serverID, target.ID,
			).Scan(&muted, &deafened))
			assert.Equal(t, tc.seedMute, muted)
			assert.Equal(t, tc.seedDeaf, deafened)

			var outbox int
			require.NoError(t, ts.DB.QueryRow(
				`SELECT COUNT(*) FROM voice_command_outbox WHERE server_id = $1 AND user_id = $2`,
				serverID, target.ID,
			).Scan(&outbox))
			assert.Zero(t, outbox)
		})
	}
}
