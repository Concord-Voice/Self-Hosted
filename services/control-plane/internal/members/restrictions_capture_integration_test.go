package members_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExitCapturesLiveRestrictions(t *testing.T) {
	exits := []string{"self_leave", "kick", "ban"}
	restrictions := []string{"timeout_live", "muted", "deafened_and_muted"}

	for _, exit := range exits {
		for _, restriction := range restrictions {
			t.Run(exit+"/"+restriction, func(t *testing.T) {
				ts := setupTS(t)
				owner := ts.CreateTestUser(t, "capowner")
				member := ts.CreateTestUser(t, "capmember")
				serverID := ts.CreateTestServer(t, owner.ID, "Capture Server")
				ts.AddMemberToServer(t, serverID, member.ID, "member")

				future := time.Now().UTC().Add(time.Hour)
				switch restriction {
				case "timeout_live":
					_, err := ts.DB.Exec(`UPDATE server_members SET timed_out_until = $1 WHERE server_id = $2 AND user_id = $3`, future, serverID, member.ID)
					require.NoError(t, err)
				case "muted":
					_, err := ts.DB.Exec(`UPDATE server_members SET server_muted = true WHERE server_id = $1 AND user_id = $2`, serverID, member.ID)
					require.NoError(t, err)
				case "deafened_and_muted":
					_, err := ts.DB.Exec(`UPDATE server_members SET server_muted = true, server_deafened = true WHERE server_id = $1 AND user_id = $2`, serverID, member.ID)
					require.NoError(t, err)
				}

				var wCode int
				switch exit {
				case "self_leave":
					wCode = ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(member.AccessToken)).Code
				case "kick":
					wCode = ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(owner.AccessToken)).Code
				case "ban":
					wCode = ts.DoRequest(http.MethodPost, banPath(serverID, member.ID), nil, testhelpers.AuthHeaders(owner.AccessToken)).Code
				}
				require.Equal(t, http.StatusOK, wCode)

				var gotUntil *time.Time
				var gotMuted, gotDeafened bool
				require.NoError(t, ts.DB.QueryRow(
					`SELECT timed_out_until, server_muted, server_deafened FROM server_member_restrictions WHERE server_id = $1 AND user_id = $2`,
					serverID, member.ID,
				).Scan(&gotUntil, &gotMuted, &gotDeafened))
				switch restriction {
				case "timeout_live":
					require.NotNil(t, gotUntil)
					assert.False(t, gotMuted)
					assert.False(t, gotDeafened)
				case "muted":
					assert.Nil(t, gotUntil)
					assert.True(t, gotMuted)
					assert.False(t, gotDeafened)
				case "deafened_and_muted":
					assert.Nil(t, gotUntil)
					assert.True(t, gotMuted)
					assert.True(t, gotDeafened)
				}
			})
		}
	}
}

func TestExitDeafenedWithoutMuteStillLeaves(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "deafonlyowner")
	member := ts.CreateTestUser(t, "deafonlymember")
	serverID := ts.CreateTestServer(t, owner.ID, "Deaf Only")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	_, err := ts.DB.Exec(`UPDATE server_members SET server_muted = false, server_deafened = true WHERE server_id = $1 AND user_id = $2`, serverID, member.ID)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var gotMuted, gotDeafened bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT server_muted, server_deafened FROM server_member_restrictions WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	).Scan(&gotMuted, &gotDeafened))
	assert.True(t, gotMuted)
	assert.True(t, gotDeafened)
}

func TestExitWithExpiredTimeoutWritesNoTombstone(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "expowner")
	member := ts.CreateTestUser(t, "expmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Expired Timeout")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	_, err := ts.DB.Exec(`UPDATE server_members SET timed_out_until = NOW() - INTERVAL '1 minute' WHERE server_id = $1 AND user_id = $2`, serverID, member.ID)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code)

	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_member_restrictions WHERE server_id = $1 AND user_id = $2`, serverID, member.ID).Scan(&count))
	assert.Zero(t, count)
}

func TestBanOfNonMemberKeepsTombstone(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "keepowner")
	departed := ts.CreateTestUser(t, "keepdeparted")
	serverID := ts.CreateTestServer(t, owner.ID, "Keep Tombstone")

	_, err := ts.DB.Exec(`INSERT INTO server_member_restrictions (server_id, user_id, server_muted, server_deafened) VALUES ($1, $2, true, true)`, serverID, departed.ID)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodPost, banPath(serverID, departed.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var gotMuted, gotDeafened bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT server_muted, server_deafened FROM server_member_restrictions WHERE server_id = $1 AND user_id = $2`,
		serverID, departed.ID,
	).Scan(&gotMuted, &gotDeafened))
	assert.True(t, gotMuted)
	assert.True(t, gotDeafened)
}

func TestRemovalAuditFailureRollsBack(t *testing.T) {
	cases := []struct {
		name   string
		action string
		method string
		path   func(s, u string) string
		actor  func(owner, target *testhelpers.TestUser) *testhelpers.TestUser
	}{
		{"kick", "member_removed", http.MethodDelete, memberPath, func(o, _ *testhelpers.TestUser) *testhelpers.TestUser { return o }},
		{"self_leave", "member_left", http.MethodDelete, memberPath, func(_, m *testhelpers.TestUser) *testhelpers.TestUser { return m }},
		{"ban", "member_banned", http.MethodPost, banPath, func(o, _ *testhelpers.TestUser) *testhelpers.TestUser { return o }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := setupTS(t)
			owner := ts.CreateTestUser(t, "rmaudowner")
			member := ts.CreateTestUser(t, "rmaudmember")
			serverID := ts.CreateTestServer(t, owner.ID, "Remove Audit Fail")
			ts.AddMemberToServer(t, serverID, member.ID, "member")
			_, err := ts.DB.Exec(`UPDATE server_members SET server_muted = true WHERE server_id = $1 AND user_id = $2`, serverID, member.ID)
			require.NoError(t, err)
			testhelpers.FailAuditInserts(t, ownerPool(t), tc.action)

			actor := tc.actor(&owner, &member)
			w := ts.DoRequest(tc.method, tc.path(serverID, member.ID), nil, testhelpers.AuthHeaders(actor.AccessToken))
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

			var members, restrictions, bans int
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, member.ID).Scan(&members))
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_member_restrictions WHERE server_id = $1 AND user_id = $2`, serverID, member.ID).Scan(&restrictions))
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_bans WHERE server_id = $1 AND user_id = $2`, serverID, member.ID).Scan(&bans))
			assert.Equal(t, 1, members)
			assert.Zero(t, restrictions)
			assert.Zero(t, bans)
		})
	}
}

func TestBanReasonRejected(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "banrsnowner")
	member := ts.CreateTestUser(t, "banrsnmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Ban Reason")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	body := map[string]string{"reason": "bad\x00reason"}
	w := ts.DoRequest(http.MethodPost, banPath(serverID, member.ID), body, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// Unauthorized caller with the same invalid reason still receives 403.
	wUnauth := ts.DoRequest(http.MethodPost, banPath(serverID, owner.ID), body, testhelpers.AuthHeaders(member.AccessToken))
	assert.Equal(t, http.StatusForbidden, wUnauth.Code, wUnauth.Body.String())
}
