//go:build integration

package dm_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A group admin can neither clear nor set a hard mute or hard deafen on
// themselves. A hard sanction is one the user cannot undo, and an admin can
// hold one: another admin set it, or succession promoted a sanctioned member.

func dmHardPath(convID, userID, action string) string {
	return pathDMConversationsPrefix + convID + pathVoiceSlash + userID + action
}

func requireSelfTargetRefused(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Cannot target yourself")
}

// Succession promotes the longest-standing member when the creator leaves. A
// hard-muted member promoted that way must not lift their own mute.
func TestDMHardEnforcementSuccessorCannotClearOwnMute(t *testing.T) {
	ts := setupTS(t)
	creator := ts.CreateTestUser(t, "hsscreator")
	muted := ts.CreateTestUser(t, "hssmuted")
	other := ts.CreateTestUser(t, "hssother")
	convID := createTestGroup(t, ts, creator, muted, other)

	requireDMSanctionWrite(t, ts.DoRequest(http.MethodPost, dmHardPath(convID, muted.ID, pathMute), nil,
		testhelpers.AuthHeaders(creator.AccessToken)))
	_, err := ts.DB.Exec(`UPDATE dm_participants SET joined_at = joined_at - interval '1 day'
		WHERE conversation_id = $1 AND user_id = $2`, convID, muted.ID)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodDelete, pathDMConversationsPrefix+convID+pathMembersSlash+creator.ID, nil,
		testhelpers.AuthHeaders(creator.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var createdBy, role string
	require.NoError(t, ts.DB.QueryRow(`SELECT dc.created_by, dp.role FROM dm_conversations dc
		JOIN dm_participants dp ON dp.conversation_id = dc.id AND dp.user_id = $2
		WHERE dc.id = $1`, convID, muted.ID).Scan(&createdBy, &role))
	require.Equal(t, muted.ID, createdBy, "precondition: succession promoted the muted member")
	require.Equal(t, "admin", role)

	requireSelfTargetRefused(t, ts.DoRequest(http.MethodDelete, dmHardPath(convID, muted.ID, pathMute), nil,
		testhelpers.AuthHeaders(muted.AccessToken)))
	gotMuted, gotDeafened := liveDMSanction(t, ts, convID, muted.ID)
	assert.True(t, gotMuted, "the promoted member must stay hard-muted")
	assert.False(t, gotDeafened)
}

// Admins sanctioned by another admin cannot clear their own mute or deafen,
// and no admin can set one on themselves. Another admin can still clear both.
// A member who is not an admin and targets themselves still gets 403, because
// the admin check runs before the self check.
func TestDMHardEnforcementAdminCannotTargetSelf(t *testing.T) {
	ts := setupTS(t)
	creator := ts.CreateTestUser(t, "hsacreator")
	mutedAdmin := ts.CreateTestUser(t, "hsamuted")
	deafenedAdmin := ts.CreateTestUser(t, "hsadeafened")
	member := ts.CreateTestUser(t, "hsamember")
	convID := createTestGroup(t, ts, creator, mutedAdmin, deafenedAdmin, member)
	creatorAuth := testhelpers.AuthHeaders(creator.AccessToken)
	for _, u := range []testhelpers.TestUser{mutedAdmin, deafenedAdmin} {
		w := ts.DoRequest(http.MethodPatch, pathDMConversationsPrefix+convID+pathMembersSlash+u.ID,
			map[string]interface{}{"role": "admin"}, creatorAuth)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	requireDMSanctionWrite(t, ts.DoRequest(http.MethodPost, dmHardPath(convID, mutedAdmin.ID, pathMute), nil, creatorAuth))
	requireDMSanctionWrite(t, ts.DoRequest(http.MethodPost, dmHardPath(convID, deafenedAdmin.ID, pathDeafen), nil, creatorAuth))

	requireSelfTargetRefused(t, ts.DoRequest(http.MethodDelete, dmHardPath(convID, mutedAdmin.ID, pathMute), nil,
		testhelpers.AuthHeaders(mutedAdmin.AccessToken)))
	requireSelfTargetRefused(t, ts.DoRequest(http.MethodDelete, dmHardPath(convID, deafenedAdmin.ID, pathDeafen), nil,
		testhelpers.AuthHeaders(deafenedAdmin.AccessToken)))
	gotMuted, gotDeafened := liveDMSanction(t, ts, convID, mutedAdmin.ID)
	assert.Equal(t, [2]bool{true, false}, [2]bool{gotMuted, gotDeafened}, "the muted admin must stay hard-muted")
	gotMuted, gotDeafened = liveDMSanction(t, ts, convID, deafenedAdmin.ID)
	assert.Equal(t, [2]bool{true, true}, [2]bool{gotMuted, gotDeafened}, "the deafened admin must stay hard-deafened")

	requireSelfTargetRefused(t, ts.DoRequest(http.MethodPost, dmHardPath(convID, creator.ID, pathMute), nil, creatorAuth))
	requireSelfTargetRefused(t, ts.DoRequest(http.MethodPost, dmHardPath(convID, creator.ID, pathDeafen), nil, creatorAuth))
	gotMuted, gotDeafened = liveDMSanction(t, ts, convID, creator.ID)
	assert.Equal(t, [2]bool{false, false}, [2]bool{gotMuted, gotDeafened}, "a refused self-sanction changes nothing")

	memberAuth := testhelpers.AuthHeaders(member.AccessToken)
	for _, tc := range []struct{ method, action, msg string }{
		{http.MethodPost, pathMute, "Only group admins can server-mute"},
		{http.MethodDelete, pathMute, "Only group admins can remove server-mute"},
		{http.MethodPost, pathDeafen, "Only group admins can server-deafen"},
		{http.MethodDelete, pathDeafen, "Only group admins can remove server-deafen"},
	} {
		w := ts.DoRequest(tc.method, dmHardPath(convID, member.ID, tc.action), nil, memberAuth)
		require.Equal(t, http.StatusForbidden, w.Code, "%s %s: %s", tc.method, tc.action, w.Body.String())
		assert.Contains(t, w.Body.String(), tc.msg)
	}
	gotMuted, gotDeafened = liveDMSanction(t, ts, convID, member.ID)
	assert.Equal(t, [2]bool{false, false}, [2]bool{gotMuted, gotDeafened}, "a non-admin self-target changes nothing")

	requireDMSanctionWrite(t, ts.DoRequest(http.MethodDelete, dmHardPath(convID, mutedAdmin.ID, pathMute), nil, creatorAuth))
	requireDMSanctionWrite(t, ts.DoRequest(http.MethodDelete, dmHardPath(convID, deafenedAdmin.ID, pathDeafen), nil, creatorAuth))
	gotMuted, gotDeafened = liveDMSanction(t, ts, convID, mutedAdmin.ID)
	assert.Equal(t, [2]bool{false, false}, [2]bool{gotMuted, gotDeafened}, "another admin can clear the mute")
	gotMuted, gotDeafened = liveDMSanction(t, ts, convID, deafenedAdmin.ID)
	assert.Equal(t, [2]bool{false, false}, [2]bool{gotMuted, gotDeafened}, "another admin can clear the deafen")
}
