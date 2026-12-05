//go:build integration

package members_test

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000213 keeps a server mute or deafen across a gap in membership.
// These tests drive the real kick, leave, ban, unban, invite-join and
// direct-add routes, then read the live server_members row after the member
// comes back. Without the 000213 triggers the new row has both flags false.

func voiceSanctionPath(serverID, userID, action string) string {
	return fmt.Sprintf("/api/v1/servers/%s/voice/%s/%s", serverID, userID, action)
}

func requireSanctionWrite(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.True(t, w.Code >= 200 && w.Code < 300, "status %d: %s", w.Code, w.Body.String())
}

// liveSanction reads the flags on the live membership row. The row must exist.
func liveSanction(t *testing.T, ts *testhelpers.TestServer, serverID, userID string) (muted, deafened bool) {
	t.Helper()
	require.NoError(t, ts.DB.QueryRow(
		`SELECT server_muted, server_deafened FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, userID).Scan(&muted, &deafened))
	return muted, deafened
}

// keptSanction reads the row 000213 keeps while the user is not a member.
func keptSanction(t *testing.T, ts *testhelpers.TestServer, serverID, userID string) (muted, deafened, found bool) {
	t.Helper()
	err := ts.DB.QueryRow(
		`SELECT server_muted, server_deafened FROM departed_server_member_sanctions WHERE server_id = $1 AND user_id = $2`,
		serverID, userID).Scan(&muted, &deafened)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, false
	}
	require.NoError(t, err)
	return muted, deafened, true
}

func requireNotMember(t *testing.T, ts *testhelpers.TestServer, serverID, userID string) {
	t.Helper()
	var n int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, userID).Scan(&n))
	require.Zero(t, n, "the membership row must be gone")
}

func joinServerByInvite(t *testing.T, ts *testhelpers.TestServer, serverID string, owner, joiner testhelpers.TestUser) {
	t.Helper()
	w := ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/invites",
		map[string]interface{}{"max_uses": 0}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var body struct {
		Invite struct {
			Code string `json:"code"`
		} `json:"invite"`
	}
	testhelpers.ParseJSON(t, w, &body)
	require.NotEmpty(t, body.Invite.Code)

	w = ts.DoRequest(http.MethodPost, "/api/v1/invites/join",
		map[string]interface{}{"code": body.Invite.Code}, testhelpers.AuthHeaders(joiner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// A muted member who is kicked and joins again by invite is still muted.
func TestMigration000213_KickedMutedMemberRejoinsByInviteMuted(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "rsKickOwner")
	member := ts.CreateTestUser(t, "rsKickMember")
	serverID := ts.CreateTestServer(t, owner.ID, "RetainKick")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	requireSanctionWrite(t, ts.DoRequest(http.MethodPost, voiceSanctionPath(serverID, member.ID, "mute"), nil,
		testhelpers.AuthHeaders(owner.AccessToken)))

	w := ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	requireNotMember(t, ts, serverID, member.ID)
	keptMuted, keptDeafened, found := keptSanction(t, ts, serverID, member.ID)
	require.True(t, found, "the kick must keep the mute")
	assert.True(t, keptMuted)
	assert.False(t, keptDeafened)

	joinServerByInvite(t, ts, serverID, owner, member)

	muted, deafened := liveSanction(t, ts, serverID, member.ID)
	assert.True(t, muted, "the rejoined member must still be server-muted")
	assert.False(t, deafened, "a mute must not become a deafen")
	_, _, found = keptSanction(t, ts, serverID, member.ID)
	assert.False(t, found, "the rejoin must consume the kept row")
}

// A deafened member who leaves and is added back directly is still deafened.
func TestMigration000213_SelfLeaveThenDirectAddRestoresDeafen(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "rsLeaveOwner")
	member := ts.CreateTestUser(t, "rsLeaveMember")
	serverID := ts.CreateTestServer(t, owner.ID, "RetainLeave")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	requireSanctionWrite(t, ts.DoRequest(http.MethodPost, voiceSanctionPath(serverID, member.ID, "deafen"), nil,
		testhelpers.AuthHeaders(owner.AccessToken)))

	w := ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	requireNotMember(t, ts, serverID, member.ID)
	keptMuted, keptDeafened, found := keptSanction(t, ts, serverID, member.ID)
	require.True(t, found, "the self-leave must keep the deafen")
	assert.True(t, keptMuted)
	assert.True(t, keptDeafened)

	w = ts.DoRequest(http.MethodPost, membersPath(serverID),
		map[string]string{"user_id": member.ID}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	muted, deafened := liveSanction(t, ts, serverID, member.ID)
	assert.True(t, muted, "a deafen implies a mute after the direct add")
	assert.True(t, deafened, "the directly added member must still be server-deafened")
	_, _, found = keptSanction(t, ts, serverID, member.ID)
	assert.False(t, found, "the direct add must consume the kept row")
}

// Ban, a second ban of the departed user, unban and invite join: the mute
// survives. An unflagged member goes through the same steps with no kept row.
func TestMigration000213_BanUnbanRejoinRestores(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "rsBanOwner")
	muted := ts.CreateTestUser(t, "rsBanMuted")
	control := ts.CreateTestUser(t, "rsBanControl")
	serverID := ts.CreateTestServer(t, owner.ID, "RetainBan")
	ts.AddMemberToServer(t, serverID, muted.ID, "member")
	ts.AddMemberToServer(t, serverID, control.ID, "member")
	auth := testhelpers.AuthHeaders(owner.AccessToken)

	requireSanctionWrite(t, ts.DoRequest(http.MethodPost, voiceSanctionPath(serverID, muted.ID, "mute"), nil, auth))

	for _, target := range []testhelpers.TestUser{muted, control} {
		w := ts.DoRequest(http.MethodPost, banPath(serverID, target.ID),
			map[string]interface{}{"reason": "retained sanction test"}, auth)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		requireNotMember(t, ts, serverID, target.ID)
	}
	keptMuted, _, found := keptSanction(t, ts, serverID, muted.ID)
	require.True(t, found, "the ban must keep the mute")
	require.True(t, keptMuted)
	_, _, found = keptSanction(t, ts, serverID, control.ID)
	require.False(t, found, "an unflagged member leaves no kept row")

	// A ban of a user who is no longer a member deletes no membership row.
	w := ts.DoRequest(http.MethodPost, banPath(serverID, muted.ID),
		map[string]interface{}{"reason": "ban again"}, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	keptMuted, _, found = keptSanction(t, ts, serverID, muted.ID)
	require.True(t, found, "a second ban must leave the kept row alone")
	require.True(t, keptMuted)

	for _, target := range []testhelpers.TestUser{muted, control} {
		w = ts.DoRequest(http.MethodDelete, banPath(serverID, target.ID), nil, auth)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	_, _, found = keptSanction(t, ts, serverID, muted.ID)
	require.True(t, found, "an unban must leave the kept row alone")

	joinServerByInvite(t, ts, serverID, owner, muted)
	joinServerByInvite(t, ts, serverID, owner, control)

	gotMuted, gotDeafened := liveSanction(t, ts, serverID, muted.ID)
	assert.True(t, gotMuted, "the unbanned member must still be server-muted")
	assert.False(t, gotDeafened)
	gotMuted, gotDeafened = liveSanction(t, ts, serverID, control.ID)
	assert.False(t, gotMuted, "an unflagged member must come back unmuted")
	assert.False(t, gotDeafened)
	_, _, found = keptSanction(t, ts, serverID, muted.ID)
	assert.False(t, found, "the rejoin must consume the kept row")
}

// A moderator who unmutes a rejoined member makes that final: the next leave
// and rejoin bring back no mute.
func TestMigration000213_ModeratorClearIsFinal(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "rsClearOwner")
	member := ts.CreateTestUser(t, "rsClearMember")
	serverID := ts.CreateTestServer(t, owner.ID, "RetainClear")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	auth := testhelpers.AuthHeaders(owner.AccessToken)

	requireSanctionWrite(t, ts.DoRequest(http.MethodPost, voiceSanctionPath(serverID, member.ID, "mute"), nil, auth))
	w := ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	joinServerByInvite(t, ts, serverID, owner, member)
	muted, _ := liveSanction(t, ts, serverID, member.ID)
	require.True(t, muted, "the first rejoin must restore the mute")

	w = ts.DoRequest(http.MethodDelete, voiceSanctionPath(serverID, member.ID, "mute"), nil, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	muted, _ = liveSanction(t, ts, serverID, member.ID)
	require.False(t, muted)

	w = ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_, _, found := keptSanction(t, ts, serverID, member.ID)
	require.False(t, found, "an unmuted member leaves no kept row")
	joinServerByInvite(t, ts, serverID, owner, member)

	muted, deafened := liveSanction(t, ts, serverID, member.ID)
	assert.False(t, muted, "the moderator's unmute must survive the next leave and rejoin")
	assert.False(t, deafened)
	var kept int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1`, serverID).Scan(&kept))
	assert.Zero(t, kept)
}

// liveTimeout reads timed_out_until on the live membership row. The row must exist.
func liveTimeout(t *testing.T, ts *testhelpers.TestServer, serverID, userID string) sql.NullTime {
	t.Helper()
	var until sql.NullTime
	require.NoError(t, ts.DB.QueryRow(
		`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, userID).Scan(&until))
	return until
}

// keptTimeout reads timed_out_until on the row 000213 keeps. The row must exist.
func keptTimeout(t *testing.T, ts *testhelpers.TestServer, serverID, userID string) sql.NullTime {
	t.Helper()
	var until sql.NullTime
	require.NoError(t, ts.DB.QueryRow(
		`SELECT timed_out_until FROM departed_server_member_sanctions WHERE server_id = $1 AND user_id = $2`,
		serverID, userID).Scan(&until))
	return until
}

func requireSameTimeout(t *testing.T, want, got sql.NullTime, msg string) {
	t.Helper()
	require.True(t, want.Valid, "precondition: a timeout to compare against")
	require.True(t, got.Valid, msg)
	require.True(t, want.Time.Equal(got.Time), "%s: want %s, got %s", msg, want.Time, got.Time)
}

// Leaving is no way out of a timeout. A timed-out member who leaves, and a
// timed-out and muted member who is kicked, both join again by invite still
// timed out until the original time, and the kicked member is still muted.
func TestMigration000213_TimedOutMemberStaysTimedOutAfterRejoin(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "rsTimeoutOwner")
	leaver := ts.CreateTestUser(t, "rsTimeoutLeaver")
	kicked := ts.CreateTestUser(t, "rsTimeoutKicked")
	serverID := ts.CreateTestServer(t, owner.ID, "RetainTimeout")
	ts.AddMemberToServer(t, serverID, leaver.ID, "member")
	ts.AddMemberToServer(t, serverID, kicked.ID, "member")
	auth := testhelpers.AuthHeaders(owner.AccessToken)

	for _, target := range []testhelpers.TestUser{leaver, kicked} {
		w := ts.DoRequest(http.MethodPost, timeoutPath(serverID, target.ID),
			map[string]interface{}{"duration_seconds": 604800, "reason": "retained timeout test"}, auth)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	requireSanctionWrite(t, ts.DoRequest(http.MethodPost, voiceSanctionPath(serverID, kicked.ID, "mute"), nil, auth))
	leaverUntil := liveTimeout(t, ts, serverID, leaver.ID)
	kickedUntil := liveTimeout(t, ts, serverID, kicked.ID)

	// A timeout does not stop a member from leaving.
	w := ts.DoRequest(http.MethodDelete, memberPath(serverID, leaver.ID), nil, testhelpers.AuthHeaders(leaver.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = ts.DoRequest(http.MethodDelete, memberPath(serverID, kicked.ID), nil, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	requireNotMember(t, ts, serverID, leaver.ID)
	requireNotMember(t, ts, serverID, kicked.ID)
	keptMuted, keptDeafened, found := keptSanction(t, ts, serverID, leaver.ID)
	require.True(t, found, "the self-leave must keep the timeout")
	assert.Equal(t, [2]bool{false, false}, [2]bool{keptMuted, keptDeafened})
	requireSameTimeout(t, leaverUntil, keptTimeout(t, ts, serverID, leaver.ID), "the kept timeout")
	keptMuted, _, found = keptSanction(t, ts, serverID, kicked.ID)
	require.True(t, found, "the kick must keep the timeout and the mute")
	assert.True(t, keptMuted)
	requireSameTimeout(t, kickedUntil, keptTimeout(t, ts, serverID, kicked.ID), "the kept timeout")

	joinServerByInvite(t, ts, serverID, owner, leaver)
	joinServerByInvite(t, ts, serverID, owner, kicked)

	requireSameTimeout(t, leaverUntil, liveTimeout(t, ts, serverID, leaver.ID),
		"the member who left must still be timed out until the original time")
	muted, deafened := liveSanction(t, ts, serverID, leaver.ID)
	assert.Equal(t, [2]bool{false, false}, [2]bool{muted, deafened}, "a timeout must not become a mute")
	requireSameTimeout(t, kickedUntil, liveTimeout(t, ts, serverID, kicked.ID),
		"the kicked member must still be timed out until the original time")
	muted, deafened = liveSanction(t, ts, serverID, kicked.ID)
	assert.Equal(t, [2]bool{true, false}, [2]bool{muted, deafened}, "the mute comes back with the timeout")
	var kept int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1`, serverID).Scan(&kept))
	assert.Zero(t, kept, "each rejoin must consume its kept row")
}
