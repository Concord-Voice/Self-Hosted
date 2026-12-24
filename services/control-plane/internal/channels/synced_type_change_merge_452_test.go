package channels_test

// #452 Phase 4 M4: every writer in this package that deletes a channel's rows
// audits the bit-62 rows it deleted, with the acting user and its cause.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// administratorAuditRow is one channel_override_administrator_revoked row.
type administratorAuditRow struct {
	actor    string
	metadata map[string]any
}

func administratorAuditRows(t *testing.T, ts *testhelpers.TestServer, serverID string) []administratorAuditRow {
	t.Helper()
	rows, err := ts.DB.Query(`
		SELECT COALESCE(actor_id::text, 'NULL'), metadata FROM audit_log
		WHERE server_id = $1 AND action = 'channel_override_administrator_revoked'
		ORDER BY metadata->>'override_id'`, serverID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []administratorAuditRow
	for rows.Next() {
		var r administratorAuditRow
		var raw []byte
		require.NoError(t, rows.Scan(&r.actor, &raw))
		require.NoError(t, json.Unmarshal(raw, &r.metadata))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

// --- Phase 4 M4: the delete-all writers in this package audit the bit-62
// rows they delete, with the acting user and their cause.

// syncedChildWithDeleteWriterRows is a synced text child holding one bit-62
// row (a role nobody holds, allow 62|Send) and one ordinary row (a member,
// deny Send), and a second category to move it to.
func syncedChildWithDeleteWriterRows(t *testing.T) (ts *testhelpers.TestServer, owner testhelpers.TestUser, serverID, groupID, otherGroupID, channelID, roleID, legacyRow string) {
	t.Helper()
	ts, owner, serverID, groupID, channelID = newSyncedChild(t, "text", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		return []syncedCategoryRow{{"role", everyoneRoleID(t, ts, serverID), 0, int64(rbac.PermMentionEveryone)}}
	})
	roleID = ts.CreateTestRole(t, serverID, "legacy-delete-writer", 1, 0)
	legacyRow = insertTypeChangeLegacyOverride(t, ts, channelID, "role", roleID, typeChangeAdministrator|int64(rbac.PermSendMessages), 0)
	member := ts.CreateTestUser(t, "delete-writer-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	insertTypeChangeOverride(t, ts, channelID, "user", member.ID, 0, int64(rbac.PermSendMessages))
	otherGroupID = uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'other-category', 1)`, otherGroupID, serverID)
	require.NoError(t, err)
	return ts, owner, serverID, groupID, otherGroupID, channelID, roleID, legacyRow
}

// requireOneDeletedAdministratorAudit asserts exactly one audit row, for the
// planted bit-62 row, naming the acting user and cause.
func requireOneDeletedAdministratorAudit(t *testing.T, ts *testhelpers.TestServer, serverID, ownerID, cause, roleID, legacyRow string) {
	t.Helper()
	assert.Zero(t, rowCount(t, ts, `SELECT COUNT(*) FROM channel_permission_overrides WHERE id = $1`, legacyRow), "the bit-62 row is deleted")
	audit := administratorAuditRows(t, ts, serverID)
	require.Len(t, audit, 1, "one audit row, for the bit-62 override only")
	assert.Equal(t, ownerID, audit[0].actor)
	assert.Equal(t, map[string]any{
		"override_id":      legacyRow,
		"target_type":      "role",
		"target_id":        roleID,
		"allow_before":     strconv.FormatInt(typeChangeAdministrator|int64(rbac.PermSendMessages), 10),
		"deny_before":      "0",
		"allow":            "0",
		"deny":             "0",
		"channel_deleted":  false,
		"override_deleted": true,
		"cause":            cause,
	}, audit[0].metadata)
}

func TestSyncedChannelMove_AuditsDeletedAdministratorRows(t *testing.T) {
	ts, owner, serverID, _, otherGroupID, channelID, roleID, legacyRow := syncedChildWithDeleteWriterRows(t)

	w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
		"name": "moved-synced", "type": "text", "group_id": otherGroupID,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	requireStillSynced(t, ts, channelID, "text", otherGroupID)
	requireOneDeletedAdministratorAudit(t, ts, serverID, owner.ID, "synced_channel_move", roleID, legacyRow)
}

func TestReorderSyncedChannel_AuditsDeletedAdministratorRows(t *testing.T) {
	ts, owner, serverID, _, otherGroupID, channelID, roleID, legacyRow := syncedChildWithDeleteWriterRows(t)

	w := ts.DoRequest(http.MethodPut, "/api/v1/servers/"+serverID+"/channels/reorder", map[string]interface{}{
		"channels": []map[string]interface{}{{"channel_id": channelID, "group_id": otherGroupID, "position": 0}},
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	requireStillSynced(t, ts, channelID, "text", otherGroupID)
	requireOneDeletedAdministratorAudit(t, ts, serverID, owner.ID, "channel_reorder", roleID, legacyRow)
}

func TestDeleteChannelGroup_AuditsDeletedAdministratorRows(t *testing.T) {
	ts, owner, serverID, groupID, _, channelID, roleID, legacyRow := syncedChildWithDeleteWriterRows(t)

	w := ts.DoRequest(http.MethodDelete, "/api/v1/servers/"+serverID+"/channel-groups/"+groupID, nil,
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM channels WHERE id = $1 AND group_id IS NULL`, channelID),
		"the channel survives the group delete")
	requireOneDeletedAdministratorAudit(t, ts, serverID, owner.ID, "channel_group_delete", roleID, legacyRow)
}
