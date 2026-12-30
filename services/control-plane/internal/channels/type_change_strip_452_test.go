package channels_test

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Catalog literals from the #452 and any-rank specs (D-M11, D-M12), pinned
// here by value so a type-change assertion never derives its expectation from
// the code under test.
const (
	typeChangeCText         = int64(0x4D40FC08)  // C_text
	typeChangeCVoice        = int64(0xE5D7FFA08) // C_voice, with the any-rank bits 33-35
	typeChangeC             = int64(0xE5D7FFE08) // C = C_text | C_voice
	typeChangeTextOnly      = int64(0x400)       // bit 10, View Text Channels
	typeChangeVoiceOnly     = int64(0xE103F0200) // C_voice &^ C_text
	typeChangeAdministrator = int64(4611686018427387904)
)

// insertTypeChangeOverride inserts an ordinary row through the constraints and
// returns its id.
func insertTypeChangeOverride(t *testing.T, ts *testhelpers.TestServer, channelID, targetType, targetID string, allow, deny int64) string {
	t.Helper()
	id := uuid.NewString()
	_, err := ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES ($1, $2, $3, $4, $5, $6)`, id, channelID, targetType, targetID, allow, deny)
	require.NoError(t, err)
	return id
}

// insertTypeChangeLegacyOverride seeds a bit-62 row through
// testhelpers.CreateLegacyChannelOverride and returns its id.
func insertTypeChangeLegacyOverride(t *testing.T, ts *testhelpers.TestServer, channelID, targetType, targetID string, allow, deny int64) string {
	t.Helper()
	ts.CreateLegacyChannelOverride(t, channelID, targetType, targetID, allow, deny)
	var id string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`,
		channelID, targetType, targetID).Scan(&id))
	return id
}

func everyoneRoleID(t *testing.T, ts *testhelpers.TestServer, serverID string) string {
	t.Helper()
	var id string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID,
	).Scan(&id))
	return id
}

// The literals the tests below assert against agree with the Go consts.
func TestTypeChangeCatalogLiterals(t *testing.T) {
	assert.Equal(t, typeChangeCText, int64(rbac.TextChannelOverridablePermissions))
	assert.Equal(t, typeChangeCVoice, int64(rbac.VoiceChannelOverridablePermissions))
	assert.Equal(t, typeChangeC, int64(rbac.ChannelOverridablePermissions))
	assert.Equal(t, typeChangeTextOnly, typeChangeC&^typeChangeCVoice)
	assert.Equal(t, typeChangeVoiceOnly, typeChangeC&^typeChangeCText)
	assert.Equal(t, typeChangeAdministrator, int64(rbac.PermAdministrator))
}

// --- Synced in-place type change (fix round 4) ---
//
// A synced channel follows its category for its current type: its rows are
// always category & C_type. On a type change that stays in the category, a
// strip of the old masked copy can never produce the category's bits for the
// new type, so the channel must be re-copied. These tests seed the category
// and materialize the child through the production copy, so the fixture holds
// only rows that copy can produce.

type syncedCategoryRow struct {
	targetType, targetID string
	allow, deny          int64
}

// newSyncedChild creates a category holding rows, a synced child of childType
// in it, and the child's rows through rbac.ReplaceCategoryOverridesForChannelsTx.
func newSyncedChild(t *testing.T, childType string, rows func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow) (ts *testhelpers.TestServer, owner testhelpers.TestUser, serverID, groupID, channelID string) {
	t.Helper()
	ts, owner, serverID, channelID = setupWithChannel(t)
	groupID = uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'synced-category', 0)`, groupID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE channels SET type = $1, group_id = $2, sync_permissions = TRUE WHERE id = $3`, childType, groupID, channelID)
	require.NoError(t, err)
	for _, r := range rows(ts, serverID) {
		_, err = ts.DB.Exec(`
			INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
			VALUES (gen_random_uuid(), $1, $2, $3, $4, $5)`, groupID, r.targetType, r.targetID, r.allow, r.deny)
		require.NoError(t, err)
	}
	tx, err := ts.DB.Begin()
	require.NoError(t, err)
	require.NoError(t, rbac.ReplaceCategoryOverridesForChannelsTx(context.Background(), tx, groupID, []string{channelID}, rbac.PermAdministrator))
	require.NoError(t, tx.Commit())
	return ts, owner, serverID, groupID, channelID
}

func requireStillSynced(t *testing.T, ts *testhelpers.TestServer, channelID, newType, groupID string) {
	t.Helper()
	require.Equal(t, 1, rowCount(t, ts,
		`SELECT COUNT(*) FROM channels WHERE id = $1 AND type = $2 AND group_id = $3 AND sync_permissions`,
		channelID, newType, groupID), "the channel stays synced in its category")
}
