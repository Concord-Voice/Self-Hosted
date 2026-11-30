//go:build integration

package rbac_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
)

// lccCaptureBound is the row budget the fenced writers pass to
// CaptureChannelKeyCandidatesTx (maxChannelAuthorityChannels in
// authority_tx.go).
const lccCaptureBound = 500

// lccLastUserID sorts after every random user ID, so it is the last row of
// the chat's key index as well as the last row inserted.
const lccLastUserID = "ffffffff-ffff-4fff-bfff-ffffffffffff"

// #467 §6.10, D12. The upgrade narrows a linked chat's audience to its voice
// channel's, and no writer runs for that, so a member who was handed the chat
// key before the upgrade and cannot see the voice channel keeps it until the
// cleanup runner's linked-chat step purges it. One pass purges it with a
// system revocation, and a member who sees the voice channel keeps theirs.
func TestLinkedChatCleanup_PurgesPreUpgradeChatKey(t *testing.T) {
	f := newCleanupFixture(t)
	voiceID := f.ts.CreateVoiceChannel(t, f.serverID, "lcc-voice")
	chatID := lcInsertChat(t, f.ts, f.serverID, voiceID)
	hidden := f.ts.CreateTestUser(t, "lcchidden")
	f.ts.AddMemberToServer(t, f.serverID, hidden.ID, roleMember)
	f.ts.CreateChannelOverride(t, voiceID, "user", hidden.ID, 0, int64(rbac.PermViewVoiceChannels))
	// Both keys predate the upgrade: before #467 the chat ignored the voice deny.
	f.holdKey(t, chatID, hidden.ID)
	f.holdKey(t, chatID, f.member.ID)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	viewers, err := r.resolver.FilterVisibleUserIDsForChannelFresh(context.Background(), f.serverID, chatID,
		[]string{hidden.ID, f.member.ID})
	require.NoError(t, err)
	require.Equal(t, []string{f.member.ID}, viewers, "PRECONDITION: only the member sees the chat")

	outcome := r.runPass(t)
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"], "linked_chats_found")
	assert.EqualValues(t, 1, outcome["linked_chats_cleaned"], "linked_chats_cleaned")
	assert.EqualValues(t, 0, outcome["linked_chats_failed"], "linked_chats_failed")

	assert.Equal(t, []string{f.member.ID}, keyHolders(t, f.ts.DB, chatID),
		"the hidden member's chat key is purged and the member keeps theirs")
	assert.Equal(t, []revocationRecord{{revokedEpoch: 1, successorEpoch: 2, reason: "permission_revocation"}},
		revocations(t, f.ts.DB, chatID), "one system revocation (revoked_by NULL) on the chat")
	assert.Empty(t, revocations(t, f.ts.DB, voiceID), "the voice channel is not rotated")
	assert.Empty(t, r.failureClasses(t))

	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"],
		"the next pass finds nothing in either step, so the runner completes")
}

// The fenced writers capture at most lccCaptureBound key rows per call, which
// is safe for them because they rotate unconditionally. The linked-chat step
// rolls back when it finds no denied holder, so it must read every holder: a
// hidden member past the bound would otherwise keep a key to the current
// epoch, and every pass would find the chat again and never complete. Here the
// hidden member's row comes after more than lccCaptureBound visible members'
// rows in both insert order and index order.
func TestLinkedChatCleanup_PurgesHolderPastCaptureBound(t *testing.T) {
	f := newCleanupFixture(t)
	voiceID := f.ts.CreateVoiceChannel(t, f.serverID, "lcc-bound-voice")
	chatID := lcInsertChat(t, f.ts, f.serverID, voiceID)
	visible := make([]string, lccCaptureBound+10)
	for i := range visible {
		visible[i] = uuid.NewString()
	}
	lccAddKeyHolders(t, f, chatID, visible, "lccvisible")
	lccAddKeyHolders(t, f, chatID, []string{lccLastUserID}, "lcchidden")
	f.ts.CreateChannelOverride(t, voiceID, "user", lccLastUserID, 0, int64(rbac.PermViewVoiceChannels))

	tx, err := f.ts.DB.Begin()
	require.NoError(t, err)
	captured, captureErr := rbac.CaptureChannelKeyCandidatesTx(context.Background(), tx, []string{chatID}, lccCaptureBound)
	require.NoError(t, tx.Rollback())
	require.NoError(t, captureErr)
	require.Len(t, captured[chatID], lccCaptureBound)
	require.NotContains(t, captured[chatID], lccLastUserID,
		"PRECONDITION: the fenced writers' bounded capture misses the hidden member")

	r := newCleanupRunner(t, f.ts, f.ts.DB)
	started := time.Now()
	outcome := r.runPass(t)
	t.Logf("one pass over %d chat key holders took %s", len(visible)+1, time.Since(started))
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"], "linked_chats_found")
	assert.EqualValues(t, 1, outcome["linked_chats_cleaned"], "linked_chats_cleaned")
	assert.EqualValues(t, 0, outcome["linked_chats_failed"], "linked_chats_failed")

	holders := keyHolders(t, f.ts.DB, chatID)
	assert.NotContains(t, holders, lccLastUserID, "the hidden member's chat key is purged")
	assert.Len(t, holders, len(visible), "every visible member keeps theirs")
	assert.Equal(t, []revocationRecord{{revokedEpoch: 1, successorEpoch: 2, reason: "permission_revocation"}},
		revocations(t, f.ts.DB, chatID), "one system revocation on the chat")
	assert.Empty(t, r.failureClasses(t))

	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"],
		"the next pass finds nothing in either step, so the runner completes")
}

// lccAddKeyHolders creates one user per ID, makes each a member holding @all,
// and gives each a chat key, inserted in the order given. It uses one
// statement per table, since CreateTestUser per user would take minutes.
func lccAddKeyHolders(t *testing.T, f *cleanupFixture, chatID string, userIDs []string, prefix string) {
	t.Helper()
	names := make([]string, len(userIDs))
	for i := range userIDs {
		names[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	tx, err := f.ts.DB.Begin()
	require.NoError(t, err)
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO users (id, email, username, password_hash)
			SELECT v.id, v.name || '@example.test', v.name, 'test-hash'
			FROM unnest($1::uuid[], $2::text[]) AS v(id, name)`, []any{pq.Array(userIDs), pq.Array(names)}},
		{`INSERT INTO server_members (server_id, user_id, role)
			SELECT $1, v.id, 'member' FROM unnest($2::uuid[]) AS v(id)`, []any{f.serverID, pq.Array(userIDs)}},
		{`INSERT INTO member_roles (server_id, user_id, role_id)
			SELECT $1, v.id, r.id FROM unnest($2::uuid[]) AS v(id)
			JOIN roles r ON r.server_id = $1 AND r.is_default`, []any{f.serverID, pq.Array(userIDs)}},
		{`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version)
			SELECT $1, v.id, 'a2V5', 1 FROM unnest($2::uuid[]) WITH ORDINALITY AS v(id, n)
			ORDER BY v.n`, []any{chatID, pq.Array(userIDs)}},
	} {
		if _, err := tx.Exec(stmt.query, stmt.args...); err != nil {
			require.NoError(t, tx.Rollback())
			require.NoError(t, err)
		}
	}
	require.NoError(t, tx.Commit())
}
