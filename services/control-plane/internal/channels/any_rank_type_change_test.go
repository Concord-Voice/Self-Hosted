//go:build integration

package channels_test

// Task 1.7: regression locks. Every channel type change stays
// refused (SH #460) and keeps the any-rank rows; synced moves, bulk reorders
// and group deletes stay exempt from the any-rank verdict and never ask for an
// MFA code. Moves never turn sync_permissions on.

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

const (
	arTCBodyTypeRefused = `{"error":"Channel type cannot be changed"}`
	// S bit 33 (Mute any rank) alone, and with the Mute base bit 18.
	arTCFlagMute    int64 = 8589934592
	arTCFlagAndBase int64 = 8590196736
)

type arTCFixture struct {
	ts         *testhelpers.TestServer
	owner, mgr testhelpers.TestUser
	serverID   string
	roleR      string
	mgrToken   string
	ownerToken string
}

// newARTCFixture builds a server with an owner, a Manage Channels (not admin)
// member and a target role R. The manager also holds the category's copied
// voice bits so these tests isolate the any-rank Administrator exemption and
// per-type mask copy under synced-copy conferral checks. With enforcing set,
// the server requires MFA and mgr is enrolled, so any code prompt would show
// as a 403.
func newARTCFixture(t *testing.T, enforcing bool) arTCFixture {
	t.Helper()
	ts := setupTS(t)
	s := uuid.NewString()[:8]
	f := arTCFixture{ts: ts}
	f.owner = ts.CreateTestUser(t, "atco"+s)
	f.mgr = ts.CreateTestUser(t, "atcm"+s)
	f.serverID = ts.CreateTestServer(t, f.owner.ID, "Any rank type change")
	ts.AddMemberToServer(t, f.serverID, f.mgr.ID, roleMember)
	mgrRole := ts.CreateTestRole(t, f.serverID, "atc manager", 10, int64(rbac.PermManageChannels)|arTCFlagAndBase)
	ts.AssignRoleToUser(t, f.serverID, f.mgr.ID, mgrRole)
	f.roleR = ts.CreateTestRole(t, f.serverID, "atc target", 5, 0)
	f.mgrToken, f.ownerToken = f.mgr.AccessToken, f.owner.AccessToken
	if enforcing {
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
		enrollChanGateWebAuthn(t, ts.DB, f.mgr.ID)
		// An unenrolled owner is refused with the enrollment prompt (RS4), so
		// enroll the owner too: the type-change 400 must be what it sees.
		enrollChanGateWebAuthn(t, ts.DB, f.owner.ID)
	}
	return f
}

func (f arTCFixture) category(t *testing.T, name string) string {
	t.Helper()
	// Direct SQL: on an enforcing server the unenrolled owner cannot create a
	// category over HTTP, and the category is not what these tests exercise.
	var id string
	require.NoError(t, f.ts.DB.QueryRow(`INSERT INTO channel_groups (server_id, name) VALUES ($1, $2) RETURNING id`,
		f.serverID, name).Scan(&id))
	return id
}

// voice makes a voice channel in group (or none) with the given sync flag.
func (f arTCFixture) voice(t *testing.T, groupID string, synced bool) string {
	t.Helper()
	id := f.ts.CreateVoiceChannel(t, f.serverID, "atc-"+uuid.NewString()[:8])
	if groupID != "" {
		assignChannelToCategory(t, f.ts, id, groupID, synced)
	}
	return id
}

func (f arTCFixture) categoryRow(t *testing.T, groupID string, allow, deny, inactive int64) {
	t.Helper()
	_, err := f.ts.DB.Exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES (gen_random_uuid(), $1, 'role', $2, $3, $4, $5)`, groupID, f.roleR, allow, deny, inactive)
	require.NoError(t, err)
}

func (f arTCFixture) channelRow(t *testing.T, channelID string, allow, deny, inactive int64) {
	t.Helper()
	_, err := f.ts.DB.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES (gen_random_uuid(), $1, 'role', $2, $3, $4, $5)`, channelID, f.roleR, allow, deny, inactive)
	require.NoError(t, err)
}

// rows reads every override row of a channel as "allow/deny/inactive", sorted.
func (f arTCFixture) rows(t *testing.T, channelID string) string {
	t.Helper()
	var s string
	require.NoError(t, f.ts.DB.QueryRow(`SELECT COALESCE(string_agg(allow || '/' || deny || '/' || inactive_any_rank, ',' ORDER BY allow, deny, inactive_any_rank), '')
		FROM channel_permission_overrides WHERE channel_id = $1`, channelID).Scan(&s))
	return s
}

// categoryRows reads every override row of a category as "allow/deny/inactive", sorted.
func (f arTCFixture) categoryRows(t *testing.T, groupID string) string {
	t.Helper()
	var s string
	require.NoError(t, f.ts.DB.QueryRow(`SELECT COALESCE(string_agg(allow || '/' || deny || '/' || inactive_any_rank, ',' ORDER BY allow, deny, inactive_any_rank), '')
		FROM category_permission_overrides WHERE category_id = $1`, groupID).Scan(&s))
	return s
}

func (f arTCFixture) state(t *testing.T, channelID string) (typ string, synced bool, group string) {
	t.Helper()
	require.NoError(t, f.ts.DB.QueryRow(`SELECT type, sync_permissions, COALESCE(group_id::text, '') FROM channels WHERE id = $1`, channelID).Scan(&typ, &synced, &group))
	return typ, synced, group
}

func (f arTCFixture) patch(channelID, token string, body map[string]any) (int, string) {
	w := f.ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, body, testhelpers.AuthHeaders(token))
	return w.Code, w.Body.String()
}

func rowsString(allow, deny, inactive int64) string {
	return fmt.Sprintf("%d/%d/%d", allow, deny, inactive)
}

func TestTypeChange_RefusedKeepsAnyRankRows(t *testing.T) {
	for _, enforcing := range []bool{false, true} {
		t.Run(fmt.Sprintf("enforcing=%v", enforcing), func(t *testing.T) {
			f := newARTCFixture(t, enforcing)

			// (a) unsynced voice channel, own row live 0, inactive flag.
			unsynced := f.voice(t, "", false)
			f.channelRow(t, unsynced, 0, 0, arTCFlagMute)
			// (b) synced voice child holding the copy of the category row.
			cat := f.category(t, "atc-cat")
			f.categoryRow(t, cat, arTCFlagAndBase, 0, 0)
			synced := f.voice(t, cat, true)
			f.channelRow(t, synced, arTCFlagAndBase, 0, 0)

			cases := []struct {
				name      string
				channelID string
				wantRows  string
				wantSync  bool
				wantGroup string
				// wantCat is the category row the child's copy comes from;
				// "" for the unsynced channel, which has none.
				wantCat string
			}{
				{"unsynced", unsynced, rowsString(0, 0, arTCFlagMute), false, "", ""},
				{"synced child", synced, rowsString(arTCFlagAndBase, 0, 0), true, cat, rowsString(arTCFlagAndBase, 0, 0)},
			}
			for _, tc := range cases {
				for _, newType := range []string{"text", "bulletin"} {
					for _, actor := range []struct{ name, token string }{{"mgr", f.mgrToken}, {"owner", f.ownerToken}} {
						t.Run(tc.name+"/"+newType+"/"+actor.name, func(t *testing.T) {
							code, body := f.patch(tc.channelID, actor.token, map[string]any{"name": "atc-renamed", "type": newType})
							require.Equal(t, http.StatusBadRequest, code, body)
							assert.Equal(t, arTCBodyTypeRefused, body)
							typ, sync, group := f.state(t, tc.channelID)
							assert.Equal(t, "voice", typ)
							assert.Equal(t, tc.wantSync, sync)
							assert.Equal(t, tc.wantGroup, group)
							assert.Equal(t, tc.wantRows, f.rows(t, tc.channelID))
							if tc.wantCat != "" {
								assert.Equal(t, tc.wantCat, f.categoryRows(t, cat), "the category row the copy comes from is unchanged")
							}
						})
					}
				}
			}

			// (c) a move of the synced child with a type change in the same request.
			t.Run("move with type text", func(t *testing.T) {
				other := f.category(t, "atc-other")
				f.categoryRow(t, other, int64(rbac.PermViewVoiceChannels), 0, 0)
				for _, actor := range []string{f.mgrToken, f.ownerToken} {
					code, body := f.patch(synced, actor, map[string]any{"name": "atc-moved", "type": "text", "group_id": other})
					require.Equal(t, http.StatusBadRequest, code, body)
					assert.Equal(t, arTCBodyTypeRefused, body)
					typ, sync, group := f.state(t, synced)
					assert.Equal(t, "voice", typ)
					assert.True(t, sync)
					assert.Equal(t, cat, group, "the child stays in its category")
					assert.Equal(t, rowsString(arTCFlagAndBase, 0, 0), f.rows(t, synced))
					assert.Equal(t, rowsString(arTCFlagAndBase, 0, 0), f.categoryRows(t, cat), "the source category row is unchanged")
					assert.Equal(t, rowsString(int64(rbac.PermViewVoiceChannels), 0, 0), f.categoryRows(t, other), "the destination category row is unchanged")
				}
			})
		})
	}
}

func TestAnyRankExempt_SyncedMovesReordersAndGroupDelete(t *testing.T) {
	for _, enforcing := range []bool{false, true} {
		t.Run(fmt.Sprintf("enforcing=%v", enforcing), func(t *testing.T) {
			f := newARTCFixture(t, enforcing)
			srcCat := f.category(t, "atc-src")
			dstCat := f.category(t, "atc-dst")
			f.categoryRow(t, dstCat, arTCFlagAndBase, 0, 0)

			t.Run("patch move into category", func(t *testing.T) {
				ch := f.voice(t, srcCat, true)
				code, body := f.patch(ch, f.mgrToken, map[string]any{"name": "atc-moved", "type": "voice", "group_id": dstCat})
				require.Equal(t, http.StatusOK, code, body)
				typ, sync, group := f.state(t, ch)
				assert.Equal(t, "voice", typ)
				assert.True(t, sync)
				assert.Equal(t, dstCat, group)
				assert.Equal(t, rowsString(arTCFlagAndBase, 0, 0), f.rows(t, ch), "the child holds the copy")
			})
			t.Run("patch move to no category", func(t *testing.T) {
				ch := f.voice(t, dstCat, true)
				f.channelRow(t, ch, arTCFlagAndBase, 0, 0)
				code, body := f.patch(ch, f.mgrToken, map[string]any{"name": "atc-moved", "type": "voice", "group_id": ""})
				require.Equal(t, http.StatusOK, code, body)
				_, sync, group := f.state(t, ch)
				assert.False(t, sync)
				assert.Empty(t, group)
				assert.Empty(t, f.rows(t, ch), "the copied rows are gone")
			})
			t.Run("reorder into category", func(t *testing.T) {
				ch := f.voice(t, srcCat, true)
				w := f.ts.DoRequest(http.MethodPut, reorderPath(f.serverID), map[string]any{"channels": []map[string]any{
					{"channel_id": ch, "group_id": dstCat, "position": 0}}}, testhelpers.AuthHeaders(f.mgrToken))
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				_, sync, group := f.state(t, ch)
				assert.True(t, sync)
				assert.Equal(t, dstCat, group)
				assert.Equal(t, rowsString(arTCFlagAndBase, 0, 0), f.rows(t, ch), "the child holds the copy")
			})
			t.Run("reorder to no category", func(t *testing.T) {
				ch := f.voice(t, dstCat, true)
				f.channelRow(t, ch, arTCFlagAndBase, 0, 0)
				w := f.ts.DoRequest(http.MethodPut, reorderPath(f.serverID), map[string]any{"channels": []map[string]any{
					{"channel_id": ch, "group_id": nil, "position": 0}}}, testhelpers.AuthHeaders(f.mgrToken))
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				_, sync, group := f.state(t, ch)
				assert.False(t, sync)
				assert.Empty(t, group)
				assert.Empty(t, f.rows(t, ch))
			})
			t.Run("group delete", func(t *testing.T) {
				cat := f.category(t, "atc-del")
				f.categoryRow(t, cat, arTCFlagAndBase, 0, 0)
				ch := f.voice(t, cat, true)
				f.channelRow(t, ch, arTCFlagAndBase, 0, 0)
				w := f.ts.DoRequest(http.MethodDelete, groupPath(f.serverID, cat), nil, testhelpers.AuthHeaders(f.mgrToken))
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				_, sync, group := f.state(t, ch)
				assert.False(t, sync)
				assert.Empty(t, group)
				assert.Empty(t, f.rows(t, ch))
				assert.Zero(t, rowCount(t, f.ts, `SELECT COUNT(*) FROM channel_groups WHERE id = $1`, cat))
			})
		})
	}
}

func TestAnyRankExempt_UnsyncedMoveKeepsRowsAndSyncOff(t *testing.T) {
	f := newARTCFixture(t, true)
	cat := f.category(t, "atc-unsynced-dst")
	f.categoryRow(t, cat, int64(rbac.PermViewVoiceChannels), 0, 0)
	ch := f.voice(t, "", false)
	f.channelRow(t, ch, arTCFlagAndBase, 0, 0)

	code, body := f.patch(ch, f.mgrToken, map[string]any{"name": "atc-unsynced-moved", "type": "voice", "group_id": cat})
	require.Equal(t, http.StatusOK, code, body)
	typ, sync, group := f.state(t, ch)
	assert.Equal(t, "voice", typ)
	assert.False(t, sync, "no move turns sync_permissions on")
	assert.Equal(t, cat, group)
	assert.Equal(t, rowsString(arTCFlagAndBase, 0, 0), f.rows(t, ch), "the own row is kept")
}

// Exemption (D-P27): deleting a voice channel whose override rows carry S is
// not an any-rank write. The Manage Channels holder (neither Owner nor
// Administrator) deletes it: 200, the channel row and both S-bearing rows are
// gone, and no any_rank_requires_administrator 403 is answered. The server
// does not enforce MFA, so the #3454 gate asks for no code.
func TestAnyRankExempt_ChannelDeleteWithAnyRankRows(t *testing.T) {
	f := newARTCFixture(t, false)
	ch := f.voice(t, "", false)
	f.channelRow(t, ch, arTCFlagAndBase, 0, 0) // live 18|33
	other := f.ts.CreateTestRole(t, f.serverID, "atc delete other", 4, 0)
	_, err := f.ts.DB.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES (gen_random_uuid(), $1, 'role', $2, 0, 0, $3)`, ch, other, arTCFlagMute) // live 0, inactive 33
	require.NoError(t, err)
	require.Equal(t, rowsString(0, 0, arTCFlagMute)+","+rowsString(arTCFlagAndBase, 0, 0), f.rows(t, ch),
		"setup: both S-bearing rows are stored")

	w := f.ts.DoRequest(http.MethodDelete, pathChannelsPrefix+ch, nil, testhelpers.AuthHeaders(f.mgrToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, `{"message":"Channel deleted successfully"}`, w.Body.String())
	assert.Zero(t, rowCount(t, f.ts, `SELECT COUNT(*) FROM channels WHERE id = $1`, ch), "the channel row is gone")
	assert.Zero(t, rowCount(t, f.ts, `SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, ch),
		"the override rows are gone with the channel")
}

// D-P30, LF: a synced move or reorder into a category copies the category's
// rows through the same per-type mask as the category upsert. The category
// holds four rows: live 18|33, and one inactive flag each for 33, 34 and 35.
// A voice child receives every row as stored, the inactive column included; a
// text child loses 18 and 33 from allow and every bit from inactive_any_rank.
// The Manage Channels holder is not an Administrator, so a 200 also shows the
// copy took no verdict. Kills: the copy dropping the inactive column (move or
// reorder entry point); a text-child mask that spares 34 or 35 or leaves 18
// or 33 in allow.
func TestAnyRankCopy_SyncedMoveAndReorderCarryPerTypeMask(t *testing.T) {
	const (
		bit34 int64 = 1 << 34
		bit35 int64 = 1 << 35
	)
	f := newARTCFixture(t, false)
	srcCat := f.category(t, "atc-mask-src")
	dstCat := f.category(t, "atc-mask-dst")
	f.categoryRow(t, dstCat, arTCFlagAndBase, 0, 0)
	for i, inactive := range []int64{arTCFlagMute, bit34, bit35} {
		role := f.ts.CreateTestRole(t, f.serverID, fmt.Sprintf("atc mask %d", i), 4-i, 0)
		_, err := f.ts.DB.Exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny, inactive_any_rank)
			VALUES (gen_random_uuid(), $1, 'role', $2, 0, 0, $3)`, dstCat, role, inactive)
		require.NoError(t, err)
	}
	wantVoice := rowsString(0, 0, arTCFlagMute) + "," + rowsString(0, 0, bit34) + "," + rowsString(0, 0, bit35) + "," +
		rowsString(arTCFlagAndBase, 0, 0)
	wantText := rowsString(0, 0, 0) + "," + rowsString(0, 0, 0) + "," + rowsString(0, 0, 0) + "," + rowsString(0, 0, 0)
	require.Equal(t, wantVoice, f.categoryRows(t, dstCat), "setup: the destination category holds the four rows")

	for _, child := range []struct {
		kind string
		make func() string
		want string
	}{
		{"voice", func() string { return f.voice(t, srcCat, true) }, wantVoice},
		{"text", func() string {
			id := f.ts.CreateTestChannel(t, f.serverID, "atc-mask-"+uuid.NewString()[:8])
			assignChannelToCategory(t, f.ts, id, srcCat, true)
			return id
		}, wantText},
	} {
		t.Run(child.kind+" child moved by PATCH", func(t *testing.T) {
			ch := child.make()
			code, body := f.patch(ch, f.mgrToken, map[string]any{"name": "atc-mask-moved", "type": child.kind, "group_id": dstCat})
			require.Equal(t, http.StatusOK, code, body)
			_, sync, group := f.state(t, ch)
			require.True(t, sync)
			require.Equal(t, dstCat, group)
			assert.Equal(t, child.want, f.rows(t, ch))
		})
		t.Run(child.kind+" child reordered", func(t *testing.T) {
			ch := child.make()
			w := f.ts.DoRequest(http.MethodPut, reorderPath(f.serverID), map[string]any{"channels": []map[string]any{
				{"channel_id": ch, "group_id": dstCat, "position": 0}}}, testhelpers.AuthHeaders(f.mgrToken))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			_, sync, group := f.state(t, ch)
			require.True(t, sync)
			require.Equal(t, dstCat, group)
			assert.Equal(t, child.want, f.rows(t, ch))
		})
	}
	assert.Equal(t, wantVoice, f.categoryRows(t, dstCat), "the category rows are unchanged by the copies")
}
