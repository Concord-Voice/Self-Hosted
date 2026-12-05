//go:build integration

package rbac_test

// Security#71 D-P31 (Review Focus 3): every response and event that carries a
// role's permissions or an override's allow carries the merged value,
// live | inactive_any_rank, as a decimal string. Computed permissions carry
// live bits only. TestWireMerge_CensusCoversEveryEmitter (package rbac) names
// the subtests below by their emitter; a new emitter fails there until it is
// merged and covered here.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// The wire values: Move any rank set with Move Members off (inactive), the
// live Move pair, and Mute any rank set with Mute Members off (inactive).
const (
	wmInactiveMove = "34359738368"
	wmLiveMove     = "34360786944"
	wmInactiveMute = "8589934592"
)

type wmRole struct {
	ID          string `json:"id"`
	Permissions string `json:"permissions"`
}

type wmOverride struct {
	TargetID string `json:"target_id"`
	Allow    string `json:"allow"`
}

func wmDecode(t *testing.T, w *httptest.ResponseRecorder, status int, into any) {
	t.Helper()
	require.Equal(t, status, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), into), w.Body.String())
}

func wmListedRoles(t *testing.T, ts *testhelpers.TestServer, serverID, token string) map[string]string {
	t.Helper()
	var body struct {
		Roles []wmRole `json:"roles"`
	}
	wmDecode(t, ts.DoRequest(http.MethodGet, rolesPath(serverID), nil, testhelpers.AuthHeaders(token)), http.StatusOK, &body)
	byID := make(map[string]string, len(body.Roles))
	for _, r := range body.Roles {
		byID[r.ID] = r.Permissions
	}
	return byID
}

func wmListedOverrides(t *testing.T, ts *testhelpers.TestServer, path, token string) map[string]string {
	t.Helper()
	var body struct {
		Overrides []wmOverride `json:"overrides"`
	}
	wmDecode(t, ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(token)), http.StatusOK, &body)
	byTarget := make(map[string]string, len(body.Overrides))
	for _, o := range body.Overrides {
		byTarget[o.TargetID] = o.Allow
	}
	return byTarget
}

func wmReturnedRole(t *testing.T, w *httptest.ResponseRecorder, status int) wmRole {
	t.Helper()
	var body struct {
		Role wmRole `json:"role"`
	}
	wmDecode(t, w, status, &body)
	return body.Role
}

func wmReturnedAllow(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Override wmOverride `json:"override"`
	}
	wmDecode(t, w, http.StatusOK, &body)
	return body.Override.Allow
}

// wmEventRolePermissions is data.role.permissions of a role event.
func wmEventRolePermissions(t *testing.T, data map[string]any) string {
	t.Helper()
	role, ok := data["role"].(map[string]any)
	require.True(t, ok, "data.role is an object: %v", data)
	perms, ok := role["permissions"].(string)
	require.True(t, ok, "data.role.permissions is a decimal string: %v", role)
	return perms
}

// wmDialServer connects as u, subscribes to serverID and returns once the
// subscription is in place: the hub handles one client's frames in order, so
// the answer to the malformed subscribe that follows is the barrier.
func wmDialServer(t *testing.T, ts *testhelpers.TestServer, u testhelpers.TestUser, serverID string) *cleanupFrames {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+u.AccessToken)
	client, resp, err := websocket.DefaultDialer.Dial("ws"+wsServer.URL[len("http"):]+"/api/v1/ws", headers)
	require.NoError(t, err)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.SetReadDeadline(time.Now().Add(cleanupFrameWait)))
	for _, id := range []string{serverID, "not-a-uuid"} {
		require.NoError(t, client.WriteJSON(map[string]any{"type": "subscribe_server", "data": map[string]any{"server_id": id}}))
	}
	for {
		var frame map[string]any
		require.NoError(t, client.ReadJSON(&frame), "the subscribe barrier must answer")
		if frame["type"] == "error" {
			break
		}
	}
	require.NoError(t, client.SetReadDeadline(time.Time{}))
	frames := &cleanupFrames{frames: make(chan string, 256)}
	go func() {
		for {
			_, raw, err := client.ReadMessage()
			if err != nil {
				close(frames.frames)
				return
			}
			select {
			case frames.frames <- string(raw):
			default:
			}
		}
	}()
	return frames
}

// One subtest per emitter. The rows hold the flag in inactive_any_rank, so a
// payload read from permissions or allow alone carries "0". Kills: a list
// SELECT without the merge; a create, update or upsert body or a role event
// that drops it.
func TestWireMerge_EveryRoleAndOverridePayload(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	owner := f.owner.AccessToken

	inactiveRole := f.role(t, 0, arBit35)
	liveRole := f.role(t, arMovePair, 0)
	channelTarget := f.role(t, 0, 0)
	arSeedChannelRow(t, ts, f.voiceID, "role", channelTarget, 0, arBit33)
	categoryID, _ := f.category(t, false)
	categoryTarget := f.role(t, 0, 0)
	orSeed(t, ts, ogCategoryParent, categoryID, categoryTarget, 0, 0, arBit33)

	frames := wmDialServer(t, ts, f.owner, f.serverID)

	t.Run("GET /servers/{id}/roles", func(t *testing.T) {
		listed := wmListedRoles(t, ts, f.serverID, owner)
		assert.Equal(t, wmInactiveMove, listed[inactiveRole], "an inactive flag")
		assert.Equal(t, wmLiveMove, listed[liveRole], "a live flag")
	})

	t.Run("POST /servers/{id}/roles", func(t *testing.T) {
		w, _ := f.postRole(owner, arBit35)
		assert.Equal(t, wmInactiveMove, wmReturnedRole(t, w, http.StatusCreated).Permissions)
	})

	t.Run("role_created", func(t *testing.T) {
		assert.Equal(t, wmInactiveMove, wmEventRolePermissions(t, frames.next(t, "role_created")))
	})

	// A name-only update: the returned role is the stored row's merge.
	t.Run("PATCH /servers/{id}/roles/{role_id}", func(t *testing.T) {
		w := ts.DoRequest(http.MethodPatch, rolePath(f.serverID, inactiveRole), map[string]any{"name": "wm-" + arTag()},
			testhelpers.AuthHeaders(owner))
		role := wmReturnedRole(t, w, http.StatusOK)
		assert.Equal(t, inactiveRole, role.ID)
		assert.Equal(t, wmInactiveMove, role.Permissions)
	})

	t.Run("role_updated", func(t *testing.T) {
		data := frames.next(t, "role_updated")
		assert.Equal(t, inactiveRole, data["role_id"])
		assert.Equal(t, wmInactiveMove, wmEventRolePermissions(t, data))
	})

	t.Run("GET /channels/{id}/overrides", func(t *testing.T) {
		assert.Equal(t, wmInactiveMute, wmListedOverrides(t, ts, channelOverridesPath(f.voiceID), owner)[channelTarget])
	})

	t.Run("GET /categories/{id}/overrides", func(t *testing.T) {
		assert.Equal(t, wmInactiveMute, wmListedOverrides(t, ts, categoryOverridesPath(categoryID), owner)[categoryTarget])
	})

	t.Run("PUT /channels/{id}/overrides", func(t *testing.T) {
		target := f.role(t, 0, 0)
		w := arPut(ts, channelOverridesPath(f.voiceID), owner, "role", target, arBit33, 0)
		assert.Equal(t, wmInactiveMute, wmReturnedAllow(t, w))
		assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
	})

	t.Run("PUT /categories/{id}/overrides", func(t *testing.T) {
		target := f.role(t, 0, 0)
		w := arPut(ts, categoryOverridesPath(categoryID), owner, "role", target, arBit33, 0)
		assert.Equal(t, wmInactiveMute, wmReturnedAllow(t, w))
		assert.Equal(t, arRow{inactive: arBit33, ok: true}, arCategoryRow(t, ts, categoryID, "role", target))
	})
}

// An override list never answers 200 without one of its rows: since D-P31 a
// missing row also hides its stored flag from a client that re-saves the list.
// updated_at is nullable and scans into a string, so a NULL there is a row the
// scan cannot read; the list answers 500. Kills: a per-row scan error that
// skips the row.
func TestWireMerge_OverrideListUnreadableRowFails(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	categoryID, _ := f.category(t, false)

	for _, tc := range []struct {
		name     string
		parent   ogParent
		parentID string
		path     string
		nullOut  string
	}{
		{"channel list", ogChannelParent, f.voiceID, channelOverridesPath(f.voiceID),
			`UPDATE channel_permission_overrides SET updated_at = NULL WHERE id = $1`},
		{"category list", ogCategoryParent, categoryID, categoryOverridesPath(categoryID),
			`UPDATE category_permission_overrides SET updated_at = NULL WHERE id = $1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rowID := orSeed(t, ts, tc.parent, tc.parentID, f.role(t, 0, 0), 0, 0, arBit33)
			_, err := ts.DB.Exec(tc.nullOut, rowID)
			require.NoError(t, err)

			w := ts.DoRequest(http.MethodGet, tc.path, nil, testhelpers.AuthHeaders(f.owner.AccessToken))
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			assert.JSONEq(t, `{"error":"Failed to fetch overrides"}`, w.Body.String())
		})
	}
}

// The merge is a wire value only. A member whose only roles are @all and a
// role holding Move any rank inactive computes no bit of S, on the server and
// on a voice channel where an override holds Mute any rank inactive, while the
// role list shows the flag. Kills: a resolver read of inactive_any_rank.
func TestWireMerge_ComputedPermissionsStayLive(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	roleID := f.role(t, 0, arBit35)
	ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleID)
	arSeedChannelRow(t, ts, f.voiceID, "role", roleID, 0, arBit33)
	token := f.member.AccessToken

	computed := func(t *testing.T, path string) int64 {
		t.Helper()
		var body struct {
			Permissions string `json:"permissions"`
		}
		wmDecode(t, ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(token)), http.StatusOK, &body)
		perms, err := strconv.ParseInt(body.Permissions, 10, 64)
		require.NoError(t, err, body.Permissions)
		return perms
	}

	assert.Zero(t, computed(t, serverPermissionsPath(f.serverID))&arS, "server permissions")
	channelPerms := computed(t, channelPermissionsPath(f.voiceID))
	assert.NotZero(t, channelPerms&arBit16, "the member computes the voice channel at all")
	assert.Zero(t, channelPerms&arS, "voice channel permissions")
	assert.Equal(t, wmInactiveMove, wmListedRoles(t, ts, f.serverID, token)[roleID], "the role list")

	// ListServers computes each server's permissions in its own query.
	var list struct {
		Servers []struct {
			ID          string `json:"id"`
			Permissions string `json:"permissions"`
		} `json:"servers"`
	}
	wmDecode(t, ts.DoRequest(http.MethodGet, "/api/v1/servers", nil, testhelpers.AuthHeaders(token)), http.StatusOK, &list)
	listed := ""
	for _, s := range list.Servers {
		if s.ID == f.serverID {
			listed = s.Permissions
		}
	}
	perms, err := strconv.ParseInt(listed, 10, 64)
	require.NoError(t, err, "the server list carries the server: %q", listed)
	assert.Zero(t, perms&arS, "the server list")
}

// The two effective GETs compute values too, so they carry live bits only. A
// role storing Move any rank inactive, with a voice-channel row and a category
// row that each store Mute any rank inactive, reports no bit of S on either
// endpoint, for the role and for a member holding it, while both list GETs show
// the flags. The control moves every flag live beside its base bit, and both
// endpoints then report bits 33 and 35. Kills: an effective read of
// inactive_any_rank.
func TestWireMerge_EffectiveOverridesStayLive(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	roleID := f.role(t, 0, arBit35)
	ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleID)
	categoryID := createTestCategory(t, ts, f.serverID, "wm-eff-cat")
	arSeedChannelRow(t, ts, f.voiceID, "role", roleID, 0, arBit33)
	arSeedCategoryRow(t, ts, categoryID, "role", roleID, 0, arBit33)
	token := f.owner.AccessToken

	assert.Equal(t, wmInactiveMute, wmListedOverrides(t, ts, channelOverridesPath(f.voiceID), token)[roleID], "the channel list")
	assert.Equal(t, wmInactiveMute, wmListedOverrides(t, ts, categoryOverridesPath(categoryID), token)[roleID], "the category list")

	paths := map[string]string{"channel": channelEffectivePath(f.voiceID), "category": categoryEffectivePath(categoryID)}
	targets := [][2]string{{"role", roleID}, {"user", f.member.ID}}
	values := func(t *testing.T, path, targetType, targetID string) effectiveResult {
		t.Helper()
		return decodeEffective(t, ts.DoRequest(http.MethodGet, effectiveURL(path, targetType, targetID), nil, testhelpers.AuthHeaders(token)))
	}
	for name, path := range paths {
		for _, tgt := range targets {
			got := values(t, path, tgt[0], tgt[1])
			assert.Zero(t, int64(got.without|got.with)&arS, "%s %s", name, tgt[0])
		}
	}

	_, err := ts.DB.Exec(`UPDATE roles SET permissions = $2, inactive_any_rank = 0 WHERE id = $1`, roleID, arMovePair)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE channel_permission_overrides SET allow = $2, inactive_any_rank = 0
		WHERE target_type = 'role' AND target_id = $1`, roleID, arMutePair)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE category_permission_overrides SET allow = $2, inactive_any_rank = 0
		WHERE target_type = 'role' AND target_id = $1`, roleID, arMutePair)
	require.NoError(t, err)
	for name, path := range paths {
		for _, tgt := range targets {
			got := values(t, path, tgt[0], tgt[1])
			assert.Equal(t, arBit33|arBit35, int64(got.with)&(arBit33|arBit35), "CONTROL: %s %s reads the live flags", name, tgt[0])
		}
	}
}

// I13 at the channel-scope resolver entry points TestAnyRankInactive_NoCrossRowPairing
// does not call: an inactive flag never pairs with its base permission from
// another row. Each case then moves the flag into the live column of the same
// row, beside its base permission as the live CHECK requires, and every entry
// point reports it: the control that shows each one reads that row.
// Kills: a resolver read of inactive_any_rank at any of these entry points.
func TestWireMerge_ChannelEntryPointsNoCrossRowPairing(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	resolver := arResolver(ts)
	ctx := context.Background()

	entryPoints := func(t *testing.T, userID string) map[string]rbac.Permission {
		t.Helper()
		invalidatePermCache(t, ts, f.serverID, userID)
		got := map[string]rbac.Permission{}
		byChannel, err := resolver.ResolveEffectivePermissionsForChannelsFresh(ctx, f.serverID, userID, []string{f.voiceID})
		require.NoError(t, err)
		got["ResolveEffectivePermissionsForChannelsFresh"] = byChannel[f.voiceID]
		got["ResolveEffectivePermissionsUncached (channel)"], err = resolver.ResolveEffectivePermissionsUncached(ctx, f.serverID, userID, f.voiceID)
		require.NoError(t, err)
		got["RawChannelPermissions"], err = resolver.RawChannelPermissions(ctx, ts.DB, f.serverID, userID, f.voiceID)
		require.NoError(t, err)
		before, after, masked, err := resolver.ChannelPermissionsWithCandidate(ctx, ts.DB, f.serverID, userID, f.voiceID, nil)
		require.NoError(t, err)
		got["ChannelPermissionsWithCandidate beforeRaw"] = before
		got["ChannelPermissionsWithCandidate afterRaw"] = after
		got["ChannelPermissionsWithCandidate afterMasked"] = masked
		tx, err := ts.DB.BeginTx(ctx, nil)
		require.NoError(t, err)
		conferrable, err := resolver.ConferrableChannelPermissionsTx(ctx, tx, f.serverID, userID, []string{f.voiceID})
		require.NoError(t, tx.Rollback())
		require.NoError(t, err)
		got["ConferrableChannelPermissionsTx"] = conferrable[f.voiceID]
		require.Len(t, got, 7)
		return got
	}
	check := func(t *testing.T, userID string, has, lacks int64) {
		t.Helper()
		for name, v := range entryPoints(t, userID) {
			assert.Equal(t, rbac.Permission(has), v&rbac.Permission(has), "%s lacks %d", name, has)
			assert.Zero(t, v&rbac.Permission(lacks), "%s reports %d", name, lacks)
		}
	}
	control := func(t *testing.T, userID string, sub int64) {
		t.Helper()
		for name, v := range entryPoints(t, userID) {
			assert.Equal(t, rbac.Permission(sub), v&rbac.Permission(sub), "CONTROL: %s does not read the row", name)
		}
	}
	liveRole := func(t *testing.T, roleID string, live int64) {
		t.Helper()
		_, err := ts.DB.Exec(`UPDATE roles SET permissions = $2, inactive_any_rank = 0 WHERE id = $1`, roleID, live)
		require.NoError(t, err)
	}

	t.Run("role A live 20, role B inactive 35", func(t *testing.T) {
		m, _ := f.user(t, "wmx", 3, arBit20)
		roleB := f.roleAt(t, 4, 0, arBit35)
		ts.AssignRoleToUser(t, f.serverID, m.ID, roleB)
		check(t, m.ID, arBit20, arBit35)

		liveRole(t, roleB, arMovePair)
		control(t, m.ID, arBit35)
	})

	t.Run("user row inactive 33, a role granting 18", func(t *testing.T) {
		m, _ := f.user(t, "wmy", 2, arBit18)
		arSeedChannelRow(t, ts, f.voiceID, "user", m.ID, 0, arBit33)
		check(t, m.ID, arBit18, arBit33)

		_, err := ts.DB.Exec(`UPDATE channel_permission_overrides SET allow = $3, inactive_any_rank = 0
			WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, f.voiceID, m.ID, arMutePair)
		require.NoError(t, err)
		control(t, m.ID, arBit33)
	})

	t.Run("role inactive 33, a user row allowing 18", func(t *testing.T) {
		n, _ := f.user(t, "wmz", 0, 0)
		roleID := f.roleAt(t, 2, 0, arBit33)
		ts.AssignRoleToUser(t, f.serverID, n.ID, roleID)
		arSeedChannelRow(t, ts, f.voiceID, "user", n.ID, arBit18, 0)
		check(t, n.ID, arBit18, arBit33)

		liveRole(t, roleID, arMutePair)
		control(t, n.ID, arBit33)
	})
}

// LB: the non-admin Manage Roles holder's Move-off PATCH on a role storing
// 20|35 broadcasts role_updated carrying the merged value: the flag stays set.
// Kills: the live column broadcast.
func TestWireMerge_NonAdminMoveOffBroadcastsMergedRole(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	roleID := f.role(t, arMovePair, 0)
	frames := wmDialServer(t, ts, f.owner, f.serverID)

	w := f.patchRole(f.mgr.AccessToken, roleID, arBit35)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, roleID), "the live column holds 0")

	data := frames.next(t, "role_updated")
	assert.Equal(t, roleID, data["role_id"])
	assert.Equal(t, wmInactiveMove, wmEventRolePermissions(t, data))
}

// wmAuditMetadata is one metadata value of every audit row query matches,
// oldest first.
func wmAuditMetadata(t *testing.T, ts *testhelpers.TestServer, query, arg string) []string {
	t.Helper()
	rows, err := ts.DB.Query(query, arg)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var got []string
	for rows.Next() {
		var v string
		require.NoError(t, rows.Scan(&v))
		got = append(got, v)
	}
	require.NoError(t, rows.Err())
	return got
}

// D-P31: audit rows carry merged values. The owner's create of a lone 35
// stores it inactive and audits "34359738368"; an override write that turns
// Mute off on a row storing 18|33 stores 33 inactive and audits the after
// allow "8589934592" (TestAnyRankInactive_OverrideRoundTrip pins old_allow).
// Kills: the live value written at either audit site.
func TestWireMerge_AuditRowsCarryMergedValues(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	t.Run("role_created", func(t *testing.T) {
		w, name := f.postRole(f.owner.AccessToken, arBit35)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		id, created := f.createdRoleID(t, name)
		require.True(t, created)
		require.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, id), "the flag is stored inactive")
		assert.Equal(t, []string{wmInactiveMove}, wmAuditMetadata(t, ts, `SELECT COALESCE(metadata->>'permissions', '')
			FROM audit_log WHERE action = 'role_created' AND target_id = $1 ORDER BY created_at`, id))
	})

	for _, r := range f.overrideRoutes(t, false) {
		t.Run(r.name+" override", func(t *testing.T) {
			target := f.role(t, 0, 0)
			r.seed(t, target, arMutePair, 0)
			w := arPut(ts, r.path, f.owner.AccessToken, "role", target, arBit33, 0)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Equal(t, arRow{inactive: arBit33, ok: true}, r.row(t, target), "the flag is stored inactive")
			const where = ` FROM audit_log WHERE action LIKE '%override_updated' AND metadata->>'target_id' = $1 ORDER BY created_at`
			assert.Equal(t, []string{wmInactiveMute}, wmAuditMetadata(t, ts, `SELECT COALESCE(metadata->>'allow', '')`+where, target))
			assert.Equal(t, []string{"8590196736"}, wmAuditMetadata(t, ts, `SELECT COALESCE(metadata->>'old_allow', '')`+where, target))
		})
	}
}

// wmBothColumns is a row storing live 18|33 beside inactive 35: the OR of its
// two columns, which neither column alone equals.
const wmBothColumns = "42949935104"

// A row that stores a live value and an inactive flag at once carries both on
// every payload: the value is live | inactive_any_rank. The single-column seeds
// of TestWireMerge_EveryRoleAndOverridePayload cannot tell that OR from one
// column picked over the other.
// Kills: an emitter that merges inline by taking the inactive column when it is
// non-zero, or the live column when it is.
func TestWireMerge_BothColumnsSetCarryTheOR(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	owner := f.owner.AccessToken

	bothRole := f.role(t, arMutePair, arBit35)
	channelTarget := f.role(t, 0, 0)
	arSeedChannelRow(t, ts, f.voiceID, "role", channelTarget, arMutePair, arBit35)
	categoryID, _ := f.category(t, false)
	categoryTarget := f.role(t, 0, 0)
	orSeed(t, ts, ogCategoryParent, categoryID, categoryTarget, arMutePair, 0, arBit35)
	require.Equal(t, arRow{allow: arMutePair, inactive: arBit35, ok: true}, arChannelRow(t, ts, f.voiceID, "role", channelTarget))
	require.Equal(t, arRow{allow: arMutePair, inactive: arBit35, ok: true}, arCategoryRow(t, ts, categoryID, "role", categoryTarget))

	frames := wmDialServer(t, ts, f.owner, f.serverID)

	t.Run("GET /servers/{id}/roles", func(t *testing.T) {
		assert.Equal(t, wmBothColumns, wmListedRoles(t, ts, f.serverID, owner)[bothRole])
	})

	t.Run("POST /servers/{id}/roles", func(t *testing.T) {
		w, name := f.postRole(owner, arMutePair|arBit35)
		assert.Equal(t, wmBothColumns, wmReturnedRole(t, w, http.StatusCreated).Permissions)
		id, created := f.createdRoleID(t, name)
		require.True(t, created)
		assert.Equal(t, [2]int64{arMutePair, arBit35}, f.roleBits(t, id), "both columns are stored")
		assert.Equal(t, wmBothColumns, wmEventRolePermissions(t, frames.next(t, "role_created")), "role_created")
	})

	t.Run("PATCH /servers/{id}/roles/{role_id}", func(t *testing.T) {
		w := ts.DoRequest(http.MethodPatch, rolePath(f.serverID, bothRole), map[string]any{"name": "wm-" + arTag()},
			testhelpers.AuthHeaders(owner))
		assert.Equal(t, wmBothColumns, wmReturnedRole(t, w, http.StatusOK).Permissions)
		data := frames.next(t, "role_updated")
		assert.Equal(t, bothRole, data["role_id"])
		assert.Equal(t, wmBothColumns, wmEventRolePermissions(t, data), "role_updated")
	})

	t.Run("GET /channels/{id}/overrides", func(t *testing.T) {
		assert.Equal(t, wmBothColumns, wmListedOverrides(t, ts, channelOverridesPath(f.voiceID), owner)[channelTarget])
	})

	t.Run("GET /categories/{id}/overrides", func(t *testing.T) {
		assert.Equal(t, wmBothColumns, wmListedOverrides(t, ts, categoryOverridesPath(categoryID), owner)[categoryTarget])
	})

	t.Run("PUT /channels/{id}/overrides", func(t *testing.T) {
		target := f.role(t, 0, 0)
		w := arPut(ts, channelOverridesPath(f.voiceID), owner, "role", target, arMutePair|arBit35, 0)
		assert.Equal(t, wmBothColumns, wmReturnedAllow(t, w))
		assert.Equal(t, arRow{allow: arMutePair, inactive: arBit35, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
	})

	t.Run("PUT /categories/{id}/overrides", func(t *testing.T) {
		target := f.role(t, 0, 0)
		w := arPut(ts, categoryOverridesPath(categoryID), owner, "role", target, arMutePair|arBit35, 0)
		assert.Equal(t, wmBothColumns, wmReturnedAllow(t, w))
		assert.Equal(t, arRow{allow: arMutePair, inactive: arBit35, ok: true}, arCategoryRow(t, ts, categoryID, "role", target))
	})
}

// wmListedServerPerms is the permissions the server list reports for serverID.
func wmListedServerPerms(t *testing.T, ts *testhelpers.TestServer, token, serverID string) int64 {
	t.Helper()
	var list struct {
		Servers []struct {
			ID          string `json:"id"`
			Permissions string `json:"permissions"`
		} `json:"servers"`
	}
	wmDecode(t, ts.DoRequest(http.MethodGet, "/api/v1/servers", nil, testhelpers.AuthHeaders(token)), http.StatusOK, &list)
	for _, s := range list.Servers {
		if s.ID == serverID {
			perms, err := strconv.ParseInt(s.Permissions, 10, 64)
			require.NoError(t, err, "the server list carries the server: %q", s.Permissions)
			return perms
		}
	}
	require.FailNow(t, "the server list does not carry the server", serverID)
	return 0
}

// I13 at the entry points TestAnyRankInactive_NoCrossRowPairing and
// TestWireMerge_ChannelEntryPointsNoCrossRowPairing do not call: the server
// scope of ResolveEffectivePermissionsFresh, ResolveEffectivePermissionsUncached
// (empty channel) and HasPermission, their channel scope, the package function
// RawRolePermissions, and the server list's inlined permission query. An
// inactive flag in one row never pairs with its base permission from another.
// Each case then moves the flag into the live column of the same row, which
// carries its base permission there, and every entry point reports it: the
// control that shows each one reads that row.
// Kills: a read of inactive_any_rank at any of these entry points.
func TestWireMerge_ServerEntryPointsNoCrossRowPairing(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	resolver := arResolver(ts)
	ctx := context.Background()

	// held is every entry point's answer for u, as a bitfield. HasPermission
	// answers per bit, so it is probed with each of probe and reported as those
	// bits.
	held := func(t *testing.T, u testhelpers.TestUser, channelID string, probe ...int64) map[string]rbac.Permission {
		t.Helper()
		invalidatePermCache(t, ts, f.serverID, u.ID)
		got := map[string]rbac.Permission{}
		var err error
		got["ResolveEffectivePermissionsFresh"], err = resolver.ResolveEffectivePermissionsFresh(ctx, f.serverID, u.ID, channelID)
		require.NoError(t, err)
		got["ResolveEffectivePermissionsUncached"], err = resolver.ResolveEffectivePermissionsUncached(ctx, f.serverID, u.ID, channelID)
		require.NoError(t, err)
		var has rbac.Permission
		for _, bit := range probe {
			ok, hasErr := resolver.HasPermission(ctx, f.serverID, u.ID, channelID, rbac.Permission(bit))
			require.NoError(t, hasErr)
			if ok {
				has |= rbac.Permission(bit)
			}
		}
		got["HasPermission"] = has
		if channelID == "" {
			got["RawRolePermissions"], err = rbac.RawRolePermissions(ctx, ts.DB, f.serverID, u.ID)
			require.NoError(t, err)
			got["servers.ListServers"] = rbac.Permission(wmListedServerPerms(t, ts, u.AccessToken, f.serverID))
			require.Len(t, got, 5)
		} else {
			require.Len(t, got, 3)
		}
		return got
	}
	check := func(t *testing.T, u testhelpers.TestUser, channelID string, has, lacks int64) {
		t.Helper()
		for name, v := range held(t, u, channelID, has, lacks) {
			assert.Equal(t, rbac.Permission(has), v&rbac.Permission(has), "%s lacks %d", name, has)
			assert.Zero(t, v&rbac.Permission(lacks), "%s reports %d", name, lacks)
		}
	}
	control := func(t *testing.T, u testhelpers.TestUser, channelID string, sub int64) {
		t.Helper()
		for name, v := range held(t, u, channelID, sub) {
			assert.Equal(t, rbac.Permission(sub), v&rbac.Permission(sub), "CONTROL: %s does not read the row", name)
		}
	}

	t.Run("role A live 20, role B inactive 35", func(t *testing.T) {
		m, _ := f.user(t, "wmp", 3, arBit20)
		roleB := f.roleAt(t, 4, 0, arBit35)
		ts.AssignRoleToUser(t, f.serverID, m.ID, roleB)
		check(t, m, "", arBit20, arBit35)
		check(t, m, f.voiceID, arBit20, arBit35)

		_, err := ts.DB.Exec(`UPDATE roles SET permissions = $2, inactive_any_rank = 0 WHERE id = $1`, roleB, arMovePair)
		require.NoError(t, err)
		control(t, m, "", arBit35)
		control(t, m, f.voiceID, arBit35)
	})

	t.Run("user row inactive 33, a role granting 18", func(t *testing.T) {
		m, _ := f.user(t, "wmq", 2, arBit18)
		arSeedChannelRow(t, ts, f.voiceID, "user", m.ID, 0, arBit33)
		check(t, m, f.voiceID, arBit18, arBit33)

		_, err := ts.DB.Exec(`UPDATE channel_permission_overrides SET allow = $3, inactive_any_rank = 0
			WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, f.voiceID, m.ID, arMutePair)
		require.NoError(t, err)
		control(t, m, f.voiceID, arBit33)
	})

	t.Run("role inactive 33, a user row allowing 18", func(t *testing.T) {
		n, _ := f.user(t, "wmr", 0, 0)
		roleID := f.roleAt(t, 2, 0, arBit33)
		ts.AssignRoleToUser(t, f.serverID, n.ID, roleID)
		arSeedChannelRow(t, ts, f.voiceID, "user", n.ID, arBit18, 0)
		check(t, n, f.voiceID, arBit18, arBit33)

		_, err := ts.DB.Exec(`UPDATE roles SET permissions = $2, inactive_any_rank = 0 WHERE id = $1`, roleID, arMutePair)
		require.NoError(t, err)
		control(t, n, f.voiceID, arBit33)
	})
}

// The delegated override upsert audits merged values over a row that stores an
// inactive flag. A manager holding Manage Permissions on the channel and Mute
// Members, not Mute any rank, turns Mute off over a row storing 18|33, which
// leaves 33 inactive, and back on: the first row audits old_allow 18|33 and
// allow 33, the second old_allow 33 (an inactive-only row, which a live read
// reports as 0) and allow 18|33. TestWireMerge_AuditRowsCarryMergedValues pins
// the owner's path.
// Kills: the delegated path's audit row carrying the live column.
func TestWireMerge_DelegatedUpsertAuditRowsCarryMergedValues(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	d := f.delegatedManager(t, arBit18)
	target := f.role(t, 0, 0)
	arSeedChannelRow(t, ts, f.voiceID, "role", target, arMutePair, 0)
	path := channelOverridesPath(f.voiceID)

	w := arPut(ts, path, d.AccessToken, "role", target, arBit33, 0)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target), "the flag is stored inactive")
	w = arPut(ts, path, d.AccessToken, "role", target, arMutePair, 0)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))

	const where = ` FROM audit_log WHERE action = 'channel_override_updated' AND metadata->>'target_id' = $1
		AND metadata->>'authority' = 'channel_delegate' ORDER BY created_at`
	assert.Equal(t, []string{"8589934592", "8590196736"}, wmAuditMetadata(t, ts, `SELECT COALESCE(metadata->>'allow', '')`+where, target))
	assert.Equal(t, []string{"8590196736", "8589934592"}, wmAuditMetadata(t, ts, `SELECT COALESCE(metadata->>'old_allow', '')`+where, target))
}

// Deleting an override row audits the row's merged allow: live | inactive.
// The row stores allow 18 and inactive 35, so a live read reports 262144.
// Kills: the delete audit reading allow without inactive_any_rank.
func TestWireMerge_OverrideDeleteAuditCarriesMergedAllow(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	target := f.role(t, 0, 0)
	rowID := orSeed(t, ts, ogChannelParent, f.voiceID, target, arBit18, 0, arBit35)

	w := orDelete(ts, channelOverridePath(f.voiceID, rowID), f.owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.False(t, arChannelRow(t, ts, f.voiceID, "role", target).ok, "the row is deleted")

	assert.Equal(t, []string{"34360000512"}, wmAuditMetadata(t, ts, `SELECT COALESCE(metadata->>'allow', '')
		FROM audit_log WHERE action = 'channel_override_deleted' AND metadata->>'target_id' = $1 ORDER BY created_at`, target))
}
