//go:build integration

package rbac_test

// Security#71 Task 1.2 (https://github.com/Concord-Voice/Security/issues/71):
// the inactive-flag column, the Owner/Admin verdict on bits 33-35, the subset
// checks without them, and the deny refusal, driven over HTTP through the real
// router. A flag stays set; it takes effect only while its base permission is
// on in the same row.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const (
	arBit16    = int64(rbac.PermJoinVoice)
	arBit18    = int64(rbac.PermMuteMembers)
	arBit19    = int64(rbac.PermDeafenMembers)
	arBit20    = int64(rbac.PermMoveMembers)
	arBit30    = int64(rbac.PermManageChannelPermissions)
	arBit33    = int64(rbac.PermMuteMembersAnyRank)
	arBit34    = int64(rbac.PermDeafenMembersAnyRank)
	arBit35    = int64(rbac.PermMoveMembersAnyRank)
	arBit62    = int64(rbac.PermAdministrator)
	arS        = int64(rbac.AnyRankPermissions)
	arMutePair = arBit18 | arBit33 // 8590196736
	arMovePair = arBit20 | arBit35 // 34360786944
	arAssign   = int64(rbac.PermManageRolesAssign)
	arTempMove = int64(197120) // the temporary move grant's allow

	// mgr: Manage Roles and Manage Channels with every parent, no bit of S
	// and no bit 62. admin: Administrator through a role, no bit of S.
	arMgrPerms   = int64(rbac.PermManageRoles|rbac.PermManageChannels) | arBit18 | arBit19 | arBit20
	arAdminPerms = arBit62 | int64(rbac.PermManageRoles) | arAssign | arBit18 | arBit19 | arBit20

	arEscalationBody = `{"error":"Cannot grant permissions you do not have"}`
	arForbiddenBody  = `{"error":"Insufficient permissions"}`
)

func arAnyRankBody(invalid int64) string {
	return fmt.Sprintf(`{"error":"Only the server owner or an Administrator can change \"any rank\" permissions",`+
		`"any_rank_requires_administrator":true,"invalid_bits":"%d"}`, invalid)
}

func arDenyBody(invalid int64) string {
	return fmt.Sprintf(`{"error":"\"Any rank\" permissions cannot be denied","sub_permission_deny":true,"invalid_bits":"%d"}`, invalid)
}

func arRequireBody(t *testing.T, w *httptest.ResponseRecorder, status int, want string) {
	t.Helper()
	require.Equal(t, status, w.Code, w.Body.String())
	assert.True(t, rgSameJSON(w.Body.String(), want), "body %s, want %s", w.Body.String(), want)
}

// arFixture is a fresh server per test: the owner, mgr (position 10), admin
// (position 20), a plain member, and a voice channel. Roles the tests write
// sit at position 5, below mgr and admin.
type arFixture struct {
	ts                        *testhelpers.TestServer
	owner, mgr, admin, member testhelpers.TestUser
	serverID, voiceID         string
}

func arTag() string { return strings.ReplaceAll(uuid.NewString(), "-", "")[:10] }

func newARFixture(t *testing.T, ts *testhelpers.TestServer, enforcing bool) arFixture {
	t.Helper()
	tag := arTag()
	f := arFixture{ts: ts, owner: ts.CreateTestUser(t, "aro"+tag)}
	f.serverID = ts.CreateTestServer(t, f.owner.ID, "Any rank "+tag)
	f.mgr, _ = f.user(t, "arm", 10, arMgrPerms)
	f.admin, _ = f.user(t, "ara", 20, arAdminPerms)
	f.member, _ = f.user(t, "arb", 0, 0)
	f.voiceID = ts.CreateVoiceChannel(t, f.serverID, "ar-voice")
	testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, enforcing)
	return f
}

// user adds a member and, when perms is not 0, a role at position that grants
// perms. It returns that role's id, or "".
func (f arFixture) user(t *testing.T, prefix string, position int, perms int64) (testhelpers.TestUser, string) {
	t.Helper()
	u := f.ts.CreateTestUser(t, prefix+arTag())
	f.ts.AddMemberToServer(t, f.serverID, u.ID, "member")
	if perms == 0 {
		return u, ""
	}
	return u, grantPermToUser(t, f.ts, f.serverID, u.ID, position, perms)
}

// roleAt seeds a role writing both columns by direct SQL.
func (f arFixture) roleAt(t *testing.T, position int, live, inactive int64) string {
	t.Helper()
	id := uuid.NewString()
	_, err := f.ts.DB.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, inactive_any_rank, is_default, is_managed)
		VALUES ($1, $2, $3, $4, $5, $6, FALSE, FALSE)`, id, f.serverID, "ar-"+id[:8], position, live, inactive)
	require.NoError(t, err)
	return id
}

func (f arFixture) role(t *testing.T, live, inactive int64) string {
	return f.roleAt(t, 5, live, inactive)
}

func (f arFixture) roleBits(t *testing.T, roleID string) [2]int64 {
	t.Helper()
	var bits [2]int64
	require.NoError(t, f.ts.DB.QueryRow(`SELECT permissions, inactive_any_rank FROM roles WHERE id = $1`, roleID).
		Scan(&bits[0], &bits[1]))
	return bits
}

// postRole creates a role named uniquely and returns the response and the name.
func (f arFixture) postRole(token string, perms int64) (*httptest.ResponseRecorder, string) {
	name := "ar-new-" + arTag()
	return f.ts.DoRequest(http.MethodPost, rolesPath(f.serverID), map[string]any{"name": name, "permissions": bitsJSON(perms)},
		testhelpers.AuthHeaders(token)), name
}

func (f arFixture) createdRoleID(t *testing.T, name string) (string, bool) {
	t.Helper()
	var id string
	err := f.ts.DB.QueryRow(`SELECT id FROM roles WHERE server_id = $1 AND name = $2`, f.serverID, name).Scan(&id)
	return id, err == nil
}

func (f arFixture) patchRole(token, roleID string, perms int64) *httptest.ResponseRecorder {
	return f.ts.DoRequest(http.MethodPatch, rolePath(f.serverID, roleID), map[string]any{"permissions": bitsJSON(perms)},
		testhelpers.AuthHeaders(token))
}

func (f arFixture) assign(token, targetID, roleID string) *httptest.ResponseRecorder {
	return f.ts.DoRequest(http.MethodPost, assignRolePath(f.serverID, targetID), map[string]any{"role_id": roleID},
		testhelpers.AuthHeaders(token))
}

func (f arFixture) assigned(t *testing.T, targetID, roleID string) bool {
	return rgAssigned(t, f.ts.DB, f.serverID, targetID, roleID)
}

// category creates a category; with a voice synced child when synced.
func (f arFixture) category(t *testing.T, synced bool) (categoryID, childID string) {
	t.Helper()
	categoryID = createTestCategory(t, f.ts, f.serverID, "ar-cat-"+arTag())
	if synced {
		childID = f.ts.CreateVoiceChannel(t, f.serverID, "ar-child")
		assignChannelToCategory(t, f.ts, childID, categoryID, true)
	}
	return categoryID, childID
}

func arPut(ts *testhelpers.TestServer, path, token, targetType, targetID string, allow, deny int64) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPut, path, map[string]any{
		"target_type": targetType, "target_id": targetID, "allow": bitsJSON(allow), "deny": bitsJSON(deny),
	}, testhelpers.AuthHeaders(token))
}

// arRow is one stored override row: allow, deny and inactive_any_rank.
type arRow struct {
	allow, deny, inactive int64
	ok                    bool
}

func arReadRow(t *testing.T, ts *testhelpers.TestServer, table, parentColumn, parentID, targetType, targetID string) arRow {
	t.Helper()
	var r arRow
	err := ts.DB.QueryRow(`SELECT allow, deny, inactive_any_rank FROM `+table+` WHERE `+parentColumn+` = $1
		AND target_type = $2 AND target_id = $3`, parentID, targetType, targetID).Scan(&r.allow, &r.deny, &r.inactive)
	r.ok = err == nil
	return r
}

func arChannelRow(t *testing.T, ts *testhelpers.TestServer, channelID, targetType, targetID string) arRow {
	t.Helper()
	return arReadRow(t, ts, "channel_permission_overrides", "channel_id", channelID, targetType, targetID)
}

func arCategoryRow(t *testing.T, ts *testhelpers.TestServer, categoryID, targetType, targetID string) arRow {
	t.Helper()
	return arReadRow(t, ts, "category_permission_overrides", "category_id", categoryID, targetType, targetID)
}

func arSeedChannelRow(t *testing.T, ts *testhelpers.TestServer, channelID, targetType, targetID string, allow, inactive int64) {
	t.Helper()
	_, err := ts.DB.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES ($1, $2, $3, $4, $5, 0, $6)`, uuid.NewString(), channelID, targetType, targetID, allow, inactive)
	require.NoError(t, err)
}

func arSeedCategoryRow(t *testing.T, ts *testhelpers.TestServer, categoryID, targetType, targetID string, allow, inactive int64) {
	t.Helper()
	_, err := ts.DB.Exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES ($1, $2, $3, $4, $5, 0, $6)`, uuid.NewString(), categoryID, targetType, targetID, allow, inactive)
	require.NoError(t, err)
}

// arOverrideRoute is one override route: its path, its stored row and a seed.
type arOverrideRoute struct {
	name string
	path string
	row  func(t *testing.T, targetID string) arRow
	seed func(t *testing.T, targetID string, allow, inactive int64)
}

func (f arFixture) overrideRoutes(t *testing.T, syncedCategory bool) []arOverrideRoute {
	t.Helper()
	categoryID, _ := f.category(t, syncedCategory)
	return []arOverrideRoute{
		{
			name: "voice channel", path: channelOverridesPath(f.voiceID),
			row: func(t *testing.T, id string) arRow { return arChannelRow(t, f.ts, f.voiceID, "role", id) },
			seed: func(t *testing.T, id string, allow, inactive int64) {
				arSeedChannelRow(t, f.ts, f.voiceID, "role", id, allow, inactive)
			},
		},
		{
			name: "category", path: categoryOverridesPath(categoryID),
			row: func(t *testing.T, id string) arRow { return arCategoryRow(t, f.ts, categoryID, "role", id) },
			seed: func(t *testing.T, id string, allow, inactive int64) {
				arSeedCategoryRow(t, f.ts, categoryID, "role", id, allow, inactive)
			},
		},
	}
}

func arRolePermissions(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Role struct {
			Permissions string `json:"permissions"`
		} `json:"role"`
	}
	testhelpers.ParseJSON(t, w, &body)
	return body.Role.Permissions
}

func arOverrideAllow(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Override struct {
			Allow string `json:"allow"`
		} `json:"override"`
	}
	testhelpers.ParseJSON(t, w, &body)
	return body.Override.Allow
}

func arResolver(ts *testhelpers.TestServer) *rbac.Resolver {
	return rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
}

// A Manage Roles holder who is neither the owner nor an Administrator gets the
// any-rank 403 for a role write that sets or clears a flag, whatever the base
// permission's state, and nothing is written.
func TestAnyRankVerdict_RoleWrites_NonAdminRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	want := arAnyRankBody(arBit35)

	w, name := f.postRole(f.mgr.AccessToken, arMovePair)
	arRequireBody(t, w, http.StatusForbidden, want)
	_, created := f.createdRoleID(t, name)
	assert.False(t, created, "the refused create wrote a role")

	for _, tc := range []struct {
		name                 string
		live, inactive, next int64
	}{
		{"set", arBit20, 0, arMovePair},
		{"clear", arMovePair, 0, arBit20},
		{"clear a flag whose base permission is off", 0, arBit35, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roleID := f.role(t, tc.live, tc.inactive)
			arRequireBody(t, f.patchRole(f.mgr.AccessToken, roleID, tc.next), http.StatusForbidden, want)
			assert.Equal(t, [2]int64{tc.live, tc.inactive}, f.roleBits(t, roleID), "the row changed")
		})
	}
}

// The owner and an Administrator make each write above, and the row holds the
// request after the split.
func TestAnyRankVerdict_RoleWrites_OwnerAndAdministratorAllowed(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	for _, actor := range []struct {
		name string
		user testhelpers.TestUser
	}{{"owner", f.owner}, {"administrator", f.admin}} {
		t.Run(actor.name, func(t *testing.T) {
			w, name := f.postRole(actor.user.AccessToken, arMovePair)
			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
			id, created := f.createdRoleID(t, name)
			require.True(t, created)
			assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, id))
			assert.Equal(t, bitsJSON(arMovePair), arRolePermissions(t, w))
			for _, tc := range []struct {
				live, inactive, next int64
				want                 [2]int64
			}{
				{arBit20, 0, arMovePair, [2]int64{arMovePair, 0}},
				{arMovePair, 0, arBit20, [2]int64{arBit20, 0}},
				{0, arBit35, 0, [2]int64{0, 0}},
			} {
				roleID := f.role(t, tc.live, tc.inactive)
				w := f.patchRole(actor.user.AccessToken, roleID, tc.next)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, tc.want, f.roleBits(t, roleID), "PATCH %d over (%d, %d)", tc.next, tc.live, tc.inactive)
				assert.Equal(t, bitsJSON(tc.next), arRolePermissions(t, w), "the response is the merged value")
			}
		})
	}
}

// On an enforcing server an unenrolled Administrator is refused by the route
// permission first, with RS5's body, unchanged from today. A regression lock.
func TestAnyRankVerdict_UnenrolledAdministratorRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, true)
	roleID := f.role(t, arBit20, 0)
	arRequireBody(t, f.patchRole(f.admin.AccessToken, roleID, arMovePair), http.StatusForbidden, rgEnrollmentBody())
	assert.Equal(t, [2]int64{arBit20, 0}, f.roleBits(t, roleID))

	target := f.role(t, 0, 0)
	w := arPut(ts, channelOverridesPath(f.voiceID), f.admin.AccessToken, "role", target, arMutePair, 0)
	arRequireBody(t, w, http.StatusForbidden, rgEnrollmentBody())
	assert.False(t, arChannelRow(t, ts, f.voiceID, "role", target).ok)

	// The other write paths, each with a control: an enrolled Administrator at
	// the same position sends the same request (with the code the any-rank
	// gate asks for where it asks for one) and the write lands.
	//
	// The category override delete and sync enable check the route permission
	// with a plain HasPermission, as on main, so their refusal is the generic
	// 403, not RS5's body: still the route permission, first, nothing written.
	enrolled, _ := f.user(t, "are", 20, arAdminPerms)
	rgEnrollWebAuthn(t, ts.DB, enrolled.ID)
	invalidatePermCache(t, ts, f.serverID, enrolled.ID)
	for _, tc := range []struct {
		name    string
		refusal string // the unenrolled Administrator's 403 body
		ok      int
		purpose stepup.Purpose // the control's step-up purpose; "" when none is asked for
		build   func(t *testing.T) gapA5Write
	}{
		{"CreateRole with S", rgEnrollmentBody(), http.StatusCreated, stepup.PurposeRoleCreate, func(_ *testing.T) gapA5Write {
			var name string
			return gapA5Write{
				send: func(token, code string) *httptest.ResponseRecorder {
					name = "ar-new-" + arTag()
					return ts.DoRequest(http.MethodPost, rolesPath(f.serverID),
						agWithCode(map[string]any{"name": name, "permissions": bitsJSON(arMovePair)}, code), testhelpers.AuthHeaders(token))
				},
				held: func(t *testing.T) {
					_, created := f.createdRoleID(t, name)
					assert.False(t, created, "the refused create wrote a role")
				},
				landed: func(t *testing.T) {
					id, created := f.createdRoleID(t, name)
					require.True(t, created)
					assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, id))
				},
			}
		}},
		{"category override upsert with S", rgEnrollmentBody(), http.StatusOK, stepup.PurposeCategoryOverrideUpsert, func(t *testing.T) gapA5Write {
			categoryID, _ := f.category(t, false)
			target := f.role(t, 0, 0)
			return gapA5Write{
				send: func(token, code string) *httptest.ResponseRecorder {
					return agPut(ts, categoryOverridesPath(categoryID), token, target, arMutePair, 0, code)
				},
				held: func(t *testing.T) { assert.False(t, arCategoryRow(t, ts, categoryID, "role", target).ok) },
				landed: func(t *testing.T) {
					assert.Equal(t, arRow{allow: arMutePair, ok: true}, arCategoryRow(t, ts, categoryID, "role", target))
				},
			}
		}},
		{"channel override delete of an S-bearing row", rgEnrollmentBody(), http.StatusOK, "", func(t *testing.T) gapA5Write {
			target := f.role(t, 0, 0)
			rowID := orSeed(t, ts, ogChannelParent, f.voiceID, target, arMutePair, 0, 0)
			return gapA5Write{
				send: func(token, _ string) *httptest.ResponseRecorder {
					return orDelete(ts, channelOverridePath(f.voiceID, rowID), token)
				},
				held: func(t *testing.T) {
					assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
				},
				landed: func(t *testing.T) { assert.False(t, arChannelRow(t, ts, f.voiceID, "role", target).ok) },
			}
		}},
		{"category override delete of an S-bearing row", arForbiddenBody, http.StatusOK, "", func(t *testing.T) gapA5Write {
			categoryID, _ := f.category(t, false)
			target := f.role(t, 0, 0)
			rowID := orSeed(t, ts, ogCategoryParent, categoryID, target, 0, 0, arBit33)
			return gapA5Write{
				send: func(token, _ string) *httptest.ResponseRecorder {
					return orDelete(ts, categoryOverridePath(categoryID, rowID), token)
				},
				held: func(t *testing.T) {
					assert.Equal(t, arRow{inactive: arBit33, ok: true}, arCategoryRow(t, ts, categoryID, "role", target))
				},
				landed: func(t *testing.T) { assert.False(t, arCategoryRow(t, ts, categoryID, "role", target).ok) },
			}
		}},
		{"sync enable on a channel whose own row carries S", arForbiddenBody, http.StatusOK, "", func(t *testing.T) gapA5Write {
			categoryID := createTestCategory(t, ts, f.serverID, "ar-cat-"+arTag())
			channelID := ts.CreateVoiceChannel(t, f.serverID, "ar-sync")
			assignChannelToCategory(t, ts, channelID, categoryID, false)
			target := f.role(t, 0, 0)
			orSeed(t, ts, ogChannelParent, channelID, target, arMutePair, 0, 0)
			return gapA5Write{
				send: func(token, _ string) *httptest.ResponseRecorder { return orSetSync(ts, channelID, token, true) },
				held: func(t *testing.T) {
					assert.False(t, orSynced(t, ts, channelID))
					assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, channelID, "role", target))
				},
				landed: func(t *testing.T) {
					assert.True(t, orSynced(t, ts, channelID))
					assert.False(t, arChannelRow(t, ts, channelID, "role", target).ok, "the own row is replaced by the category's (none)")
				},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.build(t)
			arRequireBody(t, c.send(f.admin.AccessToken, ""), http.StatusForbidden, tc.refusal)
			c.held(t)

			code := ""
			if tc.purpose != "" {
				code = rgMintToken(t, ts.DB, enrolled.ID, tc.purpose)
			}
			w := c.send(enrolled.AccessToken, code)
			require.Equal(t, tc.ok, w.Code, "CONTROL: the enrolled Administrator: %s", w.Body.String())
			c.landed(t)
		})
	}
}

// gapA5Write is one write for TestAnyRankVerdict_UnenrolledAdministratorRefused:
// send makes the request as token (with code, when it is not ""), held asserts
// the state a refusal leaves, and landed the state the control's write leaves.
type gapA5Write struct {
	send   func(token, code string) *httptest.ResponseRecorder
	held   func(t *testing.T)
	landed func(t *testing.T)
}

// The pooled pre-check answers the verdict, so a certain refusal never opens
// the transaction (F3).
func TestAnyRankVerdict_UpdateRoleRefusedBeforeBeginTx(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newARFixture(t, ts, false)
	roleID := f.role(t, arBit20, 0)

	hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
	w := f.patchRole(f.mgr.AccessToken, roleID, arMovePair)
	seen, _ := hook.Report()
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit35))
	assert.Zero(t, seen, "the pre-check must refuse before the transaction")
	assert.Equal(t, [2]int64{arBit20, 0}, f.roleBits(t, roleID))
}

// §7.1 order: the escalation check answers before the verdict.
func TestAnyRankVerdict_EscalationAnswersFirst(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	mgrPerms, err := arResolver(ts).ResolveServerPermissionsTx(context.Background(), ts.DB, f.serverID, f.mgr.ID)
	require.NoError(t, err)
	free := int64(rbac.VoiceChannelOverridablePermissions) &^ arS &^ int64(mgrPerms)
	require.NotZero(t, free)
	x := free & -free

	w, name := f.postRole(f.mgr.AccessToken, x|arMovePair)
	arRequireBody(t, w, http.StatusForbidden, arEscalationBody)
	_, created := f.createdRoleID(t, name)
	assert.False(t, created)

	roleID := f.role(t, arBit20, 0)
	arRequireBody(t, f.patchRole(f.mgr.AccessToken, roleID, x|arMovePair), http.StatusForbidden, arEscalationBody)
	assert.Equal(t, [2]int64{arBit20, 0}, f.roleBits(t, roleID))

	for _, r := range f.overrideRoutes(t, true) {
		target := f.role(t, 0, 0)
		arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, x|arMutePair, 0), http.StatusForbidden, arEscalationBody)
		assert.False(t, r.row(t, target).ok, "%s: nothing written", r.name)
	}
}

// Both override routes: a non-admin manager may not set or clear a flag, may
// re-save a row whose S is unchanged, and the owner and an Administrator may
// do all three.
func TestAnyRankVerdict_OverrideUpserts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	for _, r := range f.overrideRoutes(t, true) {
		t.Run(r.name+"/manager", func(t *testing.T) {
			fresh := f.role(t, 0, 0)
			arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", fresh, arMutePair, 0), http.StatusForbidden, arAnyRankBody(arBit33))
			assert.False(t, r.row(t, fresh).ok)

			stored := f.role(t, 0, 0)
			r.seed(t, stored, arMutePair, 0)
			arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", stored, arBit18, 0), http.StatusForbidden, arAnyRankBody(arBit33))
			assert.Equal(t, arRow{allow: arMutePair, ok: true}, r.row(t, stored))

			w := arPut(ts, r.path, f.mgr.AccessToken, "role", stored, arMutePair|arBit16, 0)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, arRow{allow: arMutePair | arBit16, ok: true}, r.row(t, stored))
		})
		for _, actor := range []struct {
			name string
			user testhelpers.TestUser
		}{{"owner", f.owner}, {"administrator", f.admin}} {
			t.Run(r.name+"/"+actor.name, func(t *testing.T) {
				fresh := f.role(t, 0, 0)
				w := arPut(ts, r.path, actor.user.AccessToken, "role", fresh, arMutePair, 0)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, arRow{allow: arMutePair, ok: true}, r.row(t, fresh))

				stored := f.role(t, 0, 0)
				r.seed(t, stored, arMutePair, 0)
				w = arPut(ts, r.path, actor.user.AccessToken, "role", stored, arBit18, 0)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, arRow{allow: arBit18, ok: true}, r.row(t, stored))
				w = arPut(ts, r.path, actor.user.AccessToken, "role", stored, arMutePair|arBit16, 0)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, arRow{allow: arMutePair | arBit16, ok: true}, r.row(t, stored))
			})
		}
	}
}

// delegatedManager is a member without server-scope Manage Channels who holds
// Manage Permissions (bit 30) on the voice channel through their role's row.
func (f arFixture) delegatedManager(t *testing.T, perms int64) testhelpers.TestUser {
	t.Helper()
	u, roleID := f.user(t, "ard", 10, perms)
	f.ts.CreateChannelOverride(t, f.voiceID, "role", roleID, arBit30, 0)
	invalidatePermCache(t, f.ts, f.serverID, u.ID)
	return u
}

// A delegated manager who holds 18|33 in the channel still gets the any-rank
// 403, not #452's delegated 403.
func TestAnyRankVerdict_DelegatedManagerRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	d := f.delegatedManager(t, arMutePair)
	low := f.roleAt(t, 1, 0, 0)
	w := arPut(ts, channelOverridesPath(f.voiceID), d.AccessToken, "role", low, arMutePair, 0)
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit33))
	assert.False(t, arChannelRow(t, ts, f.voiceID, "role", low).ok)
}

// The same delegated manager on the ordinary branch clearing a flag, whatever
// its base state, gets the 403 with invalid_bits the cleared bit, and the row
// keeps it: the verdict compares the request with the stored row's merged
// allow. Kills: no verdict in decideDelegatedUpsertTx for a clear.
func TestAnyRankVerdict_DelegatedManagerClearRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	d := f.delegatedManager(t, arMutePair)
	for _, tc := range []struct {
		name   string
		stored arRow
		next   int64
	}{
		{"clear a live flag", arRow{allow: arMutePair, ok: true}, arBit18},
		{"clear an inactive flag", arRow{inactive: arBit33, ok: true}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := f.roleAt(t, 1, 0, 0)
			arSeedChannelRow(t, ts, f.voiceID, "role", target, tc.stored.allow, tc.stored.inactive)
			w := arPut(ts, channelOverridesPath(f.voiceID), d.AccessToken, "role", target, tc.next, 0)
			arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit33))
			assert.Equal(t, tc.stored, arChannelRow(t, ts, f.voiceID, "role", target), "the row is unchanged")
		})
	}
}

// The verdict in decideDelegatedUpsertTx covers the supersession branch: M
// holds every bit R4 tests, so only the verdict can answer.
func TestAnyRankVerdict_DelegatedSupersessionRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	m := f.delegatedManager(t, arTempMove|arMutePair) // 8590393856
	_, err := ts.DB.Exec(`INSERT INTO channel_permission_overrides
		(id, channel_id, target_type, target_id, allow, deny, inactive_any_rank, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, 0, TRUE, 'move_granted', NOW())`, uuid.NewString(), f.voiceID, f.member.ID, arTempMove)
	require.NoError(t, err)

	w := arPut(ts, channelOverridesPath(f.voiceID), m.AccessToken, "user", f.member.ID, arTempMove|arBit33, 0)
	arRequireBody(t, w, http.StatusForbidden,
		`{"error":"Only the server owner or an Administrator can change \"any rank\" permissions","any_rank_requires_administrator":true,"invalid_bits":"8589934592"}`)
	var temporary bool
	var reason string
	require.NoError(t, ts.DB.QueryRow(`SELECT is_temporary, temporary_reason FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, f.voiceID, f.member.ID).Scan(&temporary, &reason))
	assert.True(t, temporary)
	assert.Equal(t, "move_granted", reason)
	assert.Equal(t, arRow{allow: arTempMove, ok: true}, arChannelRow(t, ts, f.voiceID, "user", f.member.ID))
}

// RBACD 7: a channel row allowing bit 62 is not Administrator for the verdict,
// which reads server-scope permissions only.
func TestAnyRankVerdict_ChannelScopeAdministratorIsNotAdministrator(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	d, _ := f.user(t, "arc", 10, arMutePair)
	ts.CreateLegacyChannelOverride(t, f.voiceID, "user", d.ID, arBit62|arBit30, 0)
	invalidatePermCache(t, ts, f.serverID, d.ID)
	low := f.roleAt(t, 1, 0, 0)
	w := arPut(ts, channelOverridesPath(f.voiceID), d.AccessToken, "role", low, arMutePair, 0)
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit33))
	assert.False(t, arChannelRow(t, ts, f.voiceID, "role", low).ok)
}

// RBACD 1: AssignRole counts the role's set flag whatever its base state for
// an assigner who is neither the owner nor an Administrator.
func TestAnyRankAssign_CountsSetFlagWhateverBaseState(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newARFixture(t, ts, false)
	liveRole := f.role(t, arMovePair, 0)
	inactiveRole := f.role(t, 0, arBit35)
	kickRole := f.role(t, int64(rbac.PermKick), 0)

	t.Run("an assigner without 35 is refused", func(t *testing.T) {
		a, _ := f.user(t, "ars", 10, arAssign|arBit20)
		target, _ := f.user(t, "art", 0, 0)
		for _, roleID := range []string{liveRole, inactiveRole} {
			arRequireBody(t, f.assign(a.AccessToken, target.ID, roleID), http.StatusForbidden, arEscalationBody)
			assert.False(t, f.assigned(t, target.ID, roleID))
		}
	})
	holder, _ := f.user(t, "arh", 10, arAssign|arMovePair)
	for _, actor := range []struct {
		name string
		user testhelpers.TestUser
	}{{"holder of 35", holder}, {"owner", f.owner}, {"administrator", f.admin}} {
		t.Run(actor.name+" is allowed", func(t *testing.T) {
			target, _ := f.user(t, "art", 0, 0)
			for _, roleID := range []string{liveRole, inactiveRole} {
				w := f.assign(actor.user.AccessToken, target.ID, roleID)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.True(t, f.assigned(t, target.ID, roleID))
			}
		})
	}
	t.Run("an Administrator assigns a role the mask would withhold (Fix F)", func(t *testing.T) {
		target, _ := f.user(t, "art", 0, 0)
		w := f.assign(f.admin.AccessToken, target.ID, kickRole)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})

	g := newARFixture(t, ts, true)
	t.Run("an MFA-masked Administrator holds S (I5)", func(t *testing.T) {
		target, _ := g.user(t, "art", 0, 0)
		for _, roleID := range []string{g.role(t, arMovePair, 0), g.role(t, 0, arBit35)} {
			w := g.assign(g.admin.AccessToken, target.ID, roleID)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		}
	})
	t.Run("an MFA-masked Administrator is refused Kick on the pool", func(t *testing.T) {
		target, _ := g.user(t, "art", 0, 0)
		roleID := g.role(t, int64(rbac.PermKick), 0)
		hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
		w := g.assign(g.admin.AccessToken, target.ID, roleID)
		seen, _ := hook.Report()
		arRequireBody(t, w, http.StatusForbidden, arEscalationBody)
		assert.Zero(t, seen, "the pooled pre-check must refuse on the masked value")
		assert.False(t, g.assigned(t, target.ID, roleID))
	})
}

// arConferral seeds a role storing 0 whose S sits on one override row.
type arConferral struct {
	name string
	seed func(t *testing.T, f arFixture, roleID string)
}

func arChannelConferral(name string, allow, inactive int64) arConferral {
	return arConferral{name, func(t *testing.T, f arFixture, roleID string) {
		arSeedChannelRow(t, f.ts, f.voiceID, "role", roleID, allow, inactive)
	}}
}

func arCategoryConferral(name string, synced bool, allow, inactive int64) arConferral {
	return arConferral{name, func(t *testing.T, f arFixture, roleID string) {
		categoryID, childID := f.category(t, synced)
		arSeedCategoryRow(t, f.ts, categoryID, "role", roleID, allow, inactive)
		if synced {
			arSeedChannelRow(t, f.ts, childID, "role", roleID, allow, inactive)
		}
	}}
}

func (c arConferral) role(t *testing.T, f arFixture) string {
	t.Helper()
	roleID := f.role(t, 0, 0)
	c.seed(t, f, roleID)
	return roleID
}

// The six cases an Administrator assigner passes (U15 as amended).
func arAdministratorConferrals() []arConferral {
	return []arConferral{
		arChannelConferral("inactive 35 on a channel row", 0, arBit35),
		arCategoryConferral("inactive 35 on a category row", false, 0, arBit35),
		arCategoryConferral("inactive 35 on a category row and its synced copy", true, 0, arBit35),
		arCategoryConferral("live 35 on a category row", false, arMovePair, 0),
		arChannelConferral("live 35 on a channel row", arMovePair, 0),
		arCategoryConferral("live 35 on a category row and its synced copy", true, arMovePair, 0),
	}
}

// RBACD 2: AssignRole counts the merged S of the role's override rows for an
// assigner who is neither the owner nor an Administrator.
func TestAnyRankAssign_CountsOverrideRowFlags(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newARFixture(t, ts, false)
	channelInactive := arChannelConferral("inactive 35 on a channel row", 0, arBit35).role(t, f)
	categoryLive := arCategoryConferral("live 35 on a category row", false, arMovePair, 0).role(t, f)
	parentOnly := arChannelConferral("20 on a channel row", arBit20, 0).role(t, f)
	channelLive := arChannelConferral("live 35 on a channel row", arMovePair, 0).role(t, f)
	categoryInactive := arCategoryConferral("inactive 35 on a category row", false, 0, arBit35).role(t, f)

	t.Run("an assigner without 35", func(t *testing.T) {
		a, _ := f.user(t, "ars", 10, arAssign|arBit20)
		target, _ := f.user(t, "art", 0, 0)
		for _, roleID := range []string{channelInactive, categoryLive} {
			arRequireBody(t, f.assign(a.AccessToken, target.ID, roleID), http.StatusForbidden, arEscalationBody)
			assert.False(t, f.assigned(t, target.ID, roleID))
		}
		w := f.assign(a.AccessToken, target.ID, parentOnly)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		// The server clause is not redundant: 35 in the assigner's own row on
		// that channel does not let them confer it.
		ts.CreateChannelOverride(t, f.voiceID, "user", a.ID, arMovePair, 0)
		invalidatePermCache(t, ts, f.serverID, a.ID)
		arRequireBody(t, f.assign(a.AccessToken, target.ID, channelInactive), http.StatusForbidden, arEscalationBody)
		assert.False(t, f.assigned(t, target.ID, channelInactive))
	})
	t.Run("an assigner holding 35", func(t *testing.T) {
		b, _ := f.user(t, "arh", 10, arAssign|arMovePair)
		target, _ := f.user(t, "art", 0, 0)
		// All four override-row cases (channel and category, live and
		// inactive) plus a role with no S, each stored on the member.
		for _, roleID := range []string{channelInactive, categoryLive, parentOnly, channelLive, categoryInactive} {
			w := f.assign(b.AccessToken, target.ID, roleID)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.True(t, f.assigned(t, target.ID, roleID), "role %s was not assigned", roleID)
		}
	})
	// The role's only 35 is live on its voice channel row, or inactive on its
	// category row (no synced child, so no channel row carries it).
	t.Run("an assigner without 35, the only 35 live on a channel row or inactive on a category row", func(t *testing.T) {
		q, _ := f.user(t, "arq", 10, arAssign|arBit20)
		target, _ := f.user(t, "art", 0, 0)
		for _, roleID := range []string{channelLive, categoryInactive} {
			arRequireBody(t, f.assign(q.AccessToken, target.ID, roleID), http.StatusForbidden, arEscalationBody)
			assert.False(t, f.assigned(t, target.ID, roleID))
		}

		// The live channel row: the assigner's own row on that channel allows
		// 20|35, so the channel half holds and only the server clause
		// (roleOverrideAllowsQuery's channel arm) can refuse.
		r, _ := f.user(t, "arw", 10, arAssign|arBit20)
		ts.CreateChannelOverride(t, f.voiceID, "user", r.ID, arMovePair, 0)
		invalidatePermCache(t, ts, f.serverID, r.ID)
		arRequireBody(t, f.assign(r.AccessToken, target.ID, channelLive), http.StatusForbidden, arEscalationBody)
		assert.False(t, f.assigned(t, target.ID, channelLive))
	})
	t.Run("the owner", func(t *testing.T) {
		target, _ := f.user(t, "art", 0, 0)
		for _, roleID := range []string{channelInactive, categoryLive, channelLive, categoryInactive} {
			w := f.assign(f.owner.AccessToken, target.ID, roleID)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.True(t, f.assigned(t, target.ID, roleID))
		}
	})

	// The rate limit allows five assignments a minute per user, so the six
	// cases are split over two Administrators.
	arAdministratorsAssign := func(t *testing.T, g arFixture) {
		t.Helper()
		second, _ := g.user(t, "ara", 20, arAdminPerms)
		target, _ := g.user(t, "art", 0, 0)
		for i, c := range arAdministratorConferrals() {
			actor := g.admin
			if i%2 == 1 {
				actor = second
			}
			roleID := c.role(t, g)
			w := g.assign(actor.AccessToken, target.ID, roleID)
			require.Equal(t, http.StatusOK, w.Code, "%s: %s", c.name, w.Body.String())
		}
	}
	bit30 := arChannelConferral("bit 30 on a channel row", arBit30, 0)
	t.Run("an Administrator (Fix 1)", func(t *testing.T) {
		arAdministratorsAssign(t, f)
		target, _ := f.user(t, "art", 0, 0)
		w := f.assign(f.admin.AccessToken, target.ID, bit30.role(t, f))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})
	g := newARFixture(t, ts, true)
	t.Run("an MFA-masked Administrator", func(t *testing.T) {
		arAdministratorsAssign(t, g)
		target, _ := g.user(t, "art", 0, 0)
		roleID := bit30.role(t, g)
		arRequireBody(t, g.assign(g.admin.AccessToken, target.ID, roleID), http.StatusForbidden, arEscalationBody)
		assert.False(t, g.assigned(t, target.ID, roleID))
	})
	t.Run("a legacy channel-scope bit 62 covers nothing", func(t *testing.T) {
		la, _ := f.user(t, "arl", 10, arAssign|arBit20)
		channelID := ts.CreateVoiceChannel(t, f.serverID, "ar-legacy")
		ts.CreateLegacyChannelOverride(t, channelID, "user", la.ID, arBit62, 0)
		invalidatePermCache(t, ts, f.serverID, la.ID)
		roleID := f.role(t, 0, 0)
		arSeedChannelRow(t, ts, channelID, "role", roleID, arBit30, 0)
		target, _ := f.user(t, "art", 0, 0)
		arRequireBody(t, f.assign(la.AccessToken, target.ID, roleID), http.StatusForbidden, arEscalationBody)
		assert.False(t, f.assigned(t, target.ID, roleID))
	})
	t.Run("an assigner holding all of S skips the override read", func(t *testing.T) {
		tr, _ := f.user(t, "arr", 10, arAssign|arBit18|arBit19|arBit20|arS)
		target, _ := f.user(t, "art", 0, 0)
		hook.Arm([]string{"COALESCE(BIT_OR(allow), 0) FROM ("}, nil, nil)
		for _, roleID := range []string{channelInactive, categoryLive, parentOnly} {
			w := f.assign(tr.AccessToken, target.ID, roleID)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		}
		seen, _ := hook.Report()
		assert.Zero(t, seen, "roleOverrideAllowsQuery ran for an assigner holding all of S")
	})
}

// D-P28: with S out of the subset check, a non-admin may toggle the base
// permission of a role that stores 35.
func TestAnyRankEscalation_NonAdminTogglesParentOnRoleStoring35(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	m, _ := f.user(t, "arn", 10, int64(rbac.PermManageRoles|rbac.PermSendMessages)|arBit20)
	roleID := f.role(t, arMovePair, 0)
	for _, tc := range []struct {
		next int64
		want [2]int64
	}{
		{arBit35, [2]int64{0, arBit35}},
		{arMovePair, [2]int64{arMovePair, 0}},
		{arMovePair | int64(rbac.PermSendMessages), [2]int64{arMovePair | int64(rbac.PermSendMessages), 0}},
	} {
		w := f.patchRole(m.AccessToken, roleID, tc.next)
		require.Equal(t, http.StatusOK, w.Code, "PATCH %d: %s", tc.next, w.Body.String())
		assert.Equal(t, tc.want, f.roleBits(t, roleID))
	}
}

// Holding 18 without 33 passes the subset check for 18|33; the verdict refuses.
func TestAnyRankEscalation_HolderOf18Without33GetsVerdict(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	h, _ := f.user(t, "arq", 10, int64(rbac.PermManageRoles|rbac.PermManageChannels)|arBit18)
	w, name := f.postRole(h.AccessToken, arMutePair)
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit33))
	_, created := f.createdRoleID(t, name)
	assert.False(t, created)

	target := f.role(t, 0, 0)
	w = arPut(ts, channelOverridesPath(f.voiceID), h.AccessToken, "role", target, arMutePair, 0)
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit33))
	assert.False(t, arChannelRow(t, ts, f.voiceID, "role", target).ok)
}

// Review Focus 1: unticking Move keeps the flag in its own column, and
// ticking it again brings it back live. Responses and audits are merged.
func TestAnyRankInactive_RoleRoundTrip(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	roleID := f.role(t, arMovePair, 0)

	w := f.patchRole(f.mgr.AccessToken, roleID, arBit35)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, roleID))
	assert.Equal(t, bitsJSON(arBit35), arRolePermissions(t, w))

	w = f.patchRole(f.mgr.AccessToken, roleID, arMovePair)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, roleID))
	assert.Equal(t, bitsJSON(arMovePair), arRolePermissions(t, w))

	rows, err := ts.DB.Query(`SELECT COALESCE(metadata->>'old_permissions', ''), COALESCE(metadata->>'new_permissions', '')
		FROM audit_log WHERE action = 'role_updated' AND target_id = $1 ORDER BY created_at`, roleID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var got [][2]string
	for rows.Next() {
		var pair [2]string
		require.NoError(t, rows.Scan(&pair[0], &pair[1]))
		got = append(got, pair)
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, [][2]string{{"34360786944", "34359738368"}, {"34359738368", "34360786944"}}, got)
}

// The same round trip on both override routes, through a parent Deny.
func TestAnyRankInactive_OverrideRoundTrip(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	for _, r := range f.overrideRoutes(t, false) {
		t.Run(r.name, func(t *testing.T) {
			target := f.role(t, 0, 0)
			r.seed(t, target, arMutePair, 0)
			for _, step := range []struct {
				allow, deny int64
				want        arRow
			}{
				{arBit33, 0, arRow{inactive: arBit33, ok: true}},
				{arBit33, arBit18, arRow{deny: arBit18, inactive: arBit33, ok: true}},
				{arMutePair, 0, arRow{allow: arMutePair, ok: true}},
			} {
				w := arPut(ts, r.path, f.mgr.AccessToken, "role", target, step.allow, step.deny)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, step.want, r.row(t, target))
				assert.Equal(t, bitsJSON(step.allow), arOverrideAllow(t, w), "the response is the merged value")
			}
			rows, err := ts.DB.Query(`SELECT COALESCE(metadata->>'old_allow', '') FROM audit_log
				WHERE action LIKE '%override_updated' AND metadata->>'target_id' = $1 ORDER BY created_at`, target)
			require.NoError(t, err)
			defer func() { require.NoError(t, rows.Close()) }()
			var got []string
			for rows.Next() {
				var old string
				require.NoError(t, rows.Scan(&old))
				got = append(got, old)
			}
			require.NoError(t, rows.Err())
			assert.Equal(t, []string{"8590196736", "8589934592", "8589934592"}, got)
		})
	}
}

// LE: the owner may set a flag whose base permission is off.
func TestAnyRankInactive_OwnerSetsFlagWithBaseOff(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	w, name := f.postRole(f.owner.AccessToken, arBit35)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	id, created := f.createdRoleID(t, name)
	require.True(t, created)
	assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, id))
	assert.Equal(t, bitsJSON(arBit35), arRolePermissions(t, w))

	target := f.role(t, 0, 0)
	w = arPut(ts, channelOverridesPath(f.voiceID), f.owner.AccessToken, "role", target, arBit33, 0)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
}

// I13: an inactive flag never pairs with the same parent from another row, at
// any resolver entry point.
func TestAnyRankInactive_NoCrossRowPairing(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	resolver := arResolver(ts)
	ctx := context.Background()
	check := func(t *testing.T, userID, channelID string, has, lacks int64) {
		t.Helper()
		invalidatePermCache(t, ts, f.serverID, userID)
		var values []rbac.Permission
		if channelID == "" {
			p, err := resolver.ResolveServerPermissionsTx(ctx, ts.DB, f.serverID, userID)
			require.NoError(t, err)
			values = append(values, p)
		} else {
			tx, err := ts.DB.Begin()
			require.NoError(t, err)
			p, err := resolver.ResolveChannelPermissionsTx(ctx, tx, f.serverID, userID, channelID)
			require.NoError(t, tx.Rollback())
			require.NoError(t, err)
			values = append(values, p)
		}
		p, err := resolver.GetEffectivePermissions(ctx, f.serverID, userID, channelID)
		require.NoError(t, err)
		values = append(values, p)
		for i, v := range values {
			assert.Equal(t, rbac.Permission(has), v&rbac.Permission(has), "entry point %d lacks %d", i, has)
			assert.Zero(t, v&rbac.Permission(lacks), "entry point %d reports %d", i, lacks)
		}
	}
	endpoint := func(t *testing.T, token, path string, has, lacks int64) {
		t.Helper()
		v := effectivePermissions(t, getJSONMap(t, ts, path, token))
		assert.Equal(t, has, v&has, "%s lacks %d", path, has)
		assert.Zero(t, v&lacks, "%s reports %d", path, lacks)
	}

	m, _ := f.user(t, "arx", 3, arBit20)
	ts.AssignRoleToUser(t, f.serverID, m.ID, f.roleAt(t, 4, 0, arBit35))
	check(t, m.ID, "", arBit20, arBit35)
	check(t, m.ID, f.voiceID, arBit20, arBit35)
	endpoint(t, m.AccessToken, serverPermissionsPath(f.serverID), arBit20, arBit35)
	endpoint(t, m.AccessToken, channelPermissionsPath(f.voiceID), arBit20, arBit35)

	// A user row holding an inactive 33 beside a role granting 18.
	ts.AssignRoleToUser(t, f.serverID, m.ID, f.roleAt(t, 2, arBit18, 0))
	arSeedChannelRow(t, ts, f.voiceID, "user", m.ID, 0, arBit33)
	check(t, m.ID, f.voiceID, arBit18, arBit33)
	endpoint(t, m.AccessToken, channelPermissionsPath(f.voiceID), arBit18, arBit33)

	// A role holding an inactive 33 beside a user row allowing 18.
	n, _ := f.user(t, "arx", 0, 0)
	ts.AssignRoleToUser(t, f.serverID, n.ID, f.roleAt(t, 2, 0, arBit33))
	arSeedChannelRow(t, ts, f.voiceID, "user", n.ID, arBit18, 0)
	check(t, n.ID, f.voiceID, arBit18, arBit33)
	endpoint(t, n.AccessToken, channelPermissionsPath(f.voiceID), arBit18, arBit33)
}

// A Deny of a sub-bit is refused with its own 400, and nothing is written.
func TestSubPermissionDeny_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	for _, r := range f.overrideRoutes(t, false) {
		t.Run(r.name, func(t *testing.T) {
			target := f.role(t, 0, 0)
			for _, deny := range []int64{arBit33, arBit34, arBit35, arS} {
				arRequireBody(t, arPut(ts, r.path, f.owner.AccessToken, "role", target, 0, deny), http.StatusBadRequest, arDenyBody(deny))
				assert.False(t, r.row(t, target).ok)
			}
		})
	}
}

// Deny carrying an S bit beside a non-S bit still answers the 400, and
// invalid_bits names only the S bit; nothing is written.
// Kills: the deny check requiring the whole deny to sit inside S.
func TestSubPermissionDeny_MixedWithNonSBitRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	for _, r := range f.overrideRoutes(t, false) {
		t.Run(r.name, func(t *testing.T) {
			target := f.role(t, 0, 0)
			arRequireBody(t, arPut(ts, r.path, f.owner.AccessToken, "role", target, 0, arBit18|arBit33),
				http.StatusBadRequest, arDenyBody(arBit33))
			assert.False(t, r.row(t, target).ok, "the refused deny wrote a row")
		})
	}
}

// Deny-S on a text channel, a bulletin channel and a synced voice child
// answers the sub_permission_deny 400: not #452's catalog 400 and not the
// permissions_synced 409. The "before stage B" subtests send an allow that
// stage B refuses on these channel types (18|33), so only a deny check that
// runs first can answer the deny 400.
// Kills: the deny check moved after stage B or after the sync refusal.
func TestSubPermissionDeny_TextBulletinAndSyncedChildRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	target := f.role(t, 0, 0)
	textID := ts.CreateTestChannel(t, f.serverID, "ard-text")
	bulletinID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'ard-bulletin', 'bulletin')`, bulletinID, f.serverID)
	require.NoError(t, err)
	_, syncedChild := f.category(t, true)
	for name, channelID := range map[string]string{"text": textID, "bulletin": bulletinID, "synced voice child": syncedChild} {
		t.Run(name, func(t *testing.T) {
			arRequireBody(t, arPut(ts, channelOverridesPath(channelID), f.owner.AccessToken, "role", target, 0, arBit33),
				http.StatusBadRequest, arDenyBody(arBit33))
			assert.False(t, arChannelRow(t, ts, channelID, "role", target).ok, "the refused deny wrote a row")
		})
	}
	for name, channelID := range map[string]string{"text": textID, "bulletin": bulletinID} {
		t.Run(name+": before stage B", func(t *testing.T) {
			w := arPut(ts, channelOverridesPath(channelID), f.owner.AccessToken, "role", target, arMutePair, 0)
			require.Equal(t, http.StatusBadRequest, w.Code, "CONTROL: stage B refuses 18|33 here: %s", w.Body.String())
			require.NotContains(t, w.Body.String(), "sub_permission_deny", "CONTROL: the catalog 400, not the deny 400")
			arRequireBody(t, arPut(ts, channelOverridesPath(channelID), f.owner.AccessToken, "role", target, arMutePair, arBit33),
				http.StatusBadRequest, arDenyBody(arBit33))
			assert.False(t, arChannelRow(t, ts, channelID, "role", target).ok, "the refused deny wrote a row")
		})
	}
	// A delegated manager on the synced child: the sync conflict is theirs to
	// get (the control), and a deny carrying S still answers the 400 first.
	t.Run("a delegated manager on a synced child", func(t *testing.T) {
		d, roleID := f.user(t, "ardd", 10, arBit18)
		ts.CreateChannelOverride(t, syncedChild, "role", roleID, arBit30, 0)
		invalidatePermCache(t, ts, f.serverID, d.ID)
		w := arPut(ts, channelOverridesPath(syncedChild), d.AccessToken, "role", target, 0, arBit18)
		require.Equal(t, http.StatusConflict, w.Code, "CONTROL: a plain deny meets the sync conflict: %s", w.Body.String())
		arRequireBody(t, arPut(ts, channelOverridesPath(syncedChild), d.AccessToken, "role", target, 0, arBit33),
			http.StatusBadRequest, arDenyBody(arBit33))
	})
}

// Stage B (the catalog 400) answers on the pool before the in-transaction
// any-rank verdict, so an authorized non-admin manager sending 18|33 to a text
// or bulletin channel gets the catalog 400, not the any-rank 403. A delegated
// manager refused at R5 (no bit 18) gets the delegated 403, not the 400.
// Kills: stage B moved after the verdict; stage B answering before the
// delegated refusal.
func TestSubPermission_TextBulletinCatalog400OrdersAfterAuthorization(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	textID := ts.CreateTestChannel(t, f.serverID, "arc-text")
	bulletinID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'arc-bulletin', 'bulletin')`, bulletinID, f.serverID)
	require.NoError(t, err)
	target := f.role(t, 0, 0)

	t.Run("a non-admin manager gets the catalog 400", func(t *testing.T) {
		for _, channelID := range []string{textID, bulletinID} {
			w := arPut(ts, channelOverridesPath(channelID), f.mgr.AccessToken, "role", target, arMutePair, 0)
			requireCatalog400(t, w, bitsJSON(arMutePair))
			assert.False(t, arChannelRow(t, ts, channelID, "role", target).ok)
		}
	})
	t.Run("a delegated manager without 18 gets the delegated 403", func(t *testing.T) {
		d, roleID := f.user(t, "ardt", 10, int64(rbac.PermSendMessages))
		for _, channelID := range []string{textID, bulletinID} {
			ts.CreateChannelOverride(t, channelID, "role", roleID, arBit30, 0)
		}
		invalidatePermCache(t, ts, f.serverID, d.ID)
		for _, channelID := range []string{textID, bulletinID} {
			w := arPut(ts, channelOverridesPath(channelID), d.AccessToken, "role", target, arMutePair, 0)
			arRequireBody(t, w, http.StatusForbidden, arForbiddenBody)
			assert.False(t, arChannelRow(t, ts, channelID, "role", target).ok)
		}
	})
}

// The deny refusal runs before any database read: a channel or category that
// does not exist answers 400, not 404. A body without the deny is the control.
func TestSubPermissionDeny400BeforeAnyDBRead(t *testing.T) {
	ts, owner, member, _ := setupOwnerAndMember(t)
	missing := uuid.NewString()
	for _, path := range []string{channelOverridesPath(missing), categoryOverridesPath(missing)} {
		w := putOverride(ts, path, owner.AccessToken, member.ID, "0", bitsJSON(arBit33))
		arRequireBody(t, w, http.StatusBadRequest, arDenyBody(arBit33))
	}
	w := putOverride(ts, channelOverridesPath(missing), owner.AccessToken, member.ID, "0", "0")
	assert.Equal(t, http.StatusNotFound, w.Code, "CONTROL: the same missing channel without the deny is a 404")
}

// On a text or bulletin channel an unauthorized caller gets the existing 403,
// never a 400 that would reveal the type; the owner gets #452's catalog 400.
func TestSubPermission_TextAndBulletinChannelRefuseAfterAuthorization(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	textID := ts.CreateTestChannel(t, serverID, "ar-text")
	bulletinID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'ar-bulletin', 'bulletin')`, bulletinID, serverID)
	require.NoError(t, err)
	for _, channelID := range []string{textID, bulletinID} {
		w := putOverride(ts, channelOverridesPath(channelID), member.AccessToken, member.ID, bitsJSON(arMutePair), "0")
		arRequireBody(t, w, http.StatusForbidden, arForbiddenBody)
		requireCatalog400(t, putOverride(ts, channelOverridesPath(channelID), owner.AccessToken, member.ID, bitsJSON(arMutePair), "0"),
			bitsJSON(arMutePair))
	}
}

// Security#71 G1 gaps: invalid_bits is exactly the changed flags (two at once,
// or one changed beside an unchanged stored flag), a flag set while its base
// permission is off is a set, and the verdict does not read which of Manage
// Roles and Manage Channels the actor holds.

// invalid_bits holds every changed flag and no unchanged one, on role writes
// and on both override upserts, and nothing is written.
// Kills: the verdict reporting only the lowest changed bit; reporting the whole
// requested S instead of the changed set.
func TestAnyRankVerdict_InvalidBitsIsTheChangedSet(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	both := arBit33 | arBit34
	setBoth := arBit18 | arBit19 | both

	w, name := f.postRole(f.mgr.AccessToken, setBoth)
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(both))
	_, created := f.createdRoleID(t, name)
	assert.False(t, created, "the refused create wrote a role")

	for _, tc := range []struct {
		name                 string
		live, inactive, next int64
		want                 int64
	}{
		{"two flags set at once", 0, 0, setBoth, both},
		{"one cleared and one set", arMutePair, 0, arBit18 | arBit19 | arBit34, both},
		{"one set beside an unchanged live flag", arMutePair, 0, arMutePair | arBit19 | arBit34, arBit34},
		{"one set beside an unchanged inactive flag", 0, arBit35, arBit19 | arBit34 | arBit35, arBit34},
		{"one inactive flag cleared and one set", 0, arBit35, arBit19 | arBit34, arBit34 | arBit35},
	} {
		t.Run("role/"+tc.name, func(t *testing.T) {
			roleID := f.role(t, tc.live, tc.inactive)
			arRequireBody(t, f.patchRole(f.mgr.AccessToken, roleID, tc.next), http.StatusForbidden, arAnyRankBody(tc.want))
			assert.Equal(t, [2]int64{tc.live, tc.inactive}, f.roleBits(t, roleID), "the row changed")
		})
	}

	for _, r := range f.overrideRoutes(t, true) {
		t.Run(r.name+"/two flags set at once", func(t *testing.T) {
			target := f.role(t, 0, 0)
			arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, setBoth, 0), http.StatusForbidden, arAnyRankBody(both))
			assert.False(t, r.row(t, target).ok, "nothing written")
		})
		t.Run(r.name+"/one set beside an unchanged stored flag", func(t *testing.T) {
			target := f.role(t, 0, 0)
			r.seed(t, target, arMutePair, 0)
			arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, arMutePair|arBit19|arBit34, 0),
				http.StatusForbidden, arAnyRankBody(arBit34))
			assert.Equal(t, arRow{allow: arMutePair, ok: true}, r.row(t, target), "the row changed")
		})
	}
}

// A non-admin who sets a flag whose base permission is off (it would land only
// in inactive_any_rank) is refused on CreateRole, UpdateRole and both override
// upserts, and who clears an inactive flag is refused on both upserts.
// Kills: the verdict reading the live column only (merged value not compared).
func TestAnyRankVerdict_BaseOffSetAndInactiveClearRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	w, name := f.postRole(f.mgr.AccessToken, arBit35)
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit35))
	_, created := f.createdRoleID(t, name)
	assert.False(t, created, "the refused create wrote a role")

	roleID := f.role(t, 0, 0)
	arRequireBody(t, f.patchRole(f.mgr.AccessToken, roleID, arBit35), http.StatusForbidden, arAnyRankBody(arBit35))
	assert.Equal(t, [2]int64{0, 0}, f.roleBits(t, roleID), "the row changed")

	for _, r := range f.overrideRoutes(t, true) {
		t.Run(r.name+"/set with the base off", func(t *testing.T) {
			target := f.role(t, 0, 0)
			arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, arBit33, 0), http.StatusForbidden, arAnyRankBody(arBit33))
			assert.False(t, r.row(t, target).ok, "nothing written")
		})
		t.Run(r.name+"/clear an inactive flag", func(t *testing.T) {
			target := f.role(t, 0, 0)
			r.seed(t, target, 0, arBit33)
			arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, arBit18, 0), http.StatusForbidden, arAnyRankBody(arBit33))
			assert.Equal(t, arRow{inactive: arBit33, ok: true}, r.row(t, target), "the row changed")
		})
	}
}

// An actor with Manage Channels and no Manage Roles is refused on the override
// upserts, the override delete and sync enable; an actor with Manage Roles and
// no Manage Channels is refused on the role writes. Each holds the parents.
// Kills: the verdict skipped for an actor holding only one of the two.
func TestAnyRankVerdict_SinglePermissionActorsRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	channelsOnly, _ := f.user(t, "arc", 10, int64(rbac.PermManageChannels)|arBit18)
	rolesOnly, _ := f.user(t, "arr", 10, int64(rbac.PermManageRoles)|arBit20)

	for _, r := range f.overrideRoutes(t, true) {
		t.Run("channels only/"+r.name+" upsert", func(t *testing.T) {
			target := f.role(t, 0, 0)
			arRequireBody(t, arPut(ts, r.path, channelsOnly.AccessToken, "role", target, arMutePair, 0), http.StatusForbidden, arAnyRankBody(arBit33))
			assert.False(t, r.row(t, target).ok, "nothing written")
		})
	}

	t.Run("channels only/override delete", func(t *testing.T) {
		target := f.role(t, 0, 0)
		id := orSeed(t, ts, ogChannelParent, f.voiceID, target, arMutePair, 0, 0)
		arRequireBody(t, orDelete(ts, channelOverridePath(f.voiceID, id), channelsOnly.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
		assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
	})

	t.Run("channels only/sync enable", func(t *testing.T) {
		categoryID := createTestCategory(t, ts, f.serverID, "ar-cat-"+arTag())
		channelID := ts.CreateVoiceChannel(t, f.serverID, "ar-sync")
		assignChannelToCategory(t, ts, channelID, categoryID, false)
		target := f.role(t, 0, 0)
		orSeed(t, ts, ogChannelParent, channelID, target, arMutePair, 0, 0)
		arRequireBody(t, orSetSync(ts, channelID, channelsOnly.AccessToken, true), http.StatusForbidden, arAnyRankBody(arBit33))
		assert.False(t, orSynced(t, ts, channelID))
		assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, channelID, "role", target))
	})

	t.Run("roles only/role writes", func(t *testing.T) {
		w, name := f.postRole(rolesOnly.AccessToken, arMovePair)
		arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit35))
		_, created := f.createdRoleID(t, name)
		assert.False(t, created, "the refused create wrote a role")

		roleID := f.role(t, arBit20, 0)
		arRequireBody(t, f.patchRole(rolesOnly.AccessToken, roleID, arMovePair), http.StatusForbidden, arAnyRankBody(arBit35))
		assert.Equal(t, [2]int64{arBit20, 0}, f.roleBits(t, roleID), "the row changed")
	})
}

// An UpdateRole that SETS a flag is refused with the same body below and above
// the capture bound, and never reports capture_channel_limit.
// Kills: the any-rank branch dropped from preCheckRoleMutation for a set (the
// busy server's refusal becomes PrepareCapture's 500).
func TestAnyRankVerdict_UpdateRoleSetRefusalDoesNotDiscloseVoiceOccupancy(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	quiet := newARFixture(t, ts, false)
	busy := newARFixture(t, ts, false)
	(&denialFixture{ts: ts, serverID: quiet.serverID}).seedOccupiedVoiceChannels(t, 1)
	(&denialFixture{ts: ts, serverID: busy.serverID}).seedOccupiedVoiceChannels(t, presenceCaptureFanOutBound+1)

	logs := ts.CaptureLogs(t)
	busyOwner := busy.patchRole(busy.owner.AccessToken, busy.role(t, 0, 0), arBit18)
	require.Equal(t, http.StatusInternalServerError, busyOwner.Code,
		"control: the busy server must cross the capture bound: %s", busyOwner.Body.String())
	require.Contains(t, logs.String(), "capture_channel_limit", "control: the capture bound refused it")

	logs = ts.CaptureLogs(t)
	quietRole, busyRole := quiet.role(t, arBit20, 0), busy.role(t, arBit20, 0)
	quietRec := quiet.patchRole(quiet.mgr.AccessToken, quietRole, arMovePair)
	busyRec := busy.patchRole(busy.mgr.AccessToken, busyRole, arMovePair)
	arRequireBody(t, quietRec, http.StatusForbidden, arAnyRankBody(arBit35))
	arRequireBody(t, busyRec, http.StatusForbidden, arAnyRankBody(arBit35))
	assert.Equal(t, quietRec.Body.String(), busyRec.Body.String(), "byte-identical refusals")
	assert.Equal(t, [2]int64{arBit20, 0}, quiet.roleBits(t, quietRole), "nothing written")
	assert.Equal(t, [2]int64{arBit20, 0}, busy.roleBits(t, busyRole), "nothing written")
	assert.NotContains(t, logs.String(), "capture_channel_limit", "no request crossed the capture bound")
}

// arUnheldBit is the lowest voice-overridable non-S bit userID does not hold at
// server scope (and that is not bit 30, which the delegated fixtures hold).
func arUnheldBit(t *testing.T, f arFixture, userID string) int64 {
	t.Helper()
	perms, err := arResolver(f.ts).ResolveServerPermissionsTx(context.Background(), f.ts.DB, f.serverID, userID)
	require.NoError(t, err)
	free := int64(rbac.VoiceChannelOverridablePermissions) &^ arS &^ arBit30 &^ int64(perms)
	require.NotZero(t, free)
	return free & -free
}

// §7.1 order, clear direction: a request that drops a stored S flag together
// with a bit the manager lacks gets the escalation 403 on every route, and
// nothing is written. Kills: the verdict answering before the escalation check
// when S is cleared.
func TestAnyRankVerdict_EscalationAnswersFirst_ClearDirection(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	x := arUnheldBit(t, f, f.mgr.ID)

	roleID := f.role(t, arMovePair, 0)
	arRequireBody(t, f.patchRole(f.mgr.AccessToken, roleID, x|arBit20), http.StatusForbidden, arEscalationBody)
	assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, roleID))

	for _, r := range f.overrideRoutes(t, true) {
		target := f.role(t, 0, 0)
		r.seed(t, target, arMutePair, 0)
		arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, x|arBit18, 0), http.StatusForbidden, arEscalationBody)
		assert.Equal(t, arRow{allow: arMutePair, ok: true}, r.row(t, target), "%s: the row is unchanged", r.name)
	}
}

// §7.1 order, inactive set: an S bit whose parent is off is a change of S too,
// so it still gets the escalation 403 first.
func TestAnyRankVerdict_EscalationAnswersFirst_InactiveFlag(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	x := arUnheldBit(t, f, f.mgr.ID)

	roleID := f.role(t, 0, 0)
	arRequireBody(t, f.patchRole(f.mgr.AccessToken, roleID, x|arBit35), http.StatusForbidden, arEscalationBody)
	assert.Equal(t, [2]int64{0, 0}, f.roleBits(t, roleID))

	for _, r := range f.overrideRoutes(t, true) {
		target := f.role(t, 0, 0)
		arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, x|arBit33, 0), http.StatusForbidden, arEscalationBody)
		assert.False(t, r.row(t, target).ok, "%s: nothing written", r.name)
	}
}

// §7.1 order on the delegated upsert: an unheld non-S bit plus a change of S
// gets #452's delegated 403, not the any-rank 403, on both branches.
func TestAnyRankVerdict_DelegatedEscalationAnswersFirst(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	t.Run("ordinary branch", func(t *testing.T) {
		d := f.delegatedManager(t, arMutePair)
		x := arUnheldBit(t, f, d.ID)
		low := f.roleAt(t, 1, 0, 0)
		w := arPut(ts, channelOverridesPath(f.voiceID), d.AccessToken, "role", low, x|arMutePair, 0)
		arRequireBody(t, w, http.StatusForbidden, arForbiddenBody)
		assert.False(t, arChannelRow(t, ts, f.voiceID, "role", low).ok)
	})
	t.Run("supersession branch", func(t *testing.T) {
		m := f.delegatedManager(t, arTempMove|arMutePair)
		x := arUnheldBit(t, f, m.ID)
		target, _ := f.user(t, "arx", 0, 0)
		_, err := ts.DB.Exec(`INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, inactive_any_rank, is_temporary, temporary_reason, granted_at)
			VALUES ($1, $2, 'user', $3, $4, 0, 0, TRUE, 'move_granted', NOW())`, uuid.NewString(), f.voiceID, target.ID, arTempMove)
		require.NoError(t, err)
		w := arPut(ts, channelOverridesPath(f.voiceID), m.AccessToken, "user", target.ID, arTempMove|x|arBit33, 0)
		arRequireBody(t, w, http.StatusForbidden, arForbiddenBody)
		assert.Equal(t, arRow{allow: arTempMove, ok: true}, arChannelRow(t, ts, f.voiceID, "user", target.ID))
	})
}

// A non-admin re-saving a role with S exactly as stored gets 200 whatever else
// changes, including nothing, and an inactive flag stays inactive.
func TestAnyRankResave_NonAdminRole_SUnchanged(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	t.Run("inactive flag, base off, another bit added", func(t *testing.T) {
		roleID := f.role(t, 0, arBit35)
		w := f.patchRole(f.mgr.AccessToken, roleID, arBit35|arBit19)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, [2]int64{arBit19, arBit35}, f.roleBits(t, roleID))
	})
	t.Run("identical value, live flag", func(t *testing.T) {
		roleID := f.role(t, arMovePair, 0)
		w := f.patchRole(f.mgr.AccessToken, roleID, arMovePair)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, roleID))
	})
	t.Run("identical value, inactive flag", func(t *testing.T) {
		roleID := f.role(t, 0, arBit35)
		w := f.patchRole(f.mgr.AccessToken, roleID, arBit35)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, roleID))
	})
}

// A stale request on an override upsert: older than the stored S, the 403 and
// the row keeps the stored value, for a server-scope manager on both routes and
// for a delegated manager on the ordinary branch.
func TestAnyRankVerdict_StaleOverrideUpserts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	for _, r := range f.overrideRoutes(t, true) {
		t.Run(r.name+"/clears an inactive-only flag", func(t *testing.T) {
			target := f.role(t, 0, 0)
			r.seed(t, target, 0, arBit33)
			arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, 0, 0), http.StatusForbidden, arAnyRankBody(arBit33))
			assert.Equal(t, arRow{inactive: arBit33, ok: true}, r.row(t, target))
		})
		t.Run(r.name+"/sets a flag the stored row lacks", func(t *testing.T) {
			target := f.role(t, 0, 0)
			r.seed(t, target, arBit18, 0)
			arRequireBody(t, arPut(ts, r.path, f.mgr.AccessToken, "role", target, arMutePair, 0), http.StatusForbidden, arAnyRankBody(arBit33))
			assert.Equal(t, arRow{allow: arBit18, ok: true}, r.row(t, target))
		})
	}
	t.Run("delegated manager sets a flag the stored row lacks", func(t *testing.T) {
		d := f.delegatedManager(t, arMutePair)
		target := f.roleAt(t, 1, 0, 0)
		arSeedChannelRow(t, ts, f.voiceID, "role", target, arBit18, 0)
		arRequireBody(t, arPut(ts, channelOverridesPath(f.voiceID), d.AccessToken, "role", target, arMutePair, 0),
			http.StatusForbidden, arAnyRankBody(arBit33))
		assert.Equal(t, arRow{allow: arBit18, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
	})
}
