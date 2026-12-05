//go:build integration

package rbac_test

// Security#71 Task 1.3: the grant gate compares merged values (D-P2, D-P32,
// LD), so it asks for a factor when a flag is set, whether its base
// permission is on or off, and never when a base permission is turned on or
// off or a flag is cleared. Copies onto synced children never prompt (LF).
// Bits 33-35 reach the override request arm again (D-P3), so its pins return.
// #452's delegated R4 and R5 leave the any-rank bits to the verdict (D-P28).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// agFixture is arFixture with the owner and mgr enrolled (mgr is the non-admin
// holding Manage Roles, Manage Channels and every parent), plus plain, an
// unenrolled member holding the same permissions at the same position.
type agFixture struct {
	arFixture
	plain testhelpers.TestUser
}

func newAGFixture(t *testing.T, ts *testhelpers.TestServer, enforcing bool) agFixture {
	t.Helper()
	f := agFixture{arFixture: newARFixture(t, ts, enforcing)}
	for _, id := range []string{f.owner.ID, f.mgr.ID} {
		rgEnrollWebAuthn(t, ts.DB, id)
		invalidatePermCache(t, ts, f.serverID, id)
	}
	f.plain, _ = f.user(t, "agp", 10, arMgrPerms)
	return f
}

// newOGVoiceFixture is newOGFixture with a voice channel and a voice synced
// child, so an allow carrying bits 18 and 33 passes both routes' per-type
// catalog and the category copy keeps it.
func newOGVoiceFixture(t *testing.T, ts *testhelpers.TestServer, enforcing, enrolled bool) ogFixture {
	t.Helper()
	f := ogFixture{rgFixture: newRGFixture(t, ts, enforcing, enrolled)}
	f.channelID = ts.CreateVoiceChannel(t, f.serverID, "gated-voice")
	f.categoryID = createTestCategory(t, ts, f.serverID, "gated-category")
	f.childID = ts.CreateVoiceChannel(t, f.serverID, "synced-voice-child")
	assignChannelToCategory(t, ts, f.childID, f.categoryID, true)
	return f
}

func agWithCode(body map[string]any, code string) map[string]any {
	if code != "" {
		body["mfa_code"] = code
	}
	return body
}

func (f agFixture) patch(token, roleID string, perms int64, code string) *httptest.ResponseRecorder {
	return f.ts.DoRequest(http.MethodPatch, rolePath(f.serverID, roleID),
		agWithCode(map[string]any{"permissions": bitsJSON(perms)}, code), testhelpers.AuthHeaders(token))
}

// post creates a role named uniquely and returns the response and the name.
func (f agFixture) post(token string, perms int64, code string) (*httptest.ResponseRecorder, string) {
	name := "ag-new-" + arTag()
	return f.ts.DoRequest(http.MethodPost, rolesPath(f.serverID),
		agWithCode(map[string]any{"name": name, "permissions": bitsJSON(perms)}, code), testhelpers.AuthHeaders(token)), name
}

func agPut(ts *testhelpers.TestServer, path, token, targetID string, allow, deny int64, code string) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPut, path, agWithCode(map[string]any{
		"target_type": "role", "target_id": targetID, "allow": bitsJSON(allow), "deny": bitsJSON(deny),
	}, code), testhelpers.AuthHeaders(token))
}

// agClassify classifies a gated answer whose success status is ok.
func agClassify(ok int, w *httptest.ResponseRecorder) string {
	return classifyRoleGate(roleGateRoute{okStatus: ok}, w)
}

// agSeed writes one override row by direct SQL: allow, deny and the inactive
// column.
func agSeed(t *testing.T, ts *testhelpers.TestServer, parent ogParent, parentID, targetID string, allow, deny, inactive int64) {
	t.Helper()
	_, err := ts.DB.Exec(fmt.Sprintf(`INSERT INTO %s (id, %s, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES (gen_random_uuid(), $1, 'role', $2, $3, $4, $5)`, parent.table, parent.column),
		parentID, targetID, allow, deny, inactive)
	require.NoError(t, err)
}

// agRoute is one override route on an agFixture: the voice channel, or a
// category with a voice synced child.
type agRoute struct {
	name, path, parentID, childID string
	parent                        ogParent
	purpose                       stepup.Purpose
}

func (f agFixture) routes(t *testing.T) []agRoute {
	t.Helper()
	categoryID, childID := f.category(t, true)
	return []agRoute{
		{
			name: "voice channel", path: channelOverridesPath(f.voiceID), parentID: f.voiceID,
			parent: ogChannelParent, purpose: stepup.PurposeChannelOverrideUpsert,
		},
		{
			name: "category", path: categoryOverridesPath(categoryID), parentID: categoryID, childID: childID,
			parent: ogCategoryParent, purpose: stepup.PurposeCategoryOverrideUpsert,
		},
	}
}

func (r agRoute) row(t *testing.T, ts *testhelpers.TestServer, targetID string) arRow {
	t.Helper()
	return arReadRow(t, ts, r.parent.table, r.parent.column, r.parentID, "role", targetID)
}

// Adding 35 to a role holding 20, or creating a role holding 20|35, asks for
// a factor on an enforcing server and lands with one.
// Kills: S out of dangerousGrantPermissions.
func TestAnyRankGate_RoleAddBit35(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	roleID := f.role(t, arBit20, 0)
	require.Equal(t, rgRequired, agClassify(http.StatusOK, f.patch(f.owner.AccessToken, roleID, arMovePair, "")))
	assert.Equal(t, [2]int64{arBit20, 0}, f.roleBits(t, roleID), "the refusal wrote nothing")
	token := rgMintToken(t, ts.DB, f.owner.ID, stepup.PurposeRoleUpdate)
	require.Equal(t, rgOK, agClassify(http.StatusOK, f.patch(f.owner.AccessToken, roleID, arMovePair, token)))
	assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, roleID))

	w, name := f.post(f.owner.AccessToken, arMovePair, "")
	require.Equal(t, rgRequired, agClassify(http.StatusCreated, w))
	_, created := f.createdRoleID(t, name)
	assert.False(t, created, "the refusal wrote nothing")
	token = rgMintToken(t, ts.DB, f.owner.ID, stepup.PurposeRoleCreate)
	w, name = f.post(f.owner.AccessToken, arMovePair, token)
	require.Equal(t, rgOK, agClassify(http.StatusCreated, w))
	id, created := f.createdRoleID(t, name)
	require.True(t, created)
	assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, id))
}

// A role the migration backfilled with 20|35, re-sent with another bit added,
// newly sets no flag.
// Kills: the gate computed on the request alone (grantsDangerous(0, next)).
func TestAnyRankGate_ResaveBackfilledRoleDoesNotPrompt(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	send := int64(rbac.PermSendMessages)
	roleID := f.role(t, arMovePair, 0)
	w := f.patch(f.owner.AccessToken, roleID, arMovePair|send, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, [2]int64{arMovePair | send, 0}, f.roleBits(t, roleID))
}

// Allowing 18|33 on both override routes asks for a factor, lands with one,
// and the same allow re-sent asks for nothing.
func TestAnyRankGate_OverrideAllow18And33(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	for _, r := range f.routes(t) {
		t.Run(r.name, func(t *testing.T) {
			target := f.role(t, 0, 0)
			w := agPut(ts, r.path, f.owner.AccessToken, target, arMutePair, 0, "")
			require.Equal(t, rgRequired, agClassify(http.StatusOK, w))
			assert.False(t, r.row(t, ts, target).ok, "the refusal wrote nothing")

			token := rgMintToken(t, ts.DB, f.owner.ID, r.purpose)
			require.Equal(t, rgOK, agClassify(http.StatusOK, agPut(ts, r.path, f.owner.AccessToken, target, arMutePair, 0, token)))
			assert.Equal(t, arRow{allow: arMutePair, ok: true}, r.row(t, ts, target))

			w = agPut(ts, r.path, f.owner.AccessToken, target, arMutePair, 0, "")
			require.Equal(t, rgOK, agClassify(http.StatusOK, w), "the same allow re-sent sets no flag")
			assert.Equal(t, arRow{allow: arMutePair, ok: true}, r.row(t, ts, target))
			if r.childID != "" {
				assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, r.childID, "role", target))
			}
		})
	}
}

// LD, D-P32: setting a flag whose base permission is off asks for a factor
// too, and lands in the inactive column.
// Kills: the gate run on the live half of the request.
func TestAnyRankGate_SetWhileBaseOffPrompts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	roleID := f.role(t, 0, 0)
	require.Equal(t, rgRequired, agClassify(http.StatusOK, f.patch(f.owner.AccessToken, roleID, arBit35, "")))
	assert.Equal(t, [2]int64{0, 0}, f.roleBits(t, roleID), "the refusal wrote nothing")
	token := rgMintToken(t, ts.DB, f.owner.ID, stepup.PurposeRoleUpdate)
	require.Equal(t, rgOK, agClassify(http.StatusOK, f.patch(f.owner.AccessToken, roleID, arBit35, token)))
	assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, roleID))

	target := f.role(t, 0, 0)
	path := channelOverridesPath(f.voiceID)
	require.Equal(t, rgRequired, agClassify(http.StatusOK, agPut(ts, path, f.owner.AccessToken, target, arBit33, 0, "")))
	assert.False(t, arChannelRow(t, ts, f.voiceID, "role", target).ok, "the refusal wrote nothing")
	token = rgMintToken(t, ts.DB, f.owner.ID, stepup.PurposeChannelOverrideUpsert)
	require.Equal(t, rgOK, agClassify(http.StatusOK, agPut(ts, path, f.owner.AccessToken, target, arBit33, 0, token)))
	assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
}

// A create is a second way to set 35 while Move is off: a new role holding 35
// alone asks for a factor on an enforcing server, and lands in the inactive
// column with one.
// Kills: the create path skipping the gate for a flag whose base is off.
func TestAnyRankGate_CreateWithFlagWhileBaseOffPrompts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	w, name := f.post(f.owner.AccessToken, arBit35, "")
	require.Equal(t, rgRequired, agClassify(http.StatusCreated, w))
	_, created := f.createdRoleID(t, name)
	assert.False(t, created, "the refusal wrote nothing")
	token := rgMintToken(t, ts.DB, f.owner.ID, stepup.PurposeRoleCreate)
	w, name = f.post(f.owner.AccessToken, arBit35, token)
	require.Equal(t, rgOK, agClassify(http.StatusCreated, w))
	id, created := f.createdRoleID(t, name)
	require.True(t, created)
	assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, id))
}

// Re-saving a role that holds 35 inactive (Move off) newly sets nothing: the
// owner asks for no factor, with the same bits or with another bit added.
// Kills: the prior read on the live column only (an inactive flag counted as
// absent, so the re-save prompts).
func TestAnyRankGate_ResaveInactiveFlagDoesNotPrompt(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	send := int64(rbac.PermSendMessages)
	roleID := f.role(t, 0, arBit35)
	for _, step := range []struct {
		perms int64
		want  [2]int64
	}{
		{arBit35, [2]int64{0, arBit35}},
		{arBit35 | send, [2]int64{send, arBit35}},
	} {
		w := f.patch(f.owner.AccessToken, roleID, step.perms, "")
		require.Equal(t, rgOK, agClassify(http.StatusOK, w), "PATCH %d: %s", step.perms, w.Body.String())
		assert.Equal(t, step.want, f.roleBits(t, roleID))
	}
}

// The delegated upsert path reads the same gate: an enrolled delegated manager
// holding 18 turns Mute on and off over a row storing 33 on an enforcing
// server and is never prompted.
// Kills: decideDelegatedUpsertTx counting an inactive or live 33 as newly set.
func TestAnyRankGate_DelegatedBaseToggleNeverPrompts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	d := f.delegatedManager(t, arBit18)
	rgEnrollWebAuthn(t, ts.DB, d.ID)
	invalidatePermCache(t, ts, f.serverID, d.ID)
	target := f.role(t, 0, 0)
	agSeed(t, ts, ogChannelParent, f.voiceID, target, arMutePair, 0, 0)
	path := channelOverridesPath(f.voiceID)
	for _, step := range []struct {
		allow int64
		want  arRow
	}{
		{arBit33, arRow{inactive: arBit33, ok: true}},
		{arMutePair, arRow{allow: arMutePair, ok: true}},
	} {
		w := agPut(ts, path, d.AccessToken, target, step.allow, 0, "")
		require.Equal(t, rgOK, agClassify(http.StatusOK, w), "PUT %d: %s", step.allow, w.Body.String())
		assert.Equal(t, step.want, arChannelRow(t, ts, f.voiceID, "role", target))
	}
}

// LC, LD, Review Focus 1: an enrolled non-admin turns a base permission on and
// off over a set flag with no code. An unenrolled one is refused by the
// route's own permission (RS5) before any gate, as today (§7.1); on a server
// that does not enforce it gets ok (TestAnyRankGate_NonEnforcingNeverPrompts).
// Kills: the prior read on the live column only (turning the base permission
// on newly confers the flag and prompts).
func TestAnyRankGate_BasePermissionToggleNeverPrompts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	roleID := f.role(t, 0, arBit35)
	for _, step := range []struct {
		perms int64
		want  [2]int64
	}{
		{arMovePair, [2]int64{arMovePair, 0}},
		{arBit35, [2]int64{0, arBit35}},
	} {
		w := f.patch(f.mgr.AccessToken, roleID, step.perms, "")
		require.Equal(t, rgOK, agClassify(http.StatusOK, w), "PATCH %d", step.perms)
		assert.Equal(t, step.want, f.roleBits(t, roleID))
	}

	target := f.role(t, 0, 0)
	agSeed(t, ts, ogChannelParent, f.voiceID, target, 0, 0, arBit33)
	path := channelOverridesPath(f.voiceID)
	for _, step := range []struct {
		allow, deny int64
		want        arRow
	}{
		{arMutePair, 0, arRow{allow: arMutePair, ok: true}},
		{arBit33, arBit18, arRow{deny: arBit18, inactive: arBit33, ok: true}},
	} {
		w := agPut(ts, path, f.mgr.AccessToken, target, step.allow, step.deny, "")
		require.Equal(t, rgOK, agClassify(http.StatusOK, w), "PUT %d/%d", step.allow, step.deny)
		assert.Equal(t, step.want, arChannelRow(t, ts, f.voiceID, "role", target))
	}

	require.Equal(t, rgEnrollment, agClassify(http.StatusOK, f.patch(f.plain.AccessToken, roleID, arMovePair, "")))
	assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, roleID))
	require.Equal(t, rgEnrollment, agClassify(http.StatusOK, agPut(ts, path, f.plain.AccessToken, target, arMutePair, 0, "")))
	assert.Equal(t, arRow{deny: arBit18, inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
}

// Clearing a flag from a role, whatever its base state, confers nothing. The
// role gate has no early exit, so each case reaches grantsDangerous; each is
// its own subtest, so each fails on its own when the gate compares a change.
func TestAnyRankGate_ClearNeverPrompts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	for _, c := range []struct {
		name           string
		live, inactive int64
		next           int64
		want           [2]int64
	}{
		{"a live flag", arMovePair, 0, arBit20, [2]int64{arBit20, 0}},
		{"an inactive flag", 0, arBit35, 0, [2]int64{0, 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			roleID := f.role(t, c.live, c.inactive)
			w := f.patch(f.owner.AccessToken, roleID, c.next, "")
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, c.want, f.roleBits(t, roleID))
		})
	}
}

// The same on both override routes (D-P32): the enrolled owner, with no code,
// clears 33 from a row storing 33|34 live and from a row storing 33|34
// inactive. Each request keeps 34, so its allow holds a dangerous bit and the
// gate reads the prior and compares. A synced voice child takes the category's
// copy.
// Kills: the override gate comparing a change of S rather than a new grant
// (clearing counts as conferring).
func TestAnyRankGate_OverrideClearNeverPrompts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	liveSeed := arBit18 | arBit19 | arBit33 | arBit34
	for _, r := range f.routes(t) {
		for _, c := range []struct {
			what                  string
			allow, inactive, next int64
			want                  arRow
		}{
			{"a live flag", liveSeed, 0, arBit18 | arBit19 | arBit34, arRow{allow: arBit18 | arBit19 | arBit34, ok: true}},
			{"an inactive flag", 0, arBit33 | arBit34, arBit34, arRow{inactive: arBit34, ok: true}},
		} {
			t.Run(r.name+", "+c.what, func(t *testing.T) {
				target := f.role(t, 0, 0)
				agSeed(t, ts, r.parent, r.parentID, target, c.allow, 0, c.inactive)
				w := agPut(ts, r.path, f.owner.AccessToken, target, c.next, 0, "")
				require.Equal(t, rgOK, agClassify(http.StatusOK, w), "clearing 33 never prompts")
				assert.Equal(t, c.want, r.row(t, ts, target))
				if r.childID != "" {
					assert.Equal(t, c.want, arChannelRow(t, ts, r.childID, "role", target), "the synced child's copy")
				}
			})
		}
	}
}

// LF, Review Focus 5: a category re-save whose sync copy gives a synced child
// a flag it lacked asks for nothing, from the owner or from a Manage Channels
// holder who is not an Administrator. Writing the category row itself still
// takes the request arm.
// Kills: categoryCopyFires counting S.
func TestAnyRankGate_CategoryCopyNeverPrompts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)

	t.Run("a voice child takes the copy", func(t *testing.T) {
		categoryID, childID := f.category(t, true)
		target := f.role(t, 0, 0)
		agSeed(t, ts, ogCategoryParent, categoryID, target, arMutePair, 0, 0)
		for _, actor := range []testhelpers.TestUser{f.owner, f.mgr} {
			_, err := ts.DB.Exec(`DELETE FROM channel_permission_overrides WHERE channel_id = $1`, childID)
			require.NoError(t, err)
			w := agPut(ts, categoryOverridesPath(categoryID), actor.AccessToken, target, arMutePair, 0, "")
			require.Equal(t, rgOK, agClassify(http.StatusOK, w), "re-send by %s", actor.ID)
			assert.Equal(t, arRow{allow: arMutePair, ok: true}, arCategoryRow(t, ts, categoryID, "role", target))
			assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, childID, "role", target))
		}
	})

	t.Run("an inactive flag", func(t *testing.T) {
		categoryID, childID := f.category(t, true)
		target := f.role(t, 0, 0)
		agSeed(t, ts, ogCategoryParent, categoryID, target, 0, arBit18, arBit33)
		w := agPut(ts, categoryOverridesPath(categoryID), f.owner.AccessToken, target, arBit33, arBit18, "")
		require.Equal(t, rgOK, agClassify(http.StatusOK, w))
		assert.Equal(t, arRow{deny: arBit18, inactive: arBit33, ok: true}, arCategoryRow(t, ts, categoryID, "role", target))
		assert.Equal(t, arRow{deny: arBit18, inactive: arBit33, ok: true}, arChannelRow(t, ts, childID, "role", target),
			"the copy carries the inactive column")
	})

	t.Run("a text child gets no bit of S", func(t *testing.T) {
		for _, seed := range []arRow{{allow: arMutePair}, {deny: arBit18, inactive: arBit33}} {
			categoryID := createTestCategory(t, ts, f.serverID, "ag-cat-"+arTag())
			childID := ts.CreateTestChannel(t, f.serverID, "ag-text-child")
			assignChannelToCategory(t, ts, childID, categoryID, true)
			target := f.role(t, 0, 0)
			agSeed(t, ts, ogCategoryParent, categoryID, target, seed.allow, seed.deny, seed.inactive)
			w := agPut(ts, categoryOverridesPath(categoryID), f.owner.AccessToken, target, seed.allow|seed.inactive, seed.deny, "")
			require.Equal(t, rgOK, agClassify(http.StatusOK, w), "seed %+v", seed)
			child := arChannelRow(t, ts, childID, "role", target)
			assert.Zero(t, (child.allow|child.inactive)&arS, "seed %+v: the text child holds no bit of S", seed)
		}
	})

	t.Run("the request arm still fires", func(t *testing.T) {
		categoryID, childID := f.category(t, true)
		target := f.role(t, 0, 0)
		agSeed(t, ts, ogCategoryParent, categoryID, target, arBit18, 0, 0)
		agSeed(t, ts, ogChannelParent, childID, target, arBit18, 0, 0)
		w := agPut(ts, categoryOverridesPath(categoryID), f.owner.AccessToken, target, arMutePair, 0, "")
		require.Equal(t, rgRequired, agClassify(http.StatusOK, w))
		assert.Equal(t, arRow{allow: arBit18, ok: true}, arCategoryRow(t, ts, categoryID, "role", target))
	})
}

// LF on an enforcing server: an enrolled Manage Channels holder who is not an
// Administrator, with no code, deletes a category row whose cascade removes 33
// from a synced child, and turns sync on where the copy-in brings 33 onto a
// channel with no own S. Both answer 200 with no step-up; the non-enforcing
// halves are TestAnyRankVerdict_CategoryOverrideDelete and
// TestAnyRankVerdict_SyncEnable.
// Kills: the verdict counting the S a copy removes or brings.
func TestAnyRankGate_CopyCascadesNeverPromptOrRefuse(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)

	t.Run("a category delete whose cascade removes 33", func(t *testing.T) {
		categoryID, childID := f.category(t, true)
		target := f.role(t, 0, 0)
		overrideID := orSeed(t, ts, ogCategoryParent, categoryID, target, arBit18, 0, 0)
		orSeed(t, ts, ogChannelParent, childID, target, arMutePair, 0, 0)
		w := orDelete(ts, categoryOverridePath(categoryID, overrideID), f.mgr.AccessToken)
		require.Equal(t, rgOK, agClassify(http.StatusOK, w))
		assert.False(t, arCategoryRow(t, ts, categoryID, "role", target).ok, "the category row is gone")
		assert.False(t, arChannelRow(t, ts, childID, "role", target).ok, "the cascade removed the child's copy, 33 included")
	})

	t.Run("a sync enable whose copy-in brings 33", func(t *testing.T) {
		categoryID := createTestCategory(t, ts, f.serverID, "ag-cat-"+arTag())
		channelID := ts.CreateVoiceChannel(t, f.serverID, "ag-sync")
		assignChannelToCategory(t, ts, channelID, categoryID, false)
		target := f.role(t, 0, 0)
		orSeed(t, ts, ogChannelParent, channelID, target, arBit18, 0, 0)
		orSeed(t, ts, ogCategoryParent, categoryID, target, arMutePair, 0, 0)
		w := orSetSync(ts, channelID, f.mgr.AccessToken, true)
		require.Equal(t, rgOK, agClassify(http.StatusOK, w))
		assert.True(t, orSynced(t, ts, channelID))
		assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, channelID, "role", target), "the channel holds the copy")
	})
}

// agWaitForPriorReadLockWait reports whether a backend is blocked on a row
// lock while reading the merged prior of a row of table: the any-rank
// verdict's row read or the gate's prior-allow read, both FOR NO KEY UPDATE.
func agWaitForPriorReadLockWait(t *testing.T, ts *testhelpers.TestServer, table string) bool {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE '%inactive_any_rank FROM ' || $1 || '%'`, table).Scan(&n))
		if n > 0 {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// D-P3: #452 PR 1 (f34403c7) rewrote these request-arm pins around the
// catalog refusal, because no dangerous-grant bit reached the override routes
// then. Bits 33-35 reach them again, so each pin is ported with allow 18|33 on
// a voice channel and on a category with a voice synced child.
func TestAnyRankGate_OverrideRequestArmPins(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)

	// The budget is charged before the transaction only when a code is sent,
	// stands on a refusal and on an unverified success, and is cleared only
	// after a verified commit.
	// Kills: Charge dropped or run on every request; settleRoleGate skipped.
	t.Run("BudgetIsChargedOnlyWithACode", func(t *testing.T) {
		for _, r := range overrideGateRoutes() {
			t.Run(r.name, func(t *testing.T) {
				off := newOGVoiceFixture(t, ts, false, true)
				require.Equal(t, rgOK, ogClassify(r.put(ts, off.owner.AccessToken, off, arMutePair, 0, rgWrongCode)))
				assert.Equal(t, 1, rgBudget(t, ts.Redis, off.owner.ID),
					"a code is charged whatever the setting, and an unverified success clears nothing")

				on := newOGVoiceFixture(t, ts, true, true)
				require.Equal(t, rgRequired, ogClassify(r.put(ts, on.owner.AccessToken, on, arMutePair, 0, "")))
				assert.Equal(t, 0, rgBudget(t, ts.Redis, on.owner.ID), "a refusal with no code is not charged")
				assert.Zero(t, r.total(t, ts, on), "the refusal wrote nothing")
				require.Equal(t, rgInvalid, ogClassify(r.put(ts, on.owner.AccessToken, on, arMutePair, 0, rgWrongCode)))
				assert.Equal(t, 1, rgBudget(t, ts.Redis, on.owner.ID), "a refused code is charged once")
				token := rgMintToken(t, ts.DB, on.owner.ID, r.purpose)
				require.Equal(t, rgOK, ogClassify(r.put(ts, on.owner.AccessToken, on, arMutePair, 0, token)))
				assert.Equal(t, 0, rgBudget(t, ts.Redis, on.owner.ID), "a verified commit clears the budget")
				assert.Equal(t, 1, r.rows(t, ts, on, arMutePair))
			})
		}
	})

	// The gate fires only when the allow newly sets a flag, read against the
	// row's merged prior: re-sending it, adding a deny (even a dangerous one),
	// removing a deny and adding a non-dangerous allow are all ungated.
	// Kills: the prior read dropped (re-sending the existing flag prompts).
	t.Run("FiresOnlyOnANewDangerousAllow", func(t *testing.T) {
		send := int64(rbac.PermSendMessages)
		for _, r := range overrideGateRoutes() {
			t.Run(r.name, func(t *testing.T) {
				f := newOGVoiceFixture(t, ts, true, true)
				r.seed(t, ts, f, arMutePair, 0)
				for _, s := range []struct {
					what        string
					allow, deny int64
				}{
					{"re-sending the existing flag", arMutePair, 0},
					{"adding a deny", arMutePair, send},
					{"adding a dangerous deny", arMutePair, send | int64(rbac.PermManageChannels)},
					{"removing the denies", arMutePair, 0},
					{"adding a non-dangerous allow", arMutePair | send, 0},
				} {
					w := r.put(ts, f.owner.AccessToken, f, s.allow, s.deny, "")
					assert.Equal(t, http.StatusOK, w.Code, "%s is ungated: %s", s.what, w.Body.String())
				}
				assert.Equal(t, 1, r.rows(t, ts, f, arMutePair|send))

				g := newOGVoiceFixture(t, ts, true, true)
				r.seed(t, ts, g, arBit18, 0)
				assert.Equal(t, rgRequired, ogClassify(r.put(ts, g.owner.AccessToken, g, arMutePair, 0, "")),
					"raising 18 to 18|33 newly sets a flag")
				assert.Equal(t, 1, r.rows(t, ts, g, arBit18), "the refusal wrote nothing")
			})
		}
	})

	// The category forced-retry pin (§14.9, A-1): a synced child added between
	// the preflight and the locked re-read forces a retry; the verifier runs
	// once, for the one attempt that reached the gate, and the token is spent
	// once, by the committed attempt.
	// Kills: the set comparison moved after write (the verifier runs twice);
	// Charge or the gate moved outside write.
	t.Run("CategoryForcedRetryVerifiesOncePerGateAttempt", func(t *testing.T) {
		f := newOGVoiceFixture(t, ts, true, true)
		ring, err := mfa.ParseKeyring(strings.Repeat("00", 32), 1, "")
		require.NoError(t, err)
		log := logger.New("test")
		verifier := &rgCountingVerifier{inner: mfa.NewHandler(ts.DB, ts.Redis, log, ring, testhelpers.TestJWTSecret, nil, "test")}
		cache := rbac.NewPermissionCache(ts.Redis)
		h := rbac.NewHandler(ts.DB, log, ts.Redis, websocket.NewHub(ts.DB, ts.Redis), rbac.NewResolver(ts.DB, cache, log), cache, nil)
		h.SetMFAVerifier(verifier)
		attempts := 0
		rbac.SetSyncedCategoryPreflightForTest(h, func() {
			attempts++
			if attempts == 1 {
				assignChannelToCategory(t, ts, ts.CreateVoiceChannel(t, f.serverID, "forces-the-retry"), f.categoryID, true)
			}
		})

		token := rgMintToken(t, ts.DB, f.owner.ID, stepup.PurposeCategoryOverrideUpsert)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Params = gin.Params{{Key: "id", Value: f.categoryID}}
		c.Set("user_id", f.owner.ID)
		body, err := json.Marshal(ogBody(f.roleID, arMutePair, 0, token))
		require.NoError(t, err)
		c.Request = httptest.NewRequest(http.MethodPut, "/", bytes.NewReader(body))
		ts.AttachActorIdentity(t, c, f.owner.ID)
		h.UpsertCategoryOverride(c)

		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, 2, attempts, "the forced change must make the wrapper retry")
		assert.Equal(t, []stepup.Purpose{stepup.PurposeCategoryOverrideUpsert}, verifier.purposes,
			"the verifier runs once per attempt that reached the gate: attempt 1 returned before write")
		assert.Zero(t, rgLiveTokens(t, ts.DB, f.owner.ID), "the token is spent by the committed attempt")
		assert.Equal(t, 1, overrideGateRoutes()[1].rows(t, ts, f, arMutePair))
		assert.Equal(t, 0, rgBudget(t, ts.Redis, f.owner.ID), "the verified commit cleared the budget")
	})

	// The merged prior read under a concurrent delete. The prior row already
	// holds the flag, so re-sending it with no code is ungated by design; a
	// second transaction deletes that row and holds the delete open. The read
	// must wait on the delete's row lock and, once it commits, read prior 0,
	// so the re-send newly sets the flag and is refused with nothing written.
	// Kills: FOR NO KEY UPDATE dropped from the prior reads (the pre-delete row
	// is read without waiting and the flag lands with no factor).
	t.Run("PriorAllowReadWaitsOnAConcurrentDelete", func(t *testing.T) {
		for _, r := range overrideGateRoutes() {
			t.Run(r.name, func(t *testing.T) {
				f := newOGVoiceFixture(t, ts, true, true)
				r.seed(t, ts, f, arMutePair, 0)

				del, err := ts.DB.Begin()
				require.NoError(t, err)
				defer func() { _ = del.Rollback() }()
				res, err := del.Exec(fmt.Sprintf(`DELETE FROM %s WHERE %s = $1 AND target_type = 'role' AND target_id = $2`,
					r.table, r.parentColumn), r.parent(f), f.roleID)
				require.NoError(t, err)
				n, err := res.RowsAffected()
				require.NoError(t, err)
				require.EqualValues(t, 1, n, "the prior row must exist before the race")

				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- r.put(ts, f.owner.AccessToken, f, arMutePair, 0, "") }()

				waited := agWaitForPriorReadLockWait(t, ts, r.table)
				require.NoError(t, del.Commit())

				var w *httptest.ResponseRecorder
				select {
				case w = <-done:
				case <-time.After(20 * time.Second):
					t.Fatal("the upsert did not finish")
				}
				require.True(t, waited, "the prior read must wait on the concurrent delete")
				require.Equal(t, rgRequired, ogClassify(w), w.Body.String())
				require.Equal(t, 0, r.rows(t, ts, f, arMutePair), "the refusal wrote nothing")
			})
		}
	})

	// The busy-verifier case on both override routes (rgBusyRoutes).
	t.Run("BusyVerificationRefundsTheAttempt", func(t *testing.T) {
		for _, r := range rgBusyRoutes() {
			if r.method != http.MethodPut {
				continue
			}
			t.Run(r.name, func(t *testing.T) { runBusyVerificationCase(t, ts, r) })
		}
	})
}

// The cases above on a server that does not enforce: ok with no code. Each
// request that prompts on an enforcing server gets ok here only through the
// exemption.
func TestAnyRankGate_NonEnforcingNeverPrompts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, false)
	owner, plain := f.owner.AccessToken, f.plain.AccessToken
	holdsTwoFlags := arMovePair | arMutePair

	// The control: on an enforcing server, adding 33 to a role that holds 35
	// prompts, and the refusal writes nothing.
	t.Run("control: an enforcing server prompts", func(t *testing.T) {
		on := newAGFixture(t, ts, true)
		roleID := on.role(t, arMovePair, 0)
		require.Equal(t, rgRequired, agClassify(http.StatusOK, on.patch(on.owner.AccessToken, roleID, holdsTwoFlags, "")))
		assert.Equal(t, [2]int64{arMovePair, 0}, on.roleBits(t, roleID), "the refusal wrote nothing")
	})

	t.Run("role writes", func(t *testing.T) {
		holds35 := f.role(t, arMovePair, 0)
		require.Equal(t, rgOK, agClassify(http.StatusOK, f.patch(owner, holds35, holdsTwoFlags, "")),
			"adding 33 to a role that holds 35")
		assert.Equal(t, [2]int64{holdsTwoFlags, 0}, f.roleBits(t, holds35))

		withMove := f.role(t, arBit20, 0)
		require.Equal(t, rgOK, agClassify(http.StatusOK, f.patch(owner, withMove, arMovePair, "")), "adding 35")
		assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, withMove))
		w, name := f.post(owner, arMovePair, "")
		require.Equal(t, rgOK, agClassify(http.StatusCreated, w), "creating 20|35")
		id, created := f.createdRoleID(t, name)
		require.True(t, created)
		assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, id))
		baseOff := f.role(t, 0, 0)
		require.Equal(t, rgOK, agClassify(http.StatusOK, f.patch(owner, baseOff, arBit35, "")), "setting 35 with Move off")
		assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, baseOff))
		require.Equal(t, rgOK, agClassify(http.StatusOK, f.patch(plain, baseOff, arMovePair, "")), "turning Move on")
		assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, baseOff))
		require.Equal(t, rgOK, agClassify(http.StatusOK, f.patch(plain, baseOff, arBit35, "")), "turning Move off")
		assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, baseOff))
	})

	t.Run("override writes", func(t *testing.T) {
		for _, r := range f.routes(t) {
			target := f.role(t, 0, 0)
			require.Equal(t, rgOK, agClassify(http.StatusOK, agPut(ts, r.path, owner, target, arMutePair, 0, "")), r.name)
			assert.Equal(t, arRow{allow: arMutePair, ok: true}, r.row(t, ts, target), r.name)
		}
		path := channelOverridesPath(f.voiceID)
		target := f.role(t, 0, 0)
		for _, step := range []struct {
			what, token string
			allow, deny int64
			want        arRow
		}{
			{"setting 33 with Mute off", owner, arBit33, 0, arRow{inactive: arBit33, ok: true}},
			{"turning Mute on", plain, arMutePair, 0, arRow{allow: arMutePair, ok: true}},
			{"turning Mute off through a deny", plain, arBit33, arBit18, arRow{deny: arBit18, inactive: arBit33, ok: true}},
		} {
			require.Equal(t, rgOK, agClassify(http.StatusOK, agPut(ts, path, step.token, target, step.allow, step.deny, "")), step.what)
			assert.Equal(t, step.want, arChannelRow(t, ts, f.voiceID, "role", target), step.what)
		}

		categoryID, childID := f.category(t, true)
		copied := f.role(t, 0, 0)
		agSeed(t, ts, ogCategoryParent, categoryID, copied, arMutePair, 0, 0)
		w := agPut(ts, categoryOverridesPath(categoryID), plain, copied, arMutePair, 0, "")
		require.Equal(t, rgOK, agClassify(http.StatusOK, w), "a category re-send copying onto a synced child")
		assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, childID, "role", copied))
	})
}

// R4 regression lock: R4 compares merged values (Task 1.2), so a delegated
// manager holding 18 and not 33 turns Mute off and on over a row storing the
// flag; neither save changes S and R4 sees only bit 18.
func TestAnyRankEscalation_DelegatedBaseToggleOnRowStoringFlag(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	d := f.delegatedManager(t, arBit18)
	target := f.role(t, 0, 0)
	arSeedChannelRow(t, ts, f.voiceID, "role", target, arMutePair, 0)
	path := channelOverridesPath(f.voiceID)

	w := arPut(ts, path, d.AccessToken, "role", target, arBit33, 0)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
	w = arPut(ts, path, d.AccessToken, "role", target, arMutePair, 0)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
}

// R5, D-P28, accepted consequence 8: a delegated manager holding 18 turns 18
// on for the @all row of their channel, which holds an inactive 33. S is
// unchanged, so R5's gain leaves 33 out; the set flag then takes effect for
// them too. A manager without 18 would gain 18 and gets #452's 403.
// Kills: R5's gain counting S.
func TestAnyRankEscalation_DelegatedParentOnSelfCoveringRow(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	var everyone string
	require.NoError(t, ts.DB.QueryRow(`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, f.serverID).Scan(&everyone))
	arSeedChannelRow(t, ts, f.voiceID, "role", everyone, 0, arBit33)
	path := channelOverridesPath(f.voiceID)

	without := f.delegatedManager(t, int64(rbac.PermSendMessages))
	w := arPut(ts, path, without.AccessToken, "role", everyone, arMutePair, 0)
	arRequireBody(t, w, http.StatusForbidden, arForbiddenBody)
	assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", everyone), "no row written")

	d := f.delegatedManager(t, arBit18)
	w = arPut(ts, path, d.AccessToken, "role", everyone, arMutePair, 0)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", everyone))

	ctx := context.Background()
	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	perms, err := arResolver(ts).ResolveChannelPermissionsTx(ctx, tx, f.serverID, d.ID, f.voiceID)
	require.NoError(t, err)
	assert.Equal(t, rbac.Permission(arMutePair), perms&rbac.Permission(arBit18|arS), "the set flag takes effect")
}

// R4 mask placement (review findings F4, B2): M holds 459264 on C, not 33,
// and supersedes T's temporary move grant with an allow carrying 33. R4 masks
// S after the supersession OR, so the verdict answers, not #452's 403, and
// T's row stays the move grant. Without 33, the supersession lands.
// Kills: the S mask applied to R1's changed before the supersession OR.
func TestAnyRankEscalation_DelegatedSupersessionCarryingS(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	m := f.delegatedManager(t, arTempMove|arBit18) // 459264
	_, err := ts.DB.Exec(`INSERT INTO channel_permission_overrides
		(id, channel_id, target_type, target_id, allow, deny, inactive_any_rank, is_temporary, temporary_reason, granted_at)
		VALUES (gen_random_uuid(), $1, 'user', $2, $3, 0, 0, TRUE, 'move_granted', NOW())`, f.voiceID, f.member.ID, arTempMove)
	require.NoError(t, err)
	path := channelOverridesPath(f.voiceID)
	grant := func() (temporary bool, reason string) {
		require.NoError(t, ts.DB.QueryRow(`SELECT is_temporary, COALESCE(temporary_reason, '') FROM channel_permission_overrides
			WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, f.voiceID, f.member.ID).Scan(&temporary, &reason))
		return temporary, reason
	}

	w := f.ts.DoRequest(http.MethodPut, path, map[string]any{
		"target_type": "user", "target_id": f.member.ID, "allow": "8590393856", "deny": "0",
	}, testhelpers.AuthHeaders(m.AccessToken))
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit33))
	temporary, reason := grant()
	assert.True(t, temporary)
	assert.Equal(t, "move_granted", reason)
	assert.Equal(t, arRow{allow: arTempMove, ok: true}, arChannelRow(t, ts, f.voiceID, "user", f.member.ID))

	w = f.ts.DoRequest(http.MethodPut, path, map[string]any{
		"target_type": "user", "target_id": f.member.ID, "allow": "459264", "deny": "0",
	}, testhelpers.AuthHeaders(m.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	temporary, _ = grant()
	assert.False(t, temporary, "the row is permanent")
	assert.Equal(t, arRow{allow: arTempMove | arBit18, ok: true}, arChannelRow(t, ts, f.voiceID, "user", f.member.ID))
}
