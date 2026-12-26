//go:build integration

package rbac_test

// Task 1.6: the Owner/Admin verdict on the writes that remove a
// row's flag without a request allow: both override deletes (the delegated
// delete included) and sync enable, which deletes an unsynced channel's own
// rows (D-P26, D-P27). Each reads the merged value, so a flag stored in
// inactive_any_rank counts. Copies onto synced children never take the verdict
// and never prompt (LF); they carry the inactive column under the per-type
// mask (D-P30). Sync disable keeps copied flags as the channel's own, so it
// takes the verdict on them too (consequence 9).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// orSeed writes one role-target override row by direct SQL and returns its id.
func orSeed(t *testing.T, ts *testhelpers.TestServer, parent ogParent, parentID, targetID string, allow, deny, inactive int64) string {
	t.Helper()
	query := `INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES ($1, $2, 'role', $3, $4, $5, $6)`
	if parent == ogCategoryParent {
		query = `INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES ($1, $2, 'role', $3, $4, $5, $6)`
	}
	id := uuid.NewString()
	_, err := ts.DB.Exec(query, id, parentID, targetID, allow, deny, inactive)
	require.NoError(t, err)
	return id
}

func orDelete(ts *testhelpers.TestServer, path, token string) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodDelete, path, nil, testhelpers.AuthHeaders(token))
}

func orSetSync(ts *testhelpers.TestServer, channelID, token string, on bool) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPut, channelPermSyncPath(channelID), map[string]bool{"sync_permissions": on},
		testhelpers.AuthHeaders(token))
}

func orSynced(t *testing.T, ts *testhelpers.TestServer, channelID string) bool {
	t.Helper()
	var synced bool
	require.NoError(t, ts.DB.QueryRow(`SELECT sync_permissions FROM channels WHERE id = $1`, channelID).Scan(&synced))
	return synced
}

// orChannel creates a voice channel with the given sync flag, in no category.
func orChannel(t *testing.T, f arFixture, synced bool) string {
	t.Helper()
	id := f.ts.CreateVoiceChannel(t, f.serverID, "or-"+arTag())
	_, err := f.ts.DB.Exec(`UPDATE channels SET sync_permissions = $2 WHERE id = $1`, id, synced)
	require.NoError(t, err)
	return id
}

// The own-rows read is the merged S on the own rows of the unsynced channels
// in the list; a synced channel's rows are copies and count for nothing.
// Kills: the read on allow alone; the sync filter dropped; a statement on an
// empty list.
func TestUnsyncedChannelAnyRankTx_Matrix(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	ctx := context.Background()
	read := func(t *testing.T, ids ...string) rbac.Permission {
		t.Helper()
		tx, err := ts.DB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		got, err := rbac.UnsyncedChannelAnyRankTx(ctx, tx, ids)
		require.NoError(t, err)
		return got
	}

	unsyncedLive := orChannel(t, f, false)
	orSeed(t, ts, ogChannelParent, unsyncedLive, f.role(t, 0, 0), arMutePair, 0, 0)
	assert.Equal(t, rbac.Permission(arBit33), read(t, unsyncedLive), "a live flag")

	unsyncedInactive := orChannel(t, f, false)
	orSeed(t, ts, ogChannelParent, unsyncedInactive, f.role(t, 0, 0), 0, 0, arBit35)
	assert.Equal(t, rbac.Permission(arBit35), read(t, unsyncedInactive), "an inactive flag")

	synced := orChannel(t, f, true)
	orSeed(t, ts, ogChannelParent, synced, f.role(t, 0, 0), arMutePair, 0, 0)
	orSeed(t, ts, ogChannelParent, synced, f.role(t, 0, 0), 0, 0, arBit35)
	assert.Zero(t, read(t, synced), "a synced channel's rows are copies")

	noS := orChannel(t, f, false)
	orSeed(t, ts, ogChannelParent, noS, f.role(t, 0, 0), arBit18, 0, 0)
	assert.Zero(t, read(t, noS), "a row with no S")

	assert.Equal(t, rbac.Permission(arBit33), read(t, unsyncedLive, synced), "the unsynced channel's S only")

	got, err := rbac.UnsyncedChannelAnyRankTx(ctx, nil, nil)
	require.NoError(t, err, "an empty list sends no statement, so a nil tx is never used")
	assert.Zero(t, got)
}

// The server-manager channel delete takes the verdict on the deleted row's
// merged S. Kills: no verdict on the delete; the live-only row read.
func TestAnyRankVerdict_ChannelOverrideDelete(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	liveTarget := f.role(t, 0, 0)
	live := orSeed(t, ts, ogChannelParent, f.voiceID, liveTarget, arMutePair, 0, 0)
	arRequireBody(t, orDelete(ts, channelOverridePath(f.voiceID, live), f.mgr.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", liveTarget))

	inactiveTarget := f.role(t, 0, 0)
	inactive := orSeed(t, ts, ogChannelParent, f.voiceID, inactiveTarget, 0, 0, arBit33)
	arRequireBody(t, orDelete(ts, channelOverridePath(f.voiceID, inactive), f.mgr.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", inactiveTarget))

	plainTarget := f.role(t, 0, 0)
	plain := orSeed(t, ts, ogChannelParent, f.voiceID, plainTarget, arBit18, 0, 0)
	w := orDelete(ts, channelOverridePath(f.voiceID, plain), f.mgr.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arChannelRow(t, ts, f.voiceID, "role", plainTarget).ok)

	w = orDelete(ts, channelOverridePath(f.voiceID, live), f.owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arChannelRow(t, ts, f.voiceID, "role", liveTarget).ok)
}

// Review finding B4: with S out of #452's R4, only the any-rank verdict in
// decideDelegatedDeleteTx refuses a delegated delete of a row that carries a
// flag. The rows target a role below the manager that the manager does not
// hold. Kills: no verdict in decideDelegatedDeleteTx; the live-only
// readChannelOverrideByID (the inactive row would be deleted).
func TestAnyRankVerdict_DelegatedOverrideDeleteRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	holder := f.delegatedManager(t, arBit18)
	bit30Only := f.delegatedManager(t, int64(rbac.PermSendMessages))

	liveTarget := f.roleAt(t, 1, 0, 0)
	live := orSeed(t, ts, ogChannelParent, f.voiceID, liveTarget, arMutePair, 0, 0)
	arRequireBody(t, orDelete(ts, channelOverridePath(f.voiceID, live), holder.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", liveTarget))

	inactiveTarget := f.roleAt(t, 1, 0, 0)
	inactive := orSeed(t, ts, ogChannelParent, f.voiceID, inactiveTarget, 0, 0, arBit33)
	arRequireBody(t, orDelete(ts, channelOverridePath(f.voiceID, inactive), bit30Only.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", inactiveTarget))

	// R4 answers first: the bit-30-only manager does not hold 18.
	arRequireBody(t, orDelete(ts, channelOverridePath(f.voiceID, live), bit30Only.AccessToken), http.StatusForbidden, arForbiddenBody)
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", liveTarget))

	plainTarget := f.roleAt(t, 1, 0, 0)
	plain := orSeed(t, ts, ogChannelParent, f.voiceID, plainTarget, arBit18, 0, 0)
	w := orDelete(ts, channelOverridePath(f.voiceID, plain), holder.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arChannelRow(t, ts, f.voiceID, "role", plainTarget).ok)
}

// The category delete takes the verdict on the category row's own merged S;
// the child cascade deletes copies and adds nothing (LF, review finding B5).
// Kills: no verdict on the category delete; the verdict reading the children;
// the live-only locked category read.
func TestAnyRankVerdict_CategoryOverrideDelete(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	flagged, flaggedChild := f.category(t, true)
	flaggedTarget := f.role(t, 0, 0)
	flaggedID := orSeed(t, ts, ogCategoryParent, flagged, flaggedTarget, arMutePair, 0, 0)
	orSeed(t, ts, ogChannelParent, flaggedChild, flaggedTarget, arMutePair, 0, 0)
	arRequireBody(t, orDelete(ts, categoryOverridePath(flagged, flaggedID), f.mgr.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arCategoryRow(t, ts, flagged, "role", flaggedTarget))
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, flaggedChild, "role", flaggedTarget))

	// A flag stored inactive: a live-only locked read sees no change.
	inactive, inactiveChild := f.category(t, true)
	inactiveTarget := f.role(t, 0, 0)
	inactiveID := orSeed(t, ts, ogCategoryParent, inactive, inactiveTarget, 0, 0, arBit33)
	orSeed(t, ts, ogChannelParent, inactiveChild, inactiveTarget, 0, 0, arBit33)
	arRequireBody(t, orDelete(ts, categoryOverridePath(inactive, inactiveID), f.mgr.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.Equal(t, arRow{inactive: arBit33, ok: true}, arCategoryRow(t, ts, inactive, "role", inactiveTarget))
	assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, inactiveChild, "role", inactiveTarget))
	w := orDelete(ts, categoryOverridePath(inactive, inactiveID), f.owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arCategoryRow(t, ts, inactive, "role", inactiveTarget).ok)
	assert.False(t, arChannelRow(t, ts, inactiveChild, "role", inactiveTarget).ok)

	plain, plainChild := f.category(t, true)
	plainTarget := f.role(t, 0, 0)
	plainID := orSeed(t, ts, ogCategoryParent, plain, plainTarget, arBit18, 0, 0)
	orSeed(t, ts, ogChannelParent, plainChild, plainTarget, arMutePair, 0, 0)
	w = orDelete(ts, categoryOverridePath(plain, plainID), f.mgr.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arCategoryRow(t, ts, plain, "role", plainTarget).ok)
	assert.False(t, arChannelRow(t, ts, plainChild, "role", plainTarget).ok, "the child row is a copy (LF)")

	w = orDelete(ts, categoryOverridePath(flagged, flaggedID), f.owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arCategoryRow(t, ts, flagged, "role", flaggedTarget).ok)
	assert.False(t, arChannelRow(t, ts, flaggedChild, "role", flaggedTarget).ok)
}

// Sync enable deletes the channel's own rows: their merged S takes the
// verdict, whatever the copy-in brings (LF). Kills: no verdict on sync
// enable; the own-rows read on allow alone; the verdict on the copy.
func TestAnyRankVerdict_SyncEnable(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	type setup struct{ channelID, target string }
	build := func(t *testing.T, own arRow, category int64) setup {
		t.Helper()
		categoryID := createTestCategory(t, ts, f.serverID, "or-cat-"+arTag())
		s := setup{channelID: ts.CreateVoiceChannel(t, f.serverID, "or-sync"), target: f.role(t, 0, 0)}
		assignChannelToCategory(t, ts, s.channelID, categoryID, false)
		orSeed(t, ts, ogChannelParent, s.channelID, s.target, own.allow, 0, own.inactive)
		if category != 0 {
			orSeed(t, ts, ogCategoryParent, categoryID, s.target, category, 0, 0)
		}
		return s
	}

	for _, c := range []struct {
		name     string
		own      arRow
		category int64
	}{
		{"own live flag, no category row", arRow{allow: arMutePair}, 0},
		{"own inactive flag", arRow{inactive: arBit33}, 0},
		{"own row equal to the category row", arRow{allow: arMutePair}, arMutePair},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := build(t, c.own, c.category)
			if c.category == 0 {
				arRequireBody(t, orSetSync(ts, s.channelID, f.mgr.AccessToken, true), http.StatusForbidden, arAnyRankBody(arBit33))
			} else {
				w := orSetSync(ts, s.channelID, f.mgr.AccessToken, true)
				assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			}
			assert.False(t, orSynced(t, ts, s.channelID))
			assert.Equal(t, arRow{allow: c.own.allow, inactive: c.own.inactive, ok: true}, arChannelRow(t, ts, s.channelID, "role", s.target))

			w := orSetSync(ts, s.channelID, f.owner.AccessToken, true)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.True(t, orSynced(t, ts, s.channelID))
		})
	}

	t.Run("the copy-in adds nothing", func(t *testing.T) {
		for _, actor := range []testhelpers.TestUser{f.owner} {
			s := build(t, arRow{allow: arBit18}, arMutePair)
			w := orSetSync(ts, s.channelID, actor.AccessToken, true)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.True(t, orSynced(t, ts, s.channelID))
			assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, s.channelID, "role", s.target), "the channel holds the copy")
		}
	})
}

// LF: the category upsert decides the request row only. Its cascade replaces a
// synced child's flagged row with no verdict and no step-up. Kills: a verdict
// or a gate on the cascade.
func TestAnyRankExempt_CategoryUpsertCascade(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	run := func(t *testing.T, f arFixture) {
		t.Helper()
		categoryID, childID := f.category(t, true)
		target := f.role(t, 0, 0)
		orSeed(t, ts, ogCategoryParent, categoryID, target, arBit18, 0, 0)
		orSeed(t, ts, ogChannelParent, childID, target, arMutePair, 0, 0)
		budget := rgBudget(t, ts.Redis, f.mgr.ID)
		w := arPut(ts, categoryOverridesPath(categoryID), f.mgr.AccessToken, "role", f.role(t, 0, 0), arBit18, 0)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, arRow{allow: arBit18, ok: true}, arChannelRow(t, ts, childID, "role", target))
		assert.Equal(t, budget, rgBudget(t, ts.Redis, f.mgr.ID), "the shared step-up budget is untouched")
	}
	t.Run("not enforcing", func(t *testing.T) { run(t, newARFixture(t, ts, false)) })
	t.Run("enforcing, enrolled, no code", func(t *testing.T) { run(t, newAGFixture(t, ts, true).arFixture) })
}

// Consequence 9: sync disable keeps the copied rows, flags included. The
// flags become the channel's own, so only the owner or an Administrator may
// turn sync off over them. Deleting a kept row then takes the verdict.
// Kills: no verdict on sync disable.
func TestAnyRankSyncDisable_KeepsCopiedFlags(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	categoryID, childID := f.category(t, true)
	target := f.role(t, 0, 0)
	orSeed(t, ts, ogCategoryParent, categoryID, target, arMutePair, 0, 0)
	copied := orSeed(t, ts, ogChannelParent, childID, target, arMutePair, 0, 0)

	arRequireBody(t, orSetSync(ts, childID, f.mgr.AccessToken, false), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.True(t, orSynced(t, ts, childID), "the refused disable leaves the channel synced")
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, childID, "role", target))

	w := orSetSync(ts, childID, f.admin.AccessToken, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, orSynced(t, ts, childID))
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, childID, "role", target))

	arRequireBody(t, orDelete(ts, channelOverridePath(childID, copied), f.mgr.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, childID, "role", target))
	w = orDelete(ts, channelOverridePath(childID, copied), f.owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arChannelRow(t, ts, childID, "role", target).ok)
}

// The enable-then-disable chain (review finding F17). A member with Manage
// Channels cannot set Move (any rank) on a channel's own row directly. Turning
// sync on copies the category's flag in (LF). Turning sync off would keep it as
// the channel's own, so the disable gets the same 403 and the channel stays
// synced. The owner's category control still reaches it.
// Kills: no verdict on sync disable; the disable reading the own-rows query,
// which is 0 on a synced channel.
func TestAnyRankSyncDisable_EnableDisableChainRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	categoryID, _ := f.category(t, false)
	channelID := ts.CreateVoiceChannel(t, f.serverID, "or-chain")
	assignChannelToCategory(t, ts, channelID, categoryID, false)
	target := f.role(t, 0, 0)
	orSeed(t, ts, ogCategoryParent, categoryID, target, arMovePair, 0, 0)
	copied := arRow{allow: arMovePair, ok: true}

	// The control: the direct write of the same row is refused.
	w := arPut(ts, channelOverridesPath(channelID), f.mgr.AccessToken, "role", target, arMovePair, 0)
	arRequireBody(t, w, http.StatusForbidden, arAnyRankBody(arBit35))
	assert.False(t, arChannelRow(t, ts, channelID, "role", target).ok, "the refused write stored nothing")

	w = orSetSync(ts, channelID, f.owner.AccessToken, true)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, copied, arChannelRow(t, ts, channelID, "role", target), "the enable copies the flag in")

	arRequireBody(t, orSetSync(ts, channelID, f.mgr.AccessToken, false), http.StatusForbidden, arAnyRankBody(arBit35))
	assert.True(t, orSynced(t, ts, channelID), "the refused disable leaves the channel synced")
	assert.Equal(t, copied, arChannelRow(t, ts, channelID, "role", target))

	w = orSetSync(ts, channelID, f.owner.AccessToken, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, orSynced(t, ts, channelID))
	assert.Equal(t, copied, arChannelRow(t, ts, channelID, "role", target), "the owner's disable keeps the row")
}

// Sync disable takes the verdict only on the flags it makes the channel's own.
// A member who is neither the owner nor an Administrator turns sync off on a
// synced channel whose copies carry no flag. The same member's disable of a
// channel that is already unsynced is a no-op, even when its own row carries a
// flag.
// Kills: an unconditional refusal; a verdict not gated on the locked sync flag.
func TestAnyRankSyncDisable_NoFlagOrAlreadyUnsynced(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	t.Run("synced, the copies carry no flag", func(t *testing.T) {
		categoryID, childID := f.category(t, true)
		target := f.role(t, 0, 0)
		orSeed(t, ts, ogCategoryParent, categoryID, target, arBit20, 0, 0)
		orSeed(t, ts, ogChannelParent, childID, target, arBit20, 0, 0)
		w := orSetSync(ts, childID, f.mgr.AccessToken, false)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.False(t, orSynced(t, ts, childID))
		assert.Equal(t, arRow{allow: arBit20, ok: true}, arChannelRow(t, ts, childID, "role", target))
	})

	t.Run("already unsynced, the own row carries a flag", func(t *testing.T) {
		categoryID, _ := f.category(t, false)
		channelID := ts.CreateVoiceChannel(t, f.serverID, "or-unsynced")
		assignChannelToCategory(t, ts, channelID, categoryID, false)
		target := f.role(t, 0, 0)
		orSeed(t, ts, ogChannelParent, channelID, target, arMovePair, 0, 0)
		w := orSetSync(ts, channelID, f.mgr.AccessToken, false)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.False(t, orSynced(t, ts, channelID))
		assert.Equal(t, arRow{allow: arMovePair, ok: true}, arChannelRow(t, ts, channelID, "role", target))
	})
}

// On a server that enforces MFA, an enrolled Administrator turns sync off over
// copied flags with no step-up code and spends no step-up budget. The effect
// does not change, so the disable never prompts (LF, D-P32).
// Kills: a step-up gate on sync disable.
func TestAnyRankSyncDisable_EnrolledAdministratorNoStepUp(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newAGFixture(t, ts, true)
	rgEnrollWebAuthn(t, ts.DB, f.admin.ID)
	invalidatePermCache(t, ts, f.serverID, f.admin.ID)
	categoryID, childID := f.category(t, true)
	target := f.role(t, 0, 0)
	orSeed(t, ts, ogCategoryParent, categoryID, target, arMovePair, 0, 0)
	orSeed(t, ts, ogChannelParent, childID, target, arMovePair, 0, 0)
	budget := rgBudget(t, ts.Redis, f.admin.ID)

	w := orSetSync(ts, childID, f.admin.AccessToken, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, orSynced(t, ts, childID))
	assert.Equal(t, arRow{allow: arMovePair, ok: true}, arChannelRow(t, ts, childID, "role", target))
	assert.Equal(t, budget, rgBudget(t, ts.Redis, f.admin.ID), "the shared step-up budget is untouched")
}

// D-P26: a direct server-manager delete of a synced child's copied row takes
// the verdict like any other override delete. Only #452's delegated path
// answers permissions_synced 409 on a synced channel, and removing the copy
// clears a live flag until the category is saved again. Kills: a synced-channel
// carve-out on the server-manager delete.
func TestAnyRankVerdict_SyncedChildCopyDelete(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	categoryID, childID := f.category(t, true)
	target := f.role(t, 0, 0)
	orSeed(t, ts, ogCategoryParent, categoryID, target, arMutePair, 0, 0)
	copied := orSeed(t, ts, ogChannelParent, childID, target, arMutePair, 0, 0)

	arRequireBody(t, orDelete(ts, channelOverridePath(childID, copied), f.mgr.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.True(t, orSynced(t, ts, childID))
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, childID, "role", target))

	w := orDelete(ts, channelOverridePath(childID, copied), f.owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arChannelRow(t, ts, childID, "role", target).ok)
	assert.Equal(t, arRow{allow: arMutePair, ok: true}, arCategoryRow(t, ts, categoryID, "role", target), "the category row is untouched")
}

// D-P30: both copy INSERTs, the category upsert cascade and sync enable's
// copy-in, carry inactive_any_rank under the per-type mask, the same CASE as
// allow. Kills: either copy dropping the inactive column; the inactive column
// copied unmasked onto a text child (a 23514 there).
func TestAnyRankCopy_InactiveFollowsPerTypeMask(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	categoryID, voiceChild := f.category(t, true)
	textChild := ts.CreateTestChannel(t, f.serverID, "or-text-child")
	assignChannelToCategory(t, ts, textChild, categoryID, true)
	target := f.role(t, 0, 0)
	orSeed(t, ts, ogCategoryParent, categoryID, target, 0, arBit18, arBit33)

	w := arPut(ts, categoryOverridesPath(categoryID), f.owner.AccessToken, "role", target, arBit33, arBit18)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, arRow{deny: arBit18, inactive: arBit33, ok: true}, arChannelRow(t, ts, voiceChild, "role", target))
	text := arChannelRow(t, ts, textChild, "role", target)
	require.True(t, text.ok)
	assert.Zero(t, text.inactive, "a text child holds no inactive flag")

	// Sync enable's copy-in of the same category row (no own rows, so no
	// verdict: mgr enables it).
	voiceSync := ts.CreateVoiceChannel(t, f.serverID, "or-sync-voice")
	assignChannelToCategory(t, ts, voiceSync, categoryID, false)
	textSync := ts.CreateTestChannel(t, f.serverID, "or-sync-text")
	assignChannelToCategory(t, ts, textSync, categoryID, false)
	for _, id := range []string{voiceSync, textSync} {
		w = orSetSync(ts, id, f.owner.AccessToken, true)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	assert.Equal(t, arRow{deny: arBit18, inactive: arBit33, ok: true}, arChannelRow(t, ts, voiceSync, "role", target), "sync enable copies the inactive column")
	text = arChannelRow(t, ts, textSync, "role", target)
	require.True(t, text.ok)
	assert.Zero(t, text.inactive, "sync enable masks the inactive column on a text child")
}

// LA, D-P26: an Administrator by role (no bit of S, not the owner) makes each
// write above that removes a flag: both override deletes of a row carrying 33
// and sync enable onto a channel whose own row carries it.
// Kills: the verdict refusing an Administrator (anyRankChangeVerdict without
// its bit-62 test).
func TestAnyRankVerdict_AdministratorRemovesFlaggedRows(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	t.Run("channel override delete", func(t *testing.T) {
		target := f.role(t, 0, 0)
		id := orSeed(t, ts, ogChannelParent, f.voiceID, target, arMutePair, 0, 0)
		w := orDelete(ts, channelOverridePath(f.voiceID, id), f.admin.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.False(t, arChannelRow(t, ts, f.voiceID, "role", target).ok, "the row is gone")
	})

	t.Run("category override delete", func(t *testing.T) {
		categoryID, childID := f.category(t, true)
		target := f.role(t, 0, 0)
		id := orSeed(t, ts, ogCategoryParent, categoryID, target, arMutePair, 0, 0)
		orSeed(t, ts, ogChannelParent, childID, target, arMutePair, 0, 0)
		w := orDelete(ts, categoryOverridePath(categoryID, id), f.admin.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.False(t, arCategoryRow(t, ts, categoryID, "role", target).ok, "the category row is gone")
		assert.False(t, arChannelRow(t, ts, childID, "role", target).ok, "and the synced child's copy")
	})

	t.Run("sync enable over an own row carrying 33", func(t *testing.T) {
		categoryID := createTestCategory(t, ts, f.serverID, "or-cat-"+arTag())
		channelID := ts.CreateVoiceChannel(t, f.serverID, "or-admin-sync")
		assignChannelToCategory(t, ts, channelID, categoryID, false)
		target := f.role(t, 0, 0)
		orSeed(t, ts, ogChannelParent, channelID, target, arMutePair, 0, 0)
		orSeed(t, ts, ogCategoryParent, categoryID, target, arBit18, 0, 0)
		w := orSetSync(ts, channelID, f.admin.AccessToken, true)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.True(t, orSynced(t, ts, channelID))
		assert.Equal(t, arRow{allow: arBit18, ok: true}, arChannelRow(t, ts, channelID, "role", target),
			"the own row is replaced by the category's copy")
	})
}

// D-P27: deleting a role is exempt from the verdict. A Manage Roles holder who
// is neither the owner nor an Administrator, above the role, deletes a role
// storing 20|35 live and a role storing 35 inactive.
// Kills: an any-rank verdict on DeleteRole.
func TestAnyRankExempt_DeleteRoleCarryingFlag(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	for _, c := range []struct {
		what           string
		live, inactive int64
	}{
		{"35 live", arMovePair, 0},
		{"35 inactive", 0, arBit35},
	} {
		t.Run(c.what, func(t *testing.T) {
			roleID := f.role(t, c.live, c.inactive)
			w := orDelete(ts, rolePath(f.serverID, roleID), f.mgr.AccessToken)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var exists bool
			require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1)`, roleID).Scan(&exists))
			assert.False(t, exists, "the roles row is gone")
		})
	}
}

// gapB6Unsplit simulates a write path that skipped the split: a BEFORE INSERT
// OR UPDATE trigger on table, for rows whose keyColumn is key, moves
// inactive_any_rank back into liveColumn. It returns a func that drops the
// trigger and its function; t.Cleanup drops them too.
func gapB6Unsplit(t *testing.T, ts *testhelpers.TestServer, table, liveColumn, keyColumn, key string) func() {
	t.Helper()
	require.NoError(t, uuid.Validate(key))
	name := "gapb6_unsplit_" + arTag()
	admin := testhelpers.AdminDB(t) // DDL needs the owner (#220)
	_, err := admin.Exec(fmt.Sprintf(`CREATE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			NEW.%[2]s := NEW.%[2]s | NEW.inactive_any_rank;
			NEW.inactive_any_rank := 0;
			RETURN NEW;
		END $$`, name, liveColumn))
	require.NoError(t, err)
	_, err = admin.Exec(fmt.Sprintf(`CREATE TRIGGER %[1]s BEFORE INSERT OR UPDATE ON %[2]s
		FOR EACH ROW WHEN (NEW.%[3]s = '%[4]s'::uuid) EXECUTE FUNCTION %[1]s()`, name, table, keyColumn, key))
	require.NoError(t, err)
	drop := func() {
		_, err := admin.Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON %s`, name, table))
		require.NoError(t, err)
		_, err = admin.Exec(fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, name))
		require.NoError(t, err)
	}
	t.Cleanup(drop)
	return drop
}

// A write path that skipped the split fails with 500, never a stored lone live
// sub-bit: the live CHECKs (23514) refuse it and nothing is written. A trigger
// stands in for the skipped split; the same request without it is 200 and
// stores the flag inactive. The actor is mgr, a non-admin: turning the base
// permission off leaves S unchanged, so no verdict answers first.
func TestAnyRankSplit_SkippedSplitFailsWith500(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	t.Run("role Move off", func(t *testing.T) {
		roleID := f.role(t, arMovePair, 0)
		drop := gapB6Unsplit(t, ts, "roles", "permissions", "id", roleID)
		logs := ts.CaptureLogs(t)
		w := f.patchRole(f.mgr.AccessToken, roleID, arBit35)
		arRequireBody(t, w, http.StatusInternalServerError, `{"error":"Failed to update role"}`)
		assert.Equal(t, [2]int64{arMovePair, 0}, f.roleBits(t, roleID), "nothing written")
		assert.Contains(t, logs.String(), "roles_permissions_any_rank_parent", "the live CHECK refused a lone live 35")

		drop()
		w = f.patchRole(f.mgr.AccessToken, roleID, arBit35)
		require.Equal(t, http.StatusOK, w.Code, "control, no trigger: %s", w.Body.String())
		assert.Equal(t, [2]int64{0, arBit35}, f.roleBits(t, roleID))
	})

	t.Run("channel override Mute off", func(t *testing.T) {
		target := f.role(t, 0, 0)
		orSeed(t, ts, ogChannelParent, f.voiceID, target, arMutePair, 0, 0)
		drop := gapB6Unsplit(t, ts, "channel_permission_overrides", "allow", "channel_id", f.voiceID)
		path := channelOverridesPath(f.voiceID)
		logs := ts.CaptureLogs(t)
		w := arPut(ts, path, f.mgr.AccessToken, "role", target, arBit33, 0)
		arRequireBody(t, w, http.StatusInternalServerError, `{"error":"Failed to save override"}`)
		assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target), "nothing written")
		assert.Contains(t, logs.String(), "channel_permission_overrides_allow_any_rank_parent", "the live CHECK refused a lone live 33")

		drop()
		w = arPut(ts, path, f.mgr.AccessToken, "role", target, arBit33, 0)
		require.Equal(t, http.StatusOK, w.Code, "control, no trigger: %s", w.Body.String())
		assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, f.voiceID, "role", target))
	})
}

// Consequence 9: a flag stored in inactive_any_rank counts like a live one. A
// non-admin's sync disable over it gets the 403, an Administrator's keeps it,
// and a non-admin's clear of the kept row still gets the 403.
// Kills: the disable's read on the allow column alone; sync disable clearing
// or merging the inactive column; the clear's verdict reading the live column
// alone.
func TestAnyRankSyncDisable_KeepsInactiveCopiedFlag(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	categoryID, childID := f.category(t, true)
	target := f.role(t, 0, 0)
	orSeed(t, ts, ogCategoryParent, categoryID, target, 0, 0, arBit33)
	copied := orSeed(t, ts, ogChannelParent, childID, target, 0, 0, arBit33)
	want := arRow{inactive: arBit33, ok: true}
	require.Equal(t, want, arChannelRow(t, ts, childID, "role", target), "setup: the copy holds 33 only inactive")

	arRequireBody(t, orSetSync(ts, childID, f.mgr.AccessToken, false), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.True(t, orSynced(t, ts, childID), "the refused disable leaves the channel synced")
	assert.Equal(t, want, arChannelRow(t, ts, childID, "role", target), "the refused disable wrote nothing")

	w := orSetSync(ts, childID, f.admin.AccessToken, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, orSynced(t, ts, childID))
	assert.Equal(t, want, arChannelRow(t, ts, childID, "role", target), "the copy keeps its inactive flag")

	arRequireBody(t, orDelete(ts, channelOverridePath(childID, copied), f.mgr.AccessToken), http.StatusForbidden, arAnyRankBody(arBit33))
	assert.Equal(t, want, arChannelRow(t, ts, childID, "role", target), "the refused clear wrote nothing")
	w = orDelete(ts, channelOverridePath(childID, copied), f.owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, arChannelRow(t, ts, childID, "role", target).ok)
}

// The category copy follows the per-type mask on every bit (D-P30). The
// category holds a live 18|33 row and one inactive flag each for 33, 34 and
// 35. A voice child receives each row as stored; a text child loses 18 and 33
// from allow and every bit from inactive_any_rank, but keeps a row. Both copy
// INSERTs: the upsert cascade and sync enable's copy-in.
// Kills: a text mask that spares 18, 33, 34 or 35; a voice copy that drops 34
// or 35 from the inactive column.
func TestAnyRankCopy_PerTypeMaskCoversEveryBit(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)
	categoryID, voiceChild := f.category(t, true)
	textChild := ts.CreateTestChannel(t, f.serverID, "or-mask-text")
	assignChannelToCategory(t, ts, textChild, categoryID, true)
	voiceSync := ts.CreateVoiceChannel(t, f.serverID, "or-mask-voice-sync")
	assignChannelToCategory(t, ts, voiceSync, categoryID, false)
	textSync := ts.CreateTestChannel(t, f.serverID, "or-mask-text-sync")
	assignChannelToCategory(t, ts, textSync, categoryID, false)

	live := f.role(t, 0, 0)
	want := map[string]arRow{live: {allow: arMutePair, ok: true}}
	orSeed(t, ts, ogCategoryParent, categoryID, live, arMutePair, 0, 0)
	for _, bit := range []int64{arBit33, arBit34, arBit35} {
		id := f.role(t, 0, 0)
		orSeed(t, ts, ogCategoryParent, categoryID, id, 0, 0, bit)
		want[id] = arRow{inactive: bit, ok: true}
	}
	// The upsert of one more row recopies every category row onto the synced children.
	trigger := f.role(t, 0, 0)
	w := arPut(ts, categoryOverridesPath(categoryID), f.owner.AccessToken, "role", trigger, arBit18, 0)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	for _, id := range []string{voiceSync, textSync} {
		w = orSetSync(ts, id, f.owner.AccessToken, true)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}

	for _, voice := range []string{voiceChild, voiceSync} {
		for target, row := range want {
			assert.Equal(t, row, arChannelRow(t, ts, voice, "role", target), "a voice child holds the row as stored")
		}
	}
	for _, text := range []string{textChild, textSync} {
		for target := range want {
			got := arChannelRow(t, ts, text, "role", target)
			require.True(t, got.ok, "a text child still gets a row")
			assert.Equal(t, arRow{ok: true}, got, "a text child keeps no bit of 18, 33, 34 or 35")
		}
	}
}

// A skipped split on the category override upsert fails with 500 and writes
// nothing, on both write targets: the category row itself, and the copy onto a
// synced voice child. The trigger stands in for the skipped split, merging
// inactive_any_rank back into the live column; the CHECKs (23514) refuse the
// lone live 33. The actor is mgr, a non-admin; turning the base permission off
// leaves S unchanged, so no verdict answers first.
// Kills: a category upsert or copy that stores past the CHECK, or a 500 path
// that leaves a partial write.
func TestAnyRankSplit_SkippedSplitOnCategoryUpsertFailsWith500(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newARFixture(t, ts, false)

	run := func(t *testing.T, table, keyColumn string, onChild bool, wantCheck string) {
		categoryID, childID := f.category(t, true)
		target := f.role(t, 0, 0)
		orSeed(t, ts, ogCategoryParent, categoryID, target, arMutePair, 0, 0)
		orSeed(t, ts, ogChannelParent, childID, target, arMutePair, 0, 0)
		key := categoryID
		if onChild {
			key = childID
		}
		drop := gapB6Unsplit(t, ts, table, "allow", keyColumn, key)
		logs := ts.CaptureLogs(t)
		w := arPut(ts, categoryOverridesPath(categoryID), f.mgr.AccessToken, "role", target, arBit33, 0)
		arRequireBody(t, w, http.StatusInternalServerError, `{"error":"Failed to save override"}`)
		assert.Equal(t, arRow{allow: arMutePair, ok: true}, arCategoryRow(t, ts, categoryID, "role", target), "the category row is unchanged")
		assert.Equal(t, arRow{allow: arMutePair, ok: true}, arChannelRow(t, ts, childID, "role", target), "the child's copy is unchanged")
		assert.Contains(t, logs.String(), wantCheck, "the live CHECK refused a lone live 33")

		drop()
		w = arPut(ts, categoryOverridesPath(categoryID), f.mgr.AccessToken, "role", target, arBit33, 0)
		require.Equal(t, http.StatusOK, w.Code, "control, no trigger: %s", w.Body.String())
		assert.Equal(t, arRow{inactive: arBit33, ok: true}, arCategoryRow(t, ts, categoryID, "role", target))
		assert.Equal(t, arRow{inactive: arBit33, ok: true}, arChannelRow(t, ts, childID, "role", target))
	}
	t.Run("category row", func(t *testing.T) {
		run(t, "category_permission_overrides", "category_id", false, "category_permission_overrides_allow_any_rank_parent")
	})
	t.Run("copy onto a synced child", func(t *testing.T) {
		run(t, "channel_permission_overrides", "channel_id", true, "channel_permission_overrides_allow_any_rank_parent")
	})
}
