package channels_test

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Group DM departure races (spec §9 AC5, plan Task 7). The orderings are
// forced with a table lock the test holds: a transaction that writes the
// locked table waits there while it holds every lock it took before, so the
// test knows which side holds the conversation lock when the other starts.

type raceResult struct {
	code int
	body string
}

// holdTableWrites blocks every write to table until the returned release
// runs. Plain reads and row locks are not blocked.
func holdTableWrites(t *testing.T, db *sql.DB, table string) func() {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	_, err = tx.Exec(`LOCK TABLE ` + table + ` IN SHARE ROW EXCLUSIVE MODE`)
	require.NoError(t, err)
	released := false
	release := func() {
		if !released {
			released = true
			require.NoError(t, tx.Rollback())
		}
	}
	t.Cleanup(release)
	return release
}

// waitForWaiters waits until n backends of this test's database wait on an
// ungranted lock. pg_locks spans the whole cluster, and CI runs other package
// binaries against it at the same time, so the count is scoped to the database.
func waitForWaiters(t *testing.T, db *sql.DB, n int) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting int
		require.NoError(t, db.QueryRow(`SELECT COUNT(DISTINCT l.pid) FROM pg_locks l
			JOIN pg_stat_activity a ON a.pid = l.pid
			WHERE NOT l.granted AND a.datname = current_database()`).Scan(&waiting))
		return waiting >= n
	}, 15*time.Second, 20*time.Millisecond, "expected %d waiting transactions", n)
}

// adminGroup is a fence group whose owner holds the admin role member
// removal requires.
func adminGroup(t *testing.T, prefix string) fenceGroup {
	t.Helper()
	g := newFenceGroup(t, prefix)
	_, err := g.ts.DB.Exec(`UPDATE dm_participants SET role = 'admin' WHERE conversation_id = $1 AND user_id = $2`,
		g.convID, g.owner.ID)
	require.NoError(t, err)
	return g
}

func (g fenceGroup) removeAsync(by, target testhelpers.TestUser) <-chan raceResult {
	out := make(chan raceResult, 1)
	go func() {
		w := g.ts.DoRequest(http.MethodDelete, pathDMConversationsPrefix+g.convID+"/members/"+target.ID, nil,
			testhelpers.AuthHeaders(by.AccessToken))
		out <- raceResult{code: w.Code, body: w.Body.String()}
	}()
	return out
}

func (g fenceGroup) claimAsync(by testhelpers.TestUser, version int, users ...string) <-chan raceResult {
	out := make(chan raceResult, 1)
	go func() {
		code, body := g.claim(by, version, users...)
		out <- raceResult{code: code, body: body}
	}()
	return out
}

func receive(t *testing.T, ch <-chan raceResult) raceResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(30 * time.Second):
		require.FailNow(t, "request did not finish")
		return raceResult{}
	}
}

type dmFence struct {
	revoked, successor int
	reason             string
}

func dmFences(t *testing.T, db *sql.DB, convID string) []dmFence {
	t.Helper()
	rows, err := db.Query(`SELECT revoked_epoch, successor_epoch, reason FROM dm_key_revocations
		WHERE conversation_id = $1 ORDER BY revoked_epoch`, convID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []dmFence
	for rows.Next() {
		var f dmFence
		require.NoError(t, rows.Scan(&f.revoked, &f.successor, &f.reason))
		out = append(out, f)
	}
	require.NoError(t, rows.Err())
	return out
}

// requireNoWrapAboveFence: the departed user holds no wrap above the epoch
// their departure fenced.
func requireNoWrapAboveFence(t *testing.T, g fenceGroup, departed testhelpers.TestUser) {
	t.Helper()
	var revoked int
	require.NoError(t, g.ts.DB.QueryRow(`SELECT MAX(revoked_epoch) FROM dm_key_revocations
		WHERE conversation_id = $1 AND reason IN ('member_left', 'member_removed')`, g.convID).Scan(&revoked))
	for _, version := range dmKeyVersions(t, g.ts, g.convID, departed.ID) {
		assert.LessOrEqual(t, version, revoked, "the departed user holds a wrap above the fenced epoch")
	}
}

func TestRemovalFirstThenFencedClaim(t *testing.T) {
	g := adminGroup(t, "race-rm-first")
	release := holdTableWrites(t, g.ts.DB, "dm_key_revocations")
	removal := g.removeAsync(g.owner, g.removed)
	waitForWaiters(t, g.ts.DB, 1) // the removal holds its locks and waits at its fence write
	claim := g.claimAsync(g.member, 2, g.ids(g.owner, g.member, g.removed)...)
	waitForWaiters(t, g.ts.DB, 2) // the claim waits behind the removal
	release()

	removed := receive(t, removal)
	require.Equal(t, http.StatusOK, removed.code, removed.body)
	claimed := receive(t, claim)
	require.Equal(t, http.StatusOK, claimed.code, "M's claim is a fenced claim: %s", claimed.body)
	assert.Equal(t, []dmFence{{1, 2, "member_removed"}}, dmFences(t, g.ts.DB, g.convID))
	assert.NotContains(t, dmKeyVersions(t, g.ts, g.convID, g.removed.ID), 2, "R has no epoch-2 row")
	assert.Contains(t, dmKeyVersions(t, g.ts, g.convID, g.member.ID), 2)
	assert.Equal(t, 0, g.budget(t), "a fenced claim spends no budget")
	requireNoWrapAboveFence(t, g, g.removed)
}

func TestUnfencedClaimFirstThenRemoval(t *testing.T) {
	g := adminGroup(t, "race-claim-first")
	release := holdTableWrites(t, g.ts.DB, "dm_channel_keys")
	claim := g.claimAsync(g.owner, 2, g.ids(g.owner, g.member, g.removed)...)
	waitForWaiters(t, g.ts.DB, 1) // the claim holds the conversation lock and waits at its key write
	removal := g.removeAsync(g.owner, g.removed)
	waitForWaiters(t, g.ts.DB, 2) // the removal waits behind the claim
	release()

	claimed := receive(t, claim)
	require.Equal(t, http.StatusOK, claimed.code, claimed.body)
	removed := receive(t, removal)
	require.Equal(t, http.StatusOK, removed.code, removed.body)
	assert.Equal(t, 1, g.budget(t), "the admin's unfenced rotation spends one slot")
	assert.Equal(t, []dmFence{{1, 2, "successor_claim"}, {2, 3, "member_removed"}}, dmFences(t, g.ts.DB, g.convID),
		"the claim records its own rotation, then the removal fences the epoch the claim minted")
	for _, version := range dmKeyVersions(t, g.ts, g.convID, g.removed.ID) {
		assert.LessOrEqual(t, version, 2, "R has no row above 2")
	}
	requireNoWrapAboveFence(t, g, g.removed)
}

func TestTwoConcurrentRemovalsOneFence(t *testing.T) {
	g := adminGroup(t, "race-two-rm")
	extra := g.ts.CreateTestUser(t, "race-two-rm-x")
	_, err := g.ts.DB.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, g.convID, extra.ID)
	require.NoError(t, err)
	g.ts.SeedDMKey(t, g.convID, extra.ID, 1)

	first := g.removeAsync(g.owner, g.removed)
	second := g.removeAsync(g.owner, extra)
	for _, r := range []raceResult{receive(t, first), receive(t, second)} {
		require.Equal(t, http.StatusOK, r.code, r.body)
	}
	assert.Equal(t, []dmFence{{1, 2, "member_removed"}}, dmFences(t, g.ts.DB, g.convID),
		"two removals at one epoch write one fence")
	var remaining int
	require.NoError(t, g.ts.DB.QueryRow(`SELECT COUNT(*) FROM dm_participants
		WHERE conversation_id = $1 AND user_id IN ($2, $3)`, g.convID, g.removed.ID, extra.ID).Scan(&remaining))
	assert.Zero(t, remaining, "both participants are gone")
}

func TestRemovalRacesUnfencedRotation(t *testing.T) {
	g := adminGroup(t, "race-rotate")
	rotation := make(chan *httpResult, 1)
	go func() { rotation <- g.rotate(g.owner, 2, g.ids(g.owner, g.member, g.removed)...) }()
	leave := g.removeAsync(g.removed, g.removed)

	left := receive(t, leave)
	require.Equal(t, http.StatusOK, left.code, left.body)
	var rotated *httpResult
	select {
	case rotated = <-rotation:
	case <-time.After(30 * time.Second):
		require.FailNow(t, "rotation did not finish")
	}
	require.Equal(t, http.StatusOK, rotated.code, rotated.body)
	var departures []dmFence
	for _, fence := range dmFences(t, g.ts.DB, g.convID) {
		if fence.reason == "member_left" {
			departures = append(departures, fence)
		}
	}
	require.Len(t, departures, 1, "one departure fence")
	assert.Contains(t, [][2]int{{1, 2}, {2, 3}}, [2]int{departures[0].revoked, departures[0].successor},
		"the leave fences whichever epoch was current when it committed")
	requireNoWrapAboveFence(t, g, g.removed)
}

func TestOfflineRemainderRecoversOnReconnect(t *testing.T) {
	g := adminGroup(t, "race-offline")
	messageID := insertGroupMessage(t, g, g.member)
	removed := <-g.removeAsync(g.owner, g.removed)
	require.Equal(t, http.StatusOK, removed.code, removed.body)

	stale := g.ts.DoRequest(http.MethodPatch, pathDMConversationsPrefix+g.convID+"/messages/"+messageID,
		map[string]interface{}{"content": testhelpers.ValidCiphertext(), "key_version": 1},
		testhelpers.AuthHeaders(g.member.AccessToken))
	require.Equal(t, http.StatusConflict, stale.Code, stale.Body.String())
	var refused map[string]interface{}
	testhelpers.ParseJSON(t, stale, &refused)
	assert.Equal(t, "epoch_revoked", refused["code"])
	assert.EqualValues(t, 2, refused["current_epoch"])

	validated := g.ts.DoRequest(http.MethodPost, pathValidateEpochs, map[string]interface{}{
		"dm_epochs": map[string]int{g.convID: 1},
	}, testhelpers.AuthHeaders(g.member.AccessToken))
	require.Equal(t, http.StatusOK, validated.Code, validated.Body.String())
	var report map[string]interface{}
	testhelpers.ParseJSON(t, validated, &report)
	assert.Equal(t, []interface{}{map[string]interface{}{
		"channel_id": g.convID, "revoked_epoch": float64(1), "successor_epoch": float64(2), "reason": "member_removed",
	}}, report["dm_revocations"])

	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member)...)
	require.Equal(t, http.StatusOK, code, body)
	current := g.ts.DoRequest(http.MethodPatch, pathDMConversationsPrefix+g.convID+"/messages/"+messageID,
		map[string]interface{}{"content": testhelpers.ValidCiphertext(), "key_version": 2},
		testhelpers.AuthHeaders(g.member.AccessToken))
	require.Equal(t, http.StatusOK, current.Code, current.Body.String())
	assert.True(t, slices.Contains(dmKeyVersions(t, g.ts, g.convID, g.member.ID), 2))
}

func insertGroupMessage(t *testing.T, g fenceGroup, author testhelpers.TestUser) string {
	t.Helper()
	var id string
	require.NoError(t, g.ts.DB.QueryRow(`INSERT INTO dm_messages (conversation_id, user_id, content, type, key_version)
		VALUES ($1, $2, $3, 'user', 1) RETURNING id`, g.convID, author.ID, testhelpers.ValidCiphertext()).Scan(&id))
	return id
}

// When the only holder of the newest epoch leaves, a remaining member can claim
// the next one, and only with a wrap for everyone. Their wraps of an older
// epoch do not count.
func TestDMEpochWithoutHolderCanBeClaimed(t *testing.T) {
	g := adminGroup(t, "dm-orphan")
	g.ts.SeedDMKey(t, g.convID, g.removed.ID, 2)

	code, body := g.claim(g.owner, 3, g.owner.ID, g.member.ID, g.removed.ID)
	require.Equal(t, http.StatusForbidden, code, body)
	require.Contains(t, body, "You must hold the current key", "a holder is still in the group")

	left := receive(t, g.removeAsync(g.removed, g.removed))
	require.Equal(t, http.StatusOK, left.code, left.body)
	g.clearUserLimits()

	code, body = g.claim(g.member, 2, g.owner.ID, g.member.ID)
	assert.Equal(t, http.StatusForbidden, code, "the lost epoch itself stays closed: %s", body)
	code, body = g.claim(g.member, 3, g.member.ID)
	assert.Equal(t, http.StatusBadRequest, code, "a batch that omits the owner: %s", body)
	code, body = g.claim(g.member, 3, g.owner.ID, g.member.ID)
	assert.Equal(t, http.StatusOK, code, body)
}

// Without a fence the claim is still a manual rotation, which a plain member
// may not make.
func TestDMEpochWithoutHolderOrFenceNeedsAnAdmin(t *testing.T) {
	g := adminGroup(t, "dm-orphan-nofence")
	g.ts.SeedDMKey(t, g.convID, g.removed.ID, 2)
	left := receive(t, g.removeAsync(g.removed, g.removed))
	require.Equal(t, http.StatusOK, left.code, left.body)
	_, err := g.ts.DB.Exec(`DELETE FROM dm_key_revocations WHERE conversation_id = $1`, g.convID)
	require.NoError(t, err)
	g.clearUserLimits()

	code, body := g.claim(g.member, 3, g.owner.ID, g.member.ID)
	assert.Equal(t, http.StatusForbidden, code, body)
	code, body = g.claim(g.owner, 3, g.owner.ID, g.member.ID)
	assert.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, 1, g.budget(t))
}

// The first batch may leave out only its sender.
func TestFirstDMEpochNeedsAWrapForEveryoneElse(t *testing.T) {
	g := newFenceGroup(t, "dm-first")
	_, err := g.ts.DB.Exec(`DELETE FROM dm_channel_keys WHERE conversation_id = $1`, g.convID)
	require.NoError(t, err)

	code, body := g.claim(g.member, 1, g.removed.ID)
	assert.Equal(t, http.StatusBadRequest, code, body)
	code, body = g.claim(g.member, 1, g.owner.ID, g.removed.ID)
	assert.Equal(t, http.StatusOK, code, body)
}

// A stored key that no client can wrap for does not block the others.
func TestDMEpochClaimSkipsAnUnusableStoredKey(t *testing.T) {
	g := newFenceGroup(t, "dm-badkey")
	g.fenceByDeparture(t)
	code, body := g.claim(g.owner, 2, g.owner.ID)
	require.Equal(t, http.StatusBadRequest, code, body)

	_, err := g.ts.DB.Exec(`UPDATE public_keys SET public_key = 'junk' WHERE user_id = $1`, g.member.ID)
	require.NoError(t, err)
	code, body = g.claim(g.owner, 2, g.owner.ID)
	assert.Equal(t, http.StatusOK, code, body)
}

// A member without any key learns which epoch to claim once no holder is left.
func TestDMKeyReadNamesTheEpochToClaim(t *testing.T) {
	g := newFenceGroup(t, "dm-cue")
	_, err := g.ts.DB.Exec(`DELETE FROM dm_channel_keys WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.member.ID)
	require.NoError(t, err)
	g.fenceByDeparture(t)
	read := func() string {
		return g.ts.DoRequest(http.MethodGet, pathE2EEKeys+g.convID, nil, testhelpers.AuthHeaders(g.member.AccessToken)).Body.String()
	}
	assert.Contains(t, read(), "NO_KEY_YET", "the owner still holds the epoch")

	_, err = g.ts.DB.Exec(`DELETE FROM dm_channel_keys WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.owner.ID)
	require.NoError(t, err)
	body := read()
	assert.Contains(t, body, "REVOKED_EPOCH")
	assert.Contains(t, body, `"successor_epoch":2`)
	code, body := g.claim(g.member, 2, g.owner.ID, g.member.ID)
	assert.Equal(t, http.StatusOK, code, body)
}

// The same holds for a member whose newest key is older than the lost epoch.
func TestDMKeyReadWithAnOldKeyNamesTheEpochToClaim(t *testing.T) {
	g := adminGroup(t, "dm-cue-old")
	g.ts.SeedDMKeyRevocation(t, g.convID, 1, 2)
	g.ts.SeedDMKey(t, g.convID, g.removed.ID, 2)
	left := receive(t, g.removeAsync(g.removed, g.removed))
	require.Equal(t, http.StatusOK, left.code, left.body)

	read := g.ts.DoRequest(http.MethodGet, pathE2EEKeys+g.convID, nil, testhelpers.AuthHeaders(g.member.AccessToken))
	assert.Contains(t, read.Body.String(), `"successor_epoch":3`)
	code, body := g.claim(g.member, 3, g.owner.ID, g.member.ID)
	assert.Equal(t, http.StatusOK, code, body)
}

// A claim that lost must not give its key to a member who has no key at the
// winner's epoch.
func TestLosingDMClaimLeavesTheEpochAlone(t *testing.T) {
	g := newFenceGroup(t, "dm-loser")
	g.fenceByDeparture(t)
	code, body := g.claim(g.owner, 2, g.owner.ID, g.member.ID)
	require.Equal(t, http.StatusOK, code, body)
	_, err := g.ts.DB.Exec(`DELETE FROM dm_channel_keys WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.member.ID)
	require.NoError(t, err)

	code, body = g.claim(g.owner, 2, g.owner.ID, g.member.ID)
	assert.Equal(t, http.StatusConflict, code, body)
	assert.Empty(t, dmKeyVersions(t, g.ts, g.convID, g.member.ID))
	code, body = g.claim(g.owner, 2, g.member.ID)
	assert.Equal(t, http.StatusOK, code, "a holder can still give the key to one member: %s", body)
}
