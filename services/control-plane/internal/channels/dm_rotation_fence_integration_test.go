package channels_test

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

const errBodyRotationGroupAdminOnly = "Only the group's creator or an admin can rotate its key"

// fenceGroup is a group DM with owner O (creator), member M and member R,
// all holding epoch 1.
type fenceGroup struct {
	t       *testing.T
	ts      *testhelpers.TestServer
	convID  string
	owner   testhelpers.TestUser
	member  testhelpers.TestUser
	removed testhelpers.TestUser
}

func newFenceGroup(t *testing.T, prefix string) fenceGroup {
	t.Helper()
	ts := setupTS(t)
	o := ts.CreateTestUser(t, prefix+"-o")
	m := ts.CreateTestUser(t, prefix+"-m")
	r := ts.CreateTestUser(t, prefix+"-r")
	convID := ts.CreateGroupDMConversation(t, o.ID, m.ID, r.ID)
	for _, u := range []testhelpers.TestUser{o, m, r} {
		ts.SeedDMKey(t, convID, u.ID, 1)
	}
	g := fenceGroup{t: t, ts: ts, convID: convID, owner: o, member: m, removed: r}
	g.clearUserLimits()
	return g
}

func (g fenceGroup) budgetKey() string { return fmt.Sprintf(fmtRateLimitDMRotateKey, g.convID) }

func (g fenceGroup) setBudget(t *testing.T, n int) {
	t.Helper()
	require.NoError(t, g.ts.Redis.Set(context.Background(), g.budgetKey(), n, 24*time.Hour).Err())
}

func (g fenceGroup) budget(t *testing.T) int {
	t.Helper()
	n, err := g.ts.Redis.Get(context.Background(), g.budgetKey()).Int()
	if err == redis.Nil {
		return 0
	}
	require.NoError(t, err)
	return n
}

// clearUserLimits drops the per-user route limiters so a test can issue
// more claims than one route's burst allows.
func (g fenceGroup) clearUserLimits() {
	ctx := context.Background()
	for _, u := range []testhelpers.TestUser{g.owner, g.member, g.removed} {
		g.ts.Redis.Del(ctx, fmt.Sprintf(fmtUserRLKeyDMRotate, u.ID))
		g.ts.Redis.Del(ctx, fmt.Sprintf("ratelimit:user:%s:POST:/api/v1/e2ee/keys/:context_id", u.ID))
	}
	g.ts.Redis.Del(ctx, fmt.Sprintf("ratelimit:dm_key_distribute:%s", g.convID))
}

// fenceByDeparture removes R and writes the departure fence (1 -> 2) the
// removal transaction records.
func (g fenceGroup) fenceByDeparture(t *testing.T) {
	t.Helper()
	_, err := g.ts.DB.Exec(`DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.removed.ID)
	require.NoError(t, err)
	_, err = g.ts.DB.Exec(`INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason, revoked_by)
		VALUES ($1, 1, 2, 'member_removed', $2)`, g.convID, g.owner.ID)
	require.NoError(t, err)
}

func (g fenceGroup) claim(by testhelpers.TestUser, version int, users ...string) (int, string) {
	w := g.ts.DoRequest(http.MethodPost, pathE2EEKeys+g.convID, dmRotationBody(g.t, g.ts, version, users...),
		testhelpers.AuthHeaders(by.AccessToken))
	return w.Code, w.Body.String()
}

func (g fenceGroup) rotate(by testhelpers.TestUser, version int, users ...string) *httpResult {
	w := g.ts.DoRequest(http.MethodPost, pathDMConversationsPrefix+g.convID+pathRotateKey, dmRotationBody(g.t, g.ts, version, users...),
		testhelpers.AuthHeaders(by.AccessToken))
	return &httpResult{code: w.Code, body: w.Body.String(), retryAfter: w.Header().Get("Retry-After")}
}

type httpResult struct {
	code       int
	body       string
	retryAfter string
}

func (g fenceGroup) ids(users ...testhelpers.TestUser) []string {
	out := make([]string, len(users))
	for i, u := range users {
		out[i] = u.ID
	}
	return out
}

func TestUnifiedDM_UnfencedClaimByMemberRefused(t *testing.T) {
	g := newFenceGroup(t, "fence-unf-m")
	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member, g.removed)...)
	require.Equal(t, http.StatusForbidden, code, body)
	assert.Contains(t, body, errBodyRotationGroupAdminOnly)
	for _, u := range []testhelpers.TestUser{g.owner, g.member, g.removed} {
		assert.Equal(t, []int{1}, dmKeyVersions(t, g.ts, g.convID, u.ID))
	}
	assert.Equal(t, 0, dmRevocationCount(t, g.ts, g.convID))
}

func TestUnifiedDM_FencedClaimByMemberSucceeds(t *testing.T) {
	g := newFenceGroup(t, "fence-f-m")
	g.fenceByDeparture(t)
	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member)...)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, []int{1, 2}, dmKeyVersions(t, g.ts, g.convID, g.owner.ID))
	assert.Equal(t, []int{1, 2}, dmKeyVersions(t, g.ts, g.convID, g.member.ID))
	assert.Equal(t, []int{1}, dmKeyVersions(t, g.ts, g.convID, g.removed.ID))
	assert.Equal(t, 1, dmRevocationCount(t, g.ts, g.convID))
	assert.Equal(t, 0, g.budget(t))
}

func TestUnifiedDM_FencedClaimIncludingRemovedMemberStoresNoWrapForThem(t *testing.T) {
	g := newFenceGroup(t, "fence-f-r")
	g.fenceByDeparture(t)
	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member, g.removed)...)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, []int{1}, dmKeyVersions(t, g.ts, g.convID, g.removed.ID))
	assert.Equal(t, []int{1, 2}, dmKeyVersions(t, g.ts, g.convID, g.member.ID))
}

func TestUnifiedDM_UnfencedClaimByAdminAndOneToOneAllowed(t *testing.T) {
	g := newFenceGroup(t, "fence-unf-a")
	_, err := g.ts.DB.Exec(`UPDATE dm_participants SET role = 'admin' WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.member.ID)
	require.NoError(t, err)
	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member, g.removed)...)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, 1, g.budget(t), "a committed unfenced rotation spends one slot")

	peer := g.ts.CreateTestUser(t, "fence-unf-peer")
	conv := g.ts.CreateDMConversation(t, peer.ID, g.owner.ID)
	g.ts.SeedDMKey(t, conv, peer.ID, 1)
	g.ts.SeedDMKey(t, conv, g.owner.ID, 1)
	w := g.ts.DoRequest(http.MethodPost, pathE2EEKeys+conv, dmRotationBody(t, g.ts, 2, peer.ID, g.owner.ID), testhelpers.AuthHeaders(peer.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestDMRotationBudget_SharedAcrossRoutes(t *testing.T) {
	g := newFenceGroup(t, "fence-shared")
	all := g.ids(g.owner, g.member, g.removed)
	g.setBudget(t, dmlimits.MaxGroupParticipants-1)
	res := g.rotate(g.owner, 2, all...)
	require.Equal(t, http.StatusOK, res.code, res.body)
	assert.Equal(t, dmlimits.MaxGroupParticipants, g.budget(t))

	w := g.ts.DoRequest(http.MethodPost, pathE2EEKeys+g.convID, dmRotationBody(t, g.ts, 3, all...), testhelpers.AuthHeaders(g.owner.AccessToken))
	require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
	assert.Equal(t, []int{1, 2}, dmKeyVersions(t, g.ts, g.convID, g.owner.ID))
	assert.Equal(t, dmlimits.MaxGroupParticipants, g.budget(t))
}

func TestDMRotationBudget_FencedClaimNeitherCheckedNorSpent(t *testing.T) {
	g := newFenceGroup(t, "fence-exh")
	g.setBudget(t, dmlimits.MaxGroupParticipants)
	g.fenceByDeparture(t)
	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member)...)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, dmlimits.MaxGroupParticipants, g.budget(t))
}

func TestDMRotationBudget_FencedClaimExemptForAnyReason(t *testing.T) {
	g := newFenceGroup(t, "fence-any")
	_, err := g.ts.DB.Exec(`INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason)
		VALUES ($1, 1, 2, 'scheduled_rotation')`, g.convID)
	require.NoError(t, err)
	g.setBudget(t, dmlimits.MaxGroupParticipants)
	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member, g.removed)...)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, dmlimits.MaxGroupParticipants, g.budget(t))
}

func TestDMRotationBudget_RefusedAndFencedClaimsReleaseTheirSlot(t *testing.T) {
	g := newFenceGroup(t, "fence-rel")
	g.setBudget(t, 5)
	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member, g.removed)...)
	require.Equal(t, http.StatusForbidden, code, body)
	assert.Equal(t, 5, g.budget(t))

	code, body = g.claim(g.owner, 2, g.ids(g.owner, g.member)...)
	require.Equal(t, http.StatusBadRequest, code, body)
	assert.Equal(t, 5, g.budget(t))

	g.fenceByDeparture(t)
	code, body = g.claim(g.member, 2, g.ids(g.owner, g.member)...)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, 5, g.budget(t))
}

func TestDMRotationBudget_ConcurrentUnfencedClaimsCannotOvershoot(t *testing.T) {
	g := newFenceGroup(t, "fence-conc")
	_, err := g.ts.DB.Exec(`UPDATE dm_participants SET role = 'admin' WHERE conversation_id = $1 AND user_id = $2`, g.convID, g.member.ID)
	require.NoError(t, err)
	all := g.ids(g.owner, g.member, g.removed)
	g.setBudget(t, dmlimits.MaxGroupParticipants-1)

	var wg sync.WaitGroup
	codes := make([]int, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		codes[0], _ = g.claim(g.owner, 2, all...)
	}()
	go func() {
		defer wg.Done()
		codes[1] = g.rotate(g.member, 2, all...).code
	}()
	wg.Wait()

	// The slot holder establishes epoch 2. The other request is refused
	// (429 for the spent budget, 409 for a stale claim) or, when it runs
	// after the commit, lands as a no-op rewrap of epoch 2, which reads no
	// budget. Either way one rotation commits and the counter stops at the budget.
	ok := 0
	for _, c := range codes {
		assert.Contains(t, []int{http.StatusOK, http.StatusTooManyRequests, http.StatusConflict}, c)
		if c == http.StatusOK {
			ok++
		}
	}
	assert.GreaterOrEqual(t, ok, 1, "one rotation commits: %v", codes)
	assert.Equal(t, 1, dmRevocationCount(t, g.ts, g.convID))
	assert.Equal(t, dmlimits.MaxGroupParticipants, g.budget(t))
	assert.Equal(t, []int{1, 2}, dmKeyVersions(t, g.ts, g.convID, g.removed.ID))
}

func TestRotateDMKey_FencedClaimDoesNotSpend(t *testing.T) {
	g := newFenceGroup(t, "fence-rot")
	g.setBudget(t, dmlimits.MaxGroupParticipants)
	g.fenceByDeparture(t)
	res := g.rotate(g.owner, 2, g.ids(g.owner, g.member)...)
	require.Equal(t, http.StatusOK, res.code, res.body)
	assert.Equal(t, dmlimits.MaxGroupParticipants, g.budget(t))
	assert.Equal(t, []int{1, 2}, dmKeyVersions(t, g.ts, g.convID, g.member.ID))
}

// A participant with no encryption key cannot receive a wrap, so a successor
// that waited for one would never complete. Completeness counts only keyed
// participants, as the initial epoch already does.
func TestFencedClaimSucceedsWithKeylessParticipant(t *testing.T) {
	g := newFenceGroup(t, "fence-keyless")
	keyless := g.ts.CreateTestUser(t, "fence-keyless-k")
	_, err := g.ts.DB.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, g.convID, keyless.ID)
	require.NoError(t, err)
	_, err = g.ts.DB.Exec(`DELETE FROM public_keys WHERE user_id = $1`, keyless.ID)
	require.NoError(t, err)
	g.fenceByDeparture(t)

	code, body := g.claim(g.member, 2, g.ids(g.owner, g.member)...)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, []int{1, 2}, dmKeyVersions(t, g.ts, g.convID, g.owner.ID))
	assert.Nil(t, dmKeyVersions(t, g.ts, g.convID, keyless.ID))
}

func TestClaimStillRefusedWhenKeyedParticipantOmitted(t *testing.T) {
	g := newFenceGroup(t, "fence-keyed")
	g.fenceByDeparture(t)
	code, body := g.claim(g.member, 2, g.member.ID)
	require.Equal(t, http.StatusBadRequest, code, body)
	assert.Contains(t, body, `"missing":1`)
	assert.Equal(t, []int{1}, dmKeyVersions(t, g.ts, g.convID, g.member.ID))
}
