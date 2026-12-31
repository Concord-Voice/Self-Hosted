package rbac_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func collectionOverrideRequest(t *testing.T, ts *testhelpers.TestServer, method, path, token string, body any, enforce bool) *httptest.ResponseRecorder {
	t.Helper()
	var input *bytes.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		input = bytes.NewReader(encoded)
	} else {
		input = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, input)
	if enforce {
		req = req.WithContext(collection.WithEnforcement(context.Background()))
	}
	req.Header = testhelpers.AuthHeaders(token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	out := httptest.NewRecorder()
	ts.Router.ServeHTTP(out, req)
	return out
}

func collectionOverridePut(t *testing.T, ts *testhelpers.TestServer, path, token, targetType, targetID string, enforce bool) *httptest.ResponseRecorder {
	t.Helper()
	return collectionOverrideRequest(t, ts, http.MethodPut, path, token, map[string]string{
		"target_type": targetType, "target_id": targetID,
		"allow": bitsJSON(int64(rbac.PermSendMessages)), "deny": "0",
	}, enforce)
}

func seedOverrideRoles(t *testing.T, ts *testhelpers.TestServer, serverID, parentID string, category bool, n int) []string {
	t.Helper()
	query := `INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny) VALUES ($1, $2, 'role', $3, 0, 0)`
	if category {
		query = `INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny) VALUES ($1, $2, 'role', $3, 0, 0)`
	}
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		roleID := ts.CreateTestRole(t, serverID, "collection-"+uuid.NewString(), 1, 0)
		_, err := ts.DB.Exec(query, uuid.NewString(), parentID, roleID)
		require.NoError(t, err)
		ids = append(ids, roleID)
	}
	return ids
}

func TestOverridePages_ChannelAndCategoryTraverseScopedRows(t *testing.T) {
	ts, owner, _, serverID := setupOwnerAndMember(t)
	channelID := ts.CreateTestChannel(t, serverID, "override-page-channel")
	categoryID := createTestCategory(t, ts, serverID, "override-page-category")

	for _, fixture := range []struct {
		name, path, parentID string
		category             bool
	}{
		{"channel", channelOverridesPath(channelID), channelID, false},
		{"category", categoryOverridesPath(categoryID), categoryID, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			seedOverrideRoles(t, ts, serverID, fixture.parentID, fixture.category, 3)
			first := collectionOverrideRequest(t, ts, http.MethodGet, fixture.path+"?page=v1&limit=2", owner.AccessToken, nil, false)
			require.Equal(t, http.StatusOK, first.Code, first.Body.String())
			var one struct {
				Overrides []struct {
					ID string `json:"id"`
				} `json:"overrides"`
				NextCursor *string `json:"next_cursor"`
			}
			testhelpers.ParseJSON(t, first, &one)
			require.Len(t, one.Overrides, 2)
			require.NotNil(t, one.NextCursor)

			second := collectionOverrideRequest(t, ts, http.MethodGet,
				fixture.path+"?page=v1&limit=2&cursor="+url.QueryEscape(*one.NextCursor), owner.AccessToken, nil, false)
			require.Equal(t, http.StatusOK, second.Code, second.Body.String())
			var two struct {
				Overrides []struct {
					ID string `json:"id"`
				} `json:"overrides"`
				NextCursor *string `json:"next_cursor"`
			}
			testhelpers.ParseJSON(t, second, &two)
			require.Len(t, two.Overrides, 1)
			assert.Nil(t, two.NextCursor)
			assert.NotEqual(t, one.Overrides[0].ID, two.Overrides[0].ID)
			assert.NotEqual(t, one.Overrides[1].ID, two.Overrides[0].ID)
		})
	}
}

func TestChannelOverrideCapacity_TargetScopeNeutralAndReduction(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	channelID := ts.CreateTestChannel(t, serverID, "override-capacity")
	roles := seedOverrideRoles(t, ts, serverID, channelID, false, rbac.OverrideTargetLimit)
	outsider := ts.CreateTestUser(t, "override-outsider")
	foreignRole := ts.CreateTestRole(t, ts.CreateTestServer(t, outsider.ID, "foreign"), "foreign-role", 1, 0)

	// Target validation is evaluated in the locked parent transaction, before a
	// capacity response can disclose whether this channel is full.
	for _, target := range []struct{ kind, id string }{{"user", outsider.ID}, {"role", foreignRole}} {
		w := collectionOverridePut(t, ts, channelOverridesPath(channelID), owner.AccessToken, target.kind, target.id, true)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	}

	w := collectionOverridePut(t, ts, channelOverridesPath(channelID), owner.AccessToken, "user", member.ID, true)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"Collection limit reached","code":"collection_limit","collection":"channel_overrides","limit":100}`, w.Body.String())

	// Replacing an existing identity is neutral at capacity.
	w = collectionOverridePut(t, ts, channelOverridesPath(channelID), owner.AccessToken, "role", roles[0], true)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var overrideID string
	require.NoError(t, ts.DB.QueryRow(`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, channelID, roles[0]).Scan(&overrideID))
	w = collectionOverrideRequest(t, ts, http.MethodDelete, channelOverridePath(channelID, overrideID), owner.AccessToken, nil, true)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = collectionOverridePut(t, ts, channelOverridesPath(channelID), owner.AccessToken, "user", member.ID, true)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestChannelOverrideCapacity_ConcurrentFinalSlot(t *testing.T) {
	ts, owner, _, serverID := setupOwnerAndMember(t)
	channelID := ts.CreateTestChannel(t, serverID, "override-concurrent-capacity")
	seedOverrideRoles(t, ts, serverID, channelID, false, rbac.OverrideTargetLimit-1)
	left := ts.CreateTestUser(t, "override-concurrent-left")
	right := ts.CreateTestUser(t, "override-concurrent-right")
	ts.AddMemberToServer(t, serverID, left.ID, "member")
	ts.AddMemberToServer(t, serverID, right.ID, "member")

	start := make(chan struct{})
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for _, targetID := range []string{left.ID, right.ID} {
		wg.Add(1)
		go func(targetID string) {
			defer wg.Done()
			<-start
			codes <- collectionOverridePut(t, ts, channelOverridesPath(channelID), owner.AccessToken, "user", targetID, true).Code
		}(targetID)
	}
	close(start)
	wg.Wait()
	close(codes)
	var ok, limited int
	for code := range codes {
		if code == http.StatusOK {
			ok++
		}
		if code == http.StatusConflict {
			limited++
		}
	}
	assert.Equal(t, 1, ok)
	assert.Equal(t, 1, limited)
}

func TestCategoryOverrideOverLimitSyncRefusesWithoutPartialChildRewrite(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	categoryID := createTestCategory(t, ts, serverID, "over-limit-sync")
	childID := ts.CreateTestChannel(t, serverID, "sync-child")
	assignChannelToCategory(t, ts, childID, categoryID, true)
	roles := seedOverrideRoles(t, ts, serverID, categoryID, true, rbac.OverrideTargetLimit+1)
	ts.CreateChannelOverride(t, childID, "user", member.ID, int64(rbac.PermSendMessages), 0)

	w := collectionOverridePut(t, ts, categoryOverridesPath(categoryID), owner.AccessToken, "role", roles[0], true)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, childID, member.ID).Scan(&count))
	assert.Equal(t, 1, count, "failed full-sync leaves every child untouched")
}

// The rollout flag is server-controlled.  Its false/default state must retain
// legacy growth behavior, including a parent already at the eventual ceiling.
func TestChannelOverrideCapacity_DisabledPreservesLegacyGrowth(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	channelID := ts.CreateTestChannel(t, serverID, "override-capacity-legacy")
	seedOverrideRoles(t, ts, serverID, channelID, false, rbac.OverrideTargetLimit)

	w := collectionOverridePut(t, ts, channelOverridesPath(channelID), owner.AccessToken, "user", member.ID, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, channelID,
	).Scan(&count))
	assert.Equal(t, rbac.OverrideTargetLimit+1, count)
}

func TestCollectionReviewOverridePagesRejectInvalidNegotiation(t *testing.T) {
	ts, owner, _, serverID := setupOwnerAndMember(t)
	channelID := ts.CreateTestChannel(t, serverID, "override-page-invalid")
	categoryID := createTestCategory(t, ts, serverID, "override-page-invalid-category")

	for name, path := range map[string]string{
		"channel":  channelOverridesPath(channelID),
		"category": categoryOverridesPath(categoryID),
	} {
		t.Run(name, func(t *testing.T) {
			w := collectionOverrideRequest(t, ts, http.MethodGet, path+"?page=v2", owner.AccessToken, nil, false)
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.JSONEq(t, `{"error":"Invalid collection page","code":"invalid_page"}`, w.Body.String())
		})
	}
}

func TestCollectionReviewCategoryCapacityHonorsEnforcement(t *testing.T) {
	ts, owner, first, serverID := setupOwnerAndMember(t)
	second := ts.CreateTestUser(t, "category-capacity-second")
	ts.AddMemberToServer(t, serverID, second.ID, "member")
	categoryID := createTestCategory(t, ts, serverID, "category-capacity")
	roles := seedOverrideRoles(t, ts, serverID, categoryID, true, rbac.OverrideTargetLimit)

	limited := collectionOverridePut(t, ts, categoryOverridesPath(categoryID), owner.AccessToken, "user", first.ID, true)
	require.Equal(t, http.StatusConflict, limited.Code, limited.Body.String())
	assert.JSONEq(t, `{"error":"Collection limit reached","code":"collection_limit","collection":"category_overrides","limit":100}`, limited.Body.String())

	neutral := collectionOverridePut(t, ts, categoryOverridesPath(categoryID), owner.AccessToken, "role", roles[0], true)
	require.Equal(t, http.StatusOK, neutral.Code, neutral.Body.String())

	legacy := collectionOverridePut(t, ts, categoryOverridesPath(categoryID), owner.AccessToken, "user", first.ID, false)
	require.Equal(t, http.StatusOK, legacy.Code, legacy.Body.String())
}
