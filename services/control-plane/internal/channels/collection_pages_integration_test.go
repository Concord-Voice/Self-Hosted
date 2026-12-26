package channels_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateChannelGroupEnforcedCapReturnsGenericCollectionLimit(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	_, err := ts.DB.Exec(`
		INSERT INTO channel_groups (id, server_id, name, position, created_at, updated_at)
		SELECT gen_random_uuid(), $1, 'existing-' || n, n, NOW(), NOW()
		FROM generate_series(0, 499) AS n`, serverID)
	require.NoError(t, err)

	payload, err := json.Marshal(map[string]string{"name": "refused-at-cap"})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, groupsPath(serverID), bytes.NewReader(payload)).
		WithContext(collection.WithEnforcement(context.Background()))
	req.Header = testhelpers.AuthHeaders(owner.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, req)

	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"Collection limit reached","code":"collection_limit","collection":"channel_groups","limit":500}`, w.Body.String())
	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM channel_groups WHERE server_id = $1`, serverID).Scan(&count))
	assert.Equal(t, 500, count, "the refused create must not escape the enforcement transaction")
}

func TestCreateChannelGroupEnforcedOneSlotAllowsExactlyOneConcurrentCreate(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	_, err := ts.DB.Exec(`
		INSERT INTO channel_groups (id, server_id, name, position, created_at, updated_at)
		SELECT gen_random_uuid(), $1, 'existing-' || n, n, NOW(), NOW()
		FROM generate_series(0, 498) AS n`, serverID)
	require.NoError(t, err)

	start := make(chan struct{})
	statuses := make(chan int, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			statuses <- enforcedGroupCreate(ts, owner.AccessToken, serverID, fmt.Sprintf("race-group-%d", i))
		}(i)
	}
	close(start)
	wg.Wait()
	close(statuses)

	assert.ElementsMatch(t, []int{http.StatusCreated, http.StatusConflict}, []int{<-statuses, <-statuses})
	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM channel_groups WHERE server_id = $1`, serverID).Scan(&count))
	assert.Equal(t, 500, count, "two concurrent admitted creates cannot exceed the enforced cap")
}

func enforcedGroupCreate(ts *testhelpers.TestServer, token, serverID, name string) int {
	payload, _ := json.Marshal(map[string]string{"name": name})
	req := httptest.NewRequest(http.MethodPost, groupsPath(serverID), bytes.NewReader(payload)).
		WithContext(collection.WithEnforcement(context.Background()))
	req.Header = testhelpers.AuthHeaders(token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, req)
	return w.Code
}

func TestChannelGroupsNegotiatedTraversalPreservesLegacyShape(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	for _, name := range []string{"First", "Second", "Third"} {
		createGroup(t, ts, serverID, name, owner.AccessToken)
	}

	legacy := ts.DoRequest(http.MethodGet, groupsPath(serverID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, legacy.Code)
	var legacyBody map[string]interface{}
	testhelpers.ParseJSON(t, legacy, &legacyBody)
	assert.Len(t, legacyBody["channel_groups"], 3)
	assert.NotContains(t, legacyBody, "next_cursor")
	assert.NotContains(t, legacyBody, "order_revision")

	cursor := ""
	seen := make([]string, 0, 3)
	for page := 0; page < 3; page++ {
		path := groupsPath(serverID) + "?page=v1&limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		w := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body map[string]interface{}
		testhelpers.ParseJSON(t, w, &body)
		groups, ok := body["channel_groups"].([]interface{})
		require.True(t, ok, "negotiated groups response: %v", body)
		require.NotEmpty(t, body["order_revision"])
		for _, raw := range groups {
			group, ok := raw.(map[string]interface{})
			require.True(t, ok, "channel group must be an object: %T", raw)
			id, ok := group["id"].(string)
			require.True(t, ok, "channel group id must be a string: %v", group)
			seen = append(seen, id)
		}
		next := body["next_cursor"]
		if next == nil {
			break
		}
		cursor, ok = next.(string)
		require.True(t, ok)
	}
	require.Len(t, seen, 3)
	assert.Len(t, channelPageUnique(seen), 3, "cursor traversal must not repeat groups")
}

func TestChannelsNegotiatedFirstPageEmbedsGroupsOnlyOnce(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	for _, name := range []string{"embedded-a", "embedded-b"} {
		createGroup(t, ts, serverID, name, owner.AccessToken)
	}
	for _, name := range []string{"page-a", "page-b", "page-c"} {
		ts.CreateTestChannel(t, serverID, name)
	}

	path := pathServersPrefix + serverID + pathChannelsSuffix + "?page=v1&limit=1"
	first := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	var firstBody map[string]interface{}
	testhelpers.ParseJSON(t, first, &firstBody)
	require.NotNil(t, firstBody["channels"])
	require.Contains(t, firstBody, "channel_groups")
	require.Contains(t, firstBody, "channel_groups_next_cursor")
	require.NotEmpty(t, firstBody["channel_groups_order_revision"])
	cursor, ok := firstBody["next_cursor"].(string)
	require.True(t, ok, "fixture must produce a channel continuation: %v", firstBody)

	second := ts.DoRequest(http.MethodGet, path+"&cursor="+cursor, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, second.Code, second.Body.String())
	var secondBody map[string]interface{}
	testhelpers.ParseJSON(t, second, &secondBody)
	assert.NotContains(t, secondBody, "channel_groups", "embedded groups appear only with the first channel page")
	assert.NotContains(t, secondBody, "channel_groups_next_cursor")
	assert.NotContains(t, secondBody, "channel_groups_order_revision")
}

func TestChannelGroupNegotiatedMoveRequiresCurrentRevision(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	firstID := createGroup(t, ts, serverID, "move-first", owner.AccessToken)
	_ = createGroup(t, ts, serverID, "move-second", owner.AccessToken)

	read := ts.DoRequest(http.MethodGet, groupsPath(serverID)+"?page=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, read.Code, read.Body.String())
	var page map[string]interface{}
	testhelpers.ParseJSON(t, read, &page)
	revision, ok := page["order_revision"].(string)
	require.True(t, ok)

	for name, body := range map[string]map[string]interface{}{
		"missing revision":            {"destination_rank": 1},
		"mixed legacy and negotiated": {"destination_rank": 1, "order_revision": revision, "position": 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := ts.DoRequest(http.MethodPatch, groupPath(serverID, firstID), body, testhelpers.AuthHeaders(owner.AccessToken))
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		})
	}

	stale := ts.DoRequest(http.MethodPatch, groupPath(serverID, firstID), map[string]interface{}{
		"destination_rank": 1, "order_revision": "stale",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusConflict, stale.Code, stale.Body.String())

	moved := ts.DoRequest(http.MethodPatch, groupPath(serverID, firstID), map[string]interface{}{
		"destination_rank": 1, "order_revision": revision,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, moved.Code, moved.Body.String())
	var movedBody map[string]interface{}
	testhelpers.ParseJSON(t, moved, &movedBody)
	assert.NotEmpty(t, movedBody["order_revision"])
	assert.NotEqual(t, revision, movedBody["order_revision"])

	legacy := ts.DoRequest(http.MethodPatch, groupPath(serverID, firstID), map[string]interface{}{"name": "legacy-name"}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, legacy.Code, legacy.Body.String())
	var legacyBody map[string]interface{}
	testhelpers.ParseJSON(t, legacy, &legacyBody)
	assert.NotContains(t, legacyBody, "order_revision")
}

func TestChannelGroupNegotiatedMoveRejectsOutOfCurrentRangeAndNormalizesSparsePositions(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	firstID := createGroup(t, ts, serverID, "sparse-first", owner.AccessToken)
	secondID := createGroup(t, ts, serverID, "sparse-second", owner.AccessToken)
	_, err := ts.DB.Exec(`
		UPDATE channel_groups
		SET position = CASE id
			WHEN $2::uuid THEN 12
			WHEN $3::uuid THEN 498
		END
		WHERE server_id = $1 AND id IN ($2::uuid, $3::uuid)`, serverID, firstID, secondID)
	require.NoError(t, err)

	read := ts.DoRequest(http.MethodGet, groupsPath(serverID)+"?page=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, read.Code, read.Body.String())
	var page map[string]interface{}
	testhelpers.ParseJSON(t, read, &page)
	revision, ok := page["order_revision"].(string)
	require.True(t, ok, "negotiated group page must include a string order_revision: %v", page)

	outOfRange := ts.DoRequest(http.MethodPatch, groupPath(serverID, firstID), map[string]interface{}{
		"destination_rank": 2, "order_revision": revision,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, outOfRange.Code, outOfRange.Body.String())

	moved := ts.DoRequest(http.MethodPatch, groupPath(serverID, firstID), map[string]interface{}{
		"destination_rank": 1, "order_revision": revision,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, moved.Code, moved.Body.String())
	var gotIDs []string
	var positions []int
	rows, err := ts.DB.Query(`SELECT id, position FROM channel_groups WHERE server_id = $1 ORDER BY position, created_at, id`, serverID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	for rows.Next() {
		var id string
		var position int
		require.NoError(t, rows.Scan(&id, &position))
		gotIDs = append(gotIDs, id)
		positions = append(positions, position)
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, []int{0, 1}, positions, "a negotiated move normalizes grandfathered sparse ranks")
	assert.Equal(t, []string{secondID, firstID}, gotIDs, "destination rank one places the moved group after the prior tail")
}

func channelPageUnique(values []string) map[string]struct{} {
	unique := make(map[string]struct{}, len(values))
	for _, value := range values {
		unique[value] = struct{}{}
	}
	return unique
}
