package channels_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectionReviewPagesMapCandidateQueryFailuresTo500(t *testing.T) {
	for _, tc := range []struct {
		name, fragment, want string
		path                 func(string) string
		seed                 func(*testing.T, *testhelpers.TestServer, string, string)
	}{
		{
			name:     "channels",
			fragment: `FROM channels`,
			want:     `{"error":"Failed to fetch channels"}`,
			path: func(serverID string) string {
				return pathServersPrefix + serverID + pathChannelsSuffix + "?page=v1"
			},
			seed: func(t *testing.T, ts *testhelpers.TestServer, serverID, _ string) {
				ts.CreateTestChannel(t, serverID, "collection-review-query-fault")
			},
		},
		{
			name:     "channel groups",
			fragment: `FROM channel_groups`,
			want:     `{"error":"Failed to fetch channel groups"}`,
			path: func(serverID string) string {
				return groupsPath(serverID) + "?page=v1"
			},
			seed: func(t *testing.T, ts *testhelpers.TestServer, serverID, token string) {
				collectionReviewCreateGroup(t, ts, serverID, "collection-review-query-fault", token)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook, db := stmthook.Open(t)
			ts := testhelpers.SetupTestServerWithRouterDB(t, db)
			owner := ts.CreateTestUser(t, "collection-review-query-owner-"+uuid.NewString()[:8])
			serverID := ts.CreateTestServer(t, owner.ID, "Collection review query failure")

			tc.seed(t, ts, serverID, owner.AccessToken)
			hook.ArmArg([]string{tc.fragment}, serverID, nil, stmthook.ErrInjected)

			w := ts.DoRequest(http.MethodGet, tc.path(serverID), nil, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			assert.JSONEq(t, tc.want, w.Body.String())
			seen, betweenErr := hook.Report()
			require.Equal(t, 1, seen)
			require.NoError(t, betweenErr)
		})
	}
}

func TestCollectionReviewGroupMoveReadFailureRollsBack(t *testing.T) {
	hook, db := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, db)
	owner := ts.CreateTestUser(t, "collection-review-rank-owner-"+uuid.NewString()[:8])
	serverID := ts.CreateTestServer(t, owner.ID, "Collection review rank failure")
	firstID := collectionReviewCreateGroup(t, ts, serverID, "first", owner.AccessToken)
	_ = collectionReviewCreateGroup(t, ts, serverID, "second", owner.AccessToken)
	revision := collectionReviewGroupRevision(t, ts, serverID, owner.AccessToken)

	hook.ArmArg([]string{`SELECT id,position FROM channel_groups WHERE server_id=$1`}, serverID, nil, stmthook.ErrInjected)
	w := collectionReviewMoveRequest(t, ts, owner.AccessToken, groupPath(serverID, firstID), map[string]any{
		"destination_rank": 1,
		"order_revision":   revision,
	})
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"Failed to update channel group"}`, w.Body.String())
	seen, betweenErr := hook.Report()
	require.Equal(t, 1, seen)
	require.NoError(t, betweenErr)

	var position int
	require.NoError(t, ts.DB.QueryRow(`SELECT position FROM channel_groups WHERE id = $1`, firstID).Scan(&position))
	assert.Equal(t, 0, position, "a rank read failure must not partially update the target group")
}

func TestCollectionReviewGroupMoveNormalizationFailureRollsBack(t *testing.T) {
	hook, db := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, db)
	owner := ts.CreateTestUser(t, "collection-review-normalize-owner-"+uuid.NewString()[:8])
	serverID := ts.CreateTestServer(t, owner.ID, "Collection review normalization failure")
	firstID := collectionReviewCreateGroup(t, ts, serverID, "first", owner.AccessToken)
	secondID := collectionReviewCreateGroup(t, ts, serverID, "second", owner.AccessToken)
	revision := collectionReviewGroupRevision(t, ts, serverID, owner.AccessToken)

	hook.ArmArg([]string{`UPDATE channel_groups AS g`}, serverID, nil, stmthook.ErrInjected)
	w := collectionReviewMoveRequest(t, ts, owner.AccessToken, groupPath(serverID, firstID), map[string]any{
		"destination_rank": 1,
		"order_revision":   revision,
	})
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"Failed to update channel group"}`, w.Body.String())
	seen, betweenErr := hook.Report()
	require.Equal(t, 1, seen)
	require.NoError(t, betweenErr)

	positions := make(map[string]int, 2)
	rows, err := ts.DB.Query(`SELECT id, position FROM channel_groups WHERE id = ANY($1::uuid[])`, "{"+firstID+","+secondID+"}")
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	for rows.Next() {
		var id string
		var position int
		require.NoError(t, rows.Scan(&id, &position))
		positions[id] = position
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, map[string]int{firstID: 0, secondID: 1}, positions,
		"a failed normalization must roll back every reordered rank")
}

func collectionReviewCreateGroup(t *testing.T, ts *testhelpers.TestServer, serverID, name, token string) string {
	t.Helper()
	w := ts.DoRequest(http.MethodPost, groupsPath(serverID), map[string]any{"name": name}, testhelpers.AuthHeaders(token))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, w, &body)
	group := testhelpers.JSONField[map[string]any](t, body, "channel_group")
	return testhelpers.JSONField[string](t, group, "id")
}

func collectionReviewGroupRevision(t *testing.T, ts *testhelpers.TestServer, serverID, token string) string {
	t.Helper()
	w := ts.DoRequest(http.MethodGet, groupsPath(serverID)+"?page=v1", nil, testhelpers.AuthHeaders(token))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, w, &body)
	return testhelpers.JSONField[string](t, body, "order_revision")
}

func collectionReviewMoveRequest(t *testing.T, ts *testhelpers.TestServer, token, path string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPatch, path, bytes.NewReader(payload)).WithContext(collection.WithEnforcement(context.Background()))
	req.Header = testhelpers.AuthHeaders(token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, req)
	return w
}
