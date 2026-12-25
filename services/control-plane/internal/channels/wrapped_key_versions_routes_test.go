package channels_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/channels"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

const (
	fmtUserRLKeyCreateChannel = "ratelimit:user:%s:POST:/api/v1/channels"
	fmtUserRLKeyChannelKeys   = "ratelimit:user:%s:POST:/api/v1/channels/:id/keys"
	wrappedKeyVersionsInvalid = `{"error":"Wrapped key versions must match wrapped keys","code":"wrapped_key_versions_invalid","reason":%q}`
)

// wrapRoute is one of the four routes that bind wrapped keys, set up with an
// actor, the recipients a complete batch names, and a count of every row the
// route can write. A refused request must leave that count at zero.
type wrapRoute struct {
	name       string
	ts         *testhelpers.TestServer
	actor      testhelpers.TestUser
	path       string
	recipients []string
	// extra holds the body fields other than the two maps.
	extra   map[string]interface{}
	written func(t *testing.T) int
}

func (r wrapRoute) resetUserLimits(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, format := range []string{fmtUserRLKeyCreateChannel, fmtUserRLKeyChannelKeys, fmtUserRLKeyUnifiedDist, fmtUserRLKeyDMRotate} {
		require.NoError(t, r.ts.Redis.Del(ctx, fmt.Sprintf(format, r.actor.ID)).Err())
	}
}

func (r wrapRoute) body(wrapped map[string]string, versions interface{}) map[string]interface{} {
	body := map[string]interface{}{"wrapped_keys": wrapped}
	for k, v := range r.extra {
		body[k] = v
	}
	if versions != nil {
		body["wrapped_key_versions"] = versions
	}
	return body
}

func (r wrapRoute) post(t *testing.T, body interface{}, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	r.resetUserLimits(t)
	if headers == nil {
		headers = testhelpers.AuthHeaders(r.actor.AccessToken)
	}
	return r.ts.DoRequest(http.MethodPost, r.path, body, headers)
}

func (r wrapRoute) postRaw(t *testing.T, document string) *httptest.ResponseRecorder {
	t.Helper()
	r.resetUserLimits(t)
	req := httptest.NewRequest(http.MethodPost, r.path, strings.NewReader(document))
	req.Header = testhelpers.AuthHeaders(r.actor.AccessToken)
	w := httptest.NewRecorder()
	r.ts.Router.ServeHTTP(w, req)
	return w
}

func (r wrapRoute) wraps() map[string]string {
	wrapped := make(map[string]string, len(r.recipients))
	for _, id := range r.recipients {
		wrapped[id] = testhelpers.ValidCiphertext()
	}
	return wrapped
}

func newCreateChannelRoute(t *testing.T) wrapRoute {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "wkvcreate")
	serverID := ts.CreateTestServer(t, owner.ID, "Wrapped Key Versions Create")
	member := ts.CreateTestUser(t, "wkvcreatemember")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	return wrapRoute{
		name: "create channel", ts: ts, actor: owner, path: pathChannels,
		recipients: []string{owner.ID, member.ID},
		extra:      map[string]interface{}{keyServerID: serverID, "name": "wkv-created", "type": "text"},
		written: func(t *testing.T) int {
			return rowCount(t, ts, `SELECT COUNT(*) FROM channels WHERE server_id = $1 AND name = 'wkv-created'`, serverID)
		},
	}
}

func newDistributeChannelRoute(t *testing.T) wrapRoute {
	ts, owner, serverID, channelID := setupEncryptedChannel(t)
	member := ts.CreateTestUser(t, "wkvdistmember")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	return wrapRoute{
		name: "distribute channel keys", ts: ts, actor: owner, path: pathChannelsPrefix + channelID + pathKeys,
		recipients: []string{member.ID},
		written: func(t *testing.T) int {
			return rowCount(t, ts, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, channelID, member.ID) +
				rowCount(t, ts, `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1`, channelID)
		},
	}
}

func newDistributeDMRoute(t *testing.T) wrapRoute {
	ts := setupTS(t)
	user1 := ts.CreateTestUser(t, "wkvdm1")
	user2 := ts.CreateTestUser(t, "wkvdm2")
	ts.CreateFriendship(t, user1.ID, user2.ID, "accepted")
	convID := ts.CreateDMConversation(t, user1.ID, user2.ID)
	return wrapRoute{
		name: "distribute dm keys", ts: ts, actor: user1, path: pathE2EEKeys + convID,
		recipients: []string{user2.ID},
		written: func(t *testing.T) int {
			return rowCount(t, ts, `SELECT COUNT(*) FROM dm_channel_keys WHERE conversation_id = $1`, convID) +
				rowCount(t, ts, `SELECT COUNT(*) FROM dm_pending_key_requests WHERE conversation_id = $1`, convID)
		},
	}
}

func newRotateDMRoute(t *testing.T) wrapRoute {
	ts := setupTS(t)
	user1 := ts.CreateTestUser(t, "wkvrot1")
	user2 := ts.CreateTestUser(t, "wkvrot2")
	ts.CreateFriendship(t, user1.ID, user2.ID, "accepted")
	convID := ts.CreateDMConversation(t, user1.ID, user2.ID)
	ts.SeedDMKey(t, convID, user1.ID, 1)
	ts.SeedDMKey(t, convID, user2.ID, 1)
	return wrapRoute{
		name: "rotate dm key", ts: ts, actor: user1, path: pathDMConversationsPrefix + convID + pathRotateKey,
		recipients: []string{user1.ID, user2.ID},
		extra:      map[string]interface{}{"key_version": 2},
		written: func(t *testing.T) int {
			return rowCount(t, ts, `SELECT COUNT(*) FROM dm_channel_keys WHERE conversation_id = $1 AND key_version = 2`, convID) +
				rowCount(t, ts, `SELECT COUNT(*) FROM dm_key_revocations WHERE conversation_id = $1`, convID) +
				dmBudgetCount(t, ts, fmt.Sprintf(fmtRateLimitDMRotateKey, convID))
		},
	}
}

// allWrapRoutes lists the four wrap routes; the two DM routes come last.
var allWrapRoutes = []struct {
	name  string
	build func(*testing.T) wrapRoute
}{
	{"create channel", newCreateChannelRoute},
	{"distribute channel keys", newDistributeChannelRoute},
	{"distribute dm keys", newDistributeDMRoute},
	{"rotate dm key", newRotateDMRoute},
}

// Every wrap route refuses a wrapped_key_versions map that does not name
// exactly the wrapped_keys recipients at version 1 or higher, with the same
// body, before writing any row or spending any rotation budget; and the same
// batch with a complete map succeeds.
func TestWrapRoutes_RefuseIncompleteWrappedKeyVersions(t *testing.T) {
	for _, setup := range allWrapRoutes {
		t.Run(setup.name, func(t *testing.T) {
			route := setup.build(t)
			complete := route.ts.WrappedKeyVersions(t, route.wraps())
			first := route.recipients[0]
			stranger := "00000000-0000-4000-8000-000000000001"
			partial := map[string]int{}
			if len(route.recipients) > 1 {
				partial[first] = complete[first]
			}
			withExtra := map[string]int{stranger: 1}
			for id, v := range complete {
				withExtra[id] = v
			}
			nonpositive := map[string]int{}
			for id := range complete {
				nonpositive[id] = 1
			}
			nonpositive[first] = 0
			badID := route.wraps()
			badID["not-a-uuid"] = testhelpers.ValidCiphertext()
			badIDVersions := map[string]int{"not-a-uuid": 1}
			for id, v := range complete {
				badIDVersions[id] = v
			}
			aliased := route.wraps()
			aliased["{"+strings.ToUpper(first)+"}"] = aliased[first]

			refusals := []struct {
				name     string
				body     map[string]interface{}
				wantBody string
			}{
				{"absent map", route.body(route.wraps(), nil), fmt.Sprintf(wrappedKeyVersionsInvalid, "missing")},
				{"empty map", route.body(route.wraps(), map[string]int{}), fmt.Sprintf(wrappedKeyVersionsInvalid, "missing")},
				{"partial map", route.body(route.wraps(), partial), fmt.Sprintf(wrappedKeyVersionsInvalid, "missing")},
				{"extra recipient", route.body(route.wraps(), withExtra), fmt.Sprintf(wrappedKeyVersionsInvalid, "extra")},
				{"version zero", route.body(route.wraps(), nonpositive), fmt.Sprintf(wrappedKeyVersionsInvalid, "nonpositive")},
				{"non-uuid recipient", route.body(badID, badIDVersions), fmt.Sprintf(wrappedKeyVersionsInvalid, "invalid_recipient")},
				{"equal aliases in one map", route.body(aliased, complete), `{"error":"Duplicate wrapped-key recipient"}`},
				{"string version", route.body(route.wraps(), map[string]interface{}{first: "1"}), `{"error":"Invalid request body"}`},
				{"fractional version", route.body(route.wraps(), map[string]interface{}{first: 1.5}), `{"error":"Invalid request body"}`},
			}
			for _, tc := range refusals {
				w := route.post(t, tc.body, nil)
				require.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", tc.name, w.Body.String())
				assert.JSONEq(t, tc.wantBody, w.Body.String(), tc.name)
				assert.Zero(t, route.written(t), "%s wrote nothing", tc.name)
			}

			w := route.post(t, route.body(route.wraps(), complete), nil)
			require.Contains(t, []int{http.StatusOK, http.StatusCreated}, w.Code, w.Body.String())
			assert.Positive(t, route.written(t), "the complete batch is written")
		})
	}
}

// Go's decoder keeps the last of two members with one name, so a literal
// duplicate key never reaches the validator as two entries. This pins that the
// kept value is the one validated.
func TestWrapRoutes_LiteralDuplicateVersionKeyKeepsTheLastValue(t *testing.T) {
	route := newDistributeChannelRoute(t)
	member := route.recipients[0]
	ciphertext := testhelpers.ValidCiphertext()

	w := route.postRaw(t, fmt.Sprintf(`{"wrapped_keys":{%q:%q},"wrapped_key_versions":{%q:1,%q:0}}`, member, ciphertext, member, member))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.JSONEq(t, fmt.Sprintf(wrappedKeyVersionsInvalid, "nonpositive"), w.Body.String())
	assert.Zero(t, route.written(t))

	w = route.postRaw(t, fmt.Sprintf(`{"wrapped_keys":{%q:%q},"wrapped_key_versions":{%q:0,%q:1}}`, member, ciphertext, member, member))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, 1, route.written(t))
}

// A recipient with no public key cannot match any claimed version, so the
// guard skips it as stale instead of storing a wrap nobody can verify.
func TestDistributeChannelKeys_KeylessRecipientIsStale(t *testing.T) {
	route := newDistributeChannelRoute(t)
	member := route.recipients[0]
	_, err := route.ts.DB.Exec(`DELETE FROM public_keys WHERE user_id = $1`, member)
	require.NoError(t, err)

	w := route.post(t, route.body(route.wraps(), map[string]int{member: 1}), nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, float64(0), body["distributed"], w.Body.String())
	assert.Equal(t, float64(1), body["skipped_stale"], w.Body.String())
	assert.Zero(t, rowCount(t, route.ts, `SELECT COUNT(*) FROM channel_keys WHERE user_id = $1`, member))
}

// A refused map is answered before the DM rotation budget is reserved: more
// refusals in a row than the daily budget leave it untouched, a
// refusal against a spent budget still gets its own 400 rather than the 429,
// and a valid unfenced rotation still goes through.
func TestWrapRoutes_RefusedMapSpendsNoRotationBudget(t *testing.T) {
	for _, setup := range allWrapRoutes[2:] {
		t.Run(setup.name, func(t *testing.T) {
			route := setup.build(t)
			convID := route.path[len(pathE2EEKeys):]
			if strings.HasPrefix(route.path, pathDMConversationsPrefix) {
				convID = strings.TrimSuffix(route.path[len(pathDMConversationsPrefix):], pathRotateKey)
			}
			budgetKey := fmt.Sprintf(fmtRateLimitDMRotateKey, convID)
			body := route.body(route.wraps(), nil)
			body["key_version"] = 2
			for i := 0; i <= dmlimits.MaxGroupParticipants; i++ {
				w := route.post(t, body, nil)
				require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			}
			assert.Zero(t, dmBudgetCount(t, route.ts, budgetKey), "a refused map reserves nothing")

			// With the budget spent, a refused map still answers its own 400
			// rather than the budget's 429: the map is judged before any
			// reservation is attempted.
			require.NoError(t, route.ts.Redis.Set(context.Background(), budgetKey, dmlimits.MaxGroupParticipants, 24*time.Hour).Err())
			w := route.post(t, body, nil)
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.JSONEq(t, fmt.Sprintf(wrappedKeyVersionsInvalid, "missing"), w.Body.String())
			assert.Equal(t, dmlimits.MaxGroupParticipants, dmBudgetCount(t, route.ts, budgetKey))
			require.NoError(t, route.ts.Redis.Del(context.Background(), budgetKey).Err())

			if !strings.HasPrefix(route.path, pathDMConversationsPrefix) {
				// The unified route's successor claim needs an epoch to succeed.
				route.ts.SeedDMKey(t, convID, route.actor.ID, 1)
				route.recipients = append(route.recipients, route.actor.ID)
			}
			body = route.body(route.wraps(), route.ts.WrappedKeyVersions(t, route.wraps()))
			body["key_version"] = 2
			w = route.post(t, body, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, 1, dmBudgetCount(t, route.ts, budgetKey), "the valid rotation spent one slot")
		})
	}
}

// CreateChannel reads its members' public-key versions only after it holds
// their users rows, which every key reset rotates under. A reset in flight
// therefore blocks the creation at the users lock, never at the public_keys
// read, and the creation then sees the rotated key and skips that member.
func TestCreateChannel_ConcurrentResetBlocksAtTheUsersLock(t *testing.T) {
	route := newCreateChannelRoute(t)
	ts := route.ts
	member := route.recipients[1]
	versions := ts.WrappedKeyVersions(t, route.wraps())

	resetTx, err := ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = resetTx.Rollback() }()
	var resetPID int
	require.NoError(t, resetTx.QueryRow(`SELECT pg_backend_pid()`).Scan(&resetPID))
	_, err = resetTx.Exec(`SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE`, member)
	require.NoError(t, err)
	_, err = resetTx.Exec(`UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`, member)
	require.NoError(t, err)

	done := make(chan *httptest.ResponseRecorder, 1)
	body := route.body(route.wraps(), versions)
	headers := testhelpers.AuthHeaders(route.actor.AccessToken)
	route.resetUserLimits(t)
	go func() { done <- ts.DoRequest(http.MethodPost, route.path, body, headers) }()

	waitUntilBlockedBy(t, ts, resetPID)
	var blocked string
	require.NoError(t, ts.DB.QueryRow(`SELECT query FROM pg_stat_activity
		WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)) LIMIT 1`, resetPID).Scan(&blocked))
	assert.NotContains(t, blocked, "public_keys", "the creation waits on the users lock, not the key read")
	assert.Contains(t, blocked, "users")
	require.NoError(t, resetTx.Commit())

	w := <-done
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var channelID string
	require.NoError(t, ts.DB.QueryRow(`SELECT id FROM channels WHERE name = 'wkv-created' AND server_id = $1`,
		route.extra[keyServerID]).Scan(&channelID))
	assert.Zero(t, rowCount(t, ts, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, channelID, member),
		"the member whose key rotated is skipped")
	assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`, channelID, member),
		"and queued for a re-wrap")
	assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, channelID, route.actor.ID))
}

// The built-in Desktop floor is wired on the four wrap routes and not on the
// key read; Mobile, and a Desktop at the floor, still meet the 400.
func TestWrapRoutes_DesktopFloor(t *testing.T) {
	desktop := func(token, version string) http.Header {
		h := testhelpers.AuthHeaders(token)
		h.Set(middleware.ClientVersionHeader, version)
		return h
	}
	for _, setup := range allWrapRoutes {
		t.Run(setup.name, func(t *testing.T) {
			route := setup.build(t)
			incomplete := route.body(route.wraps(), nil)

			w := route.post(t, incomplete, desktop(route.actor.AccessToken, "0.4.3"))
			require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), `"code":"CLIENT_VERSION_TOO_OLD"`)
			assert.Contains(t, w.Body.String(), fmt.Sprintf(`"requiredMinVersion":%q`, channels.DesktopWrappedKeyVersionsFloor))

			mobile := testhelpers.AuthHeaders(route.actor.AccessToken)
			mobile.Set(middleware.ClientPlatformHeader, "ios")
			mobile.Set(middleware.ClientVersionHeader, "0.0.1")
			w = route.post(t, incomplete, mobile)
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.JSONEq(t, fmt.Sprintf(wrappedKeyVersionsInvalid, "missing"), w.Body.String())

			w = route.post(t, incomplete, desktop(route.actor.AccessToken, channels.DesktopWrappedKeyVersionsFloor))
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Zero(t, route.written(t))
		})
	}

	t.Run("the key read is not gated", func(t *testing.T) {
		ts, owner, _, channelID := setupEncryptedChannel(t)
		w := ts.DoRequest(http.MethodGet, pathChannelsPrefix+channelID+pathKeys, nil, desktop(owner.AccessToken, "0.4.3"))
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})
}
