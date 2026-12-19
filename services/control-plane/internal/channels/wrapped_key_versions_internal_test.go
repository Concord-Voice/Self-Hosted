package channels

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/clientversion"
)

// versionsAt maps every id to version.
func versionsAt(version int, ids ...string) map[string]int {
	versions := make(map[string]int, len(ids))
	for _, id := range ids {
		versions[id] = version
	}
	return versions
}

// seedPublicKeys gives each raw test user a version 1 public key, which
// dbtest.CreateUser does not: a recipient without one is never fresh.
func seedPublicKeys(t *testing.T, db *sql.DB, userIDs ...string) {
	t.Helper()
	for _, userID := range userIDs {
		_, err := db.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 1)`,
			userID, []byte("test-public-key"))
		require.NoError(t, err)
	}
}

func wrappedKeyVersionsReason(t *testing.T, err error) string {
	t.Helper()
	var invalid *wrappedKeyVersionsError
	require.ErrorAs(t, err, &invalid)
	require.ErrorIs(t, err, errWrappedKeyVersionsInvalid)
	return invalid.reason
}

func TestValidateWrappedKeyVersions(t *testing.T) {
	a, b := uuid.NewString(), uuid.NewString()
	aliasA := "{" + strings.ToUpper(a) + "}"

	refused := []struct {
		name     string
		keys     map[string]string
		versions map[string]int
		reason   string
	}{
		{"nil versions", map[string]string{a: "w"}, nil, wrappedKeyVersionsMissing},
		{"empty versions", map[string]string{a: "w"}, map[string]int{}, wrappedKeyVersionsMissing},
		{"partial versions", map[string]string{a: "w", b: "w"}, map[string]int{a: 1}, wrappedKeyVersionsMissing},
		{"extra version", map[string]string{a: "w"}, map[string]int{a: 1, b: 1}, wrappedKeyVersionsExtra},
		{"version with no wraps", nil, map[string]int{a: 1}, wrappedKeyVersionsExtra},
		{"zero version", map[string]string{a: "w"}, map[string]int{a: 0}, wrappedKeyVersionsNonpositive},
		{"negative version", map[string]string{a: "w"}, map[string]int{a: -1}, wrappedKeyVersionsNonpositive},
		{"unparseable wrapped-key recipient", map[string]string{"not-a-uuid": "w"}, map[string]int{"not-a-uuid": 1}, wrappedKeyVersionsInvalidRecipient},
		{"unparseable version recipient", map[string]string{a: "w"}, map[string]int{a: 1, "not-a-uuid": 1}, wrappedKeyVersionsInvalidRecipient},
		// Order: a request with several faults always gets the first reason.
		{"invalid recipient before nonpositive", map[string]string{"x": "w", a: "w"}, map[string]int{a: 0}, wrappedKeyVersionsInvalidRecipient},
		{"nonpositive before missing", map[string]string{a: "w", b: "w"}, map[string]int{a: 0}, wrappedKeyVersionsNonpositive},
		{"missing before extra", map[string]string{a: "w"}, map[string]int{b: 1}, wrappedKeyVersionsMissing},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			for range 20 { // map order must not change the answer
				_, _, err := validateWrappedKeyVersions(tc.keys, tc.versions)
				assert.Equal(t, tc.reason, wrappedKeyVersionsReason(t, err))
			}
		})
	}

	aliases := []struct {
		name     string
		keys     map[string]string
		versions map[string]int
	}{
		{"equal wrapped-key aliases", map[string]string{a: "w", aliasA: "w"}, map[string]int{a: 1}},
		{"conflicting wrapped-key aliases", map[string]string{a: "w1", aliasA: "w2"}, map[string]int{a: 1}},
		{"equal version aliases", map[string]string{a: "w"}, map[string]int{a: 1, aliasA: 1}},
		{"conflicting version aliases", map[string]string{a: "w"}, map[string]int{a: 1, aliasA: 2}},
		// An alias collision is reported ahead of every later reason.
		{"alias before nonpositive", map[string]string{a: "w", aliasA: "w"}, map[string]int{a: 0}},
	}
	for _, tc := range aliases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := validateWrappedKeyVersions(tc.keys, tc.versions)
			require.ErrorIs(t, err, errDuplicateWrappedRecipient)
			assert.NotErrorIs(t, err, errWrappedKeyVersionsInvalid)
		})
	}

	t.Run("cross-map spellings of one recipient are accepted", func(t *testing.T) {
		keys, versions, err := validateWrappedKeyVersions(map[string]string{aliasA: "w"}, map[string]int{a: 3})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{a: "w"}, keys)
		assert.Equal(t, map[string]int{a: 3}, versions)
	})

	t.Run("complete maps return their canonical form", func(t *testing.T) {
		upperB := strings.ToUpper(b)
		keys, versions, err := validateWrappedKeyVersions(
			map[string]string{a: "wa", upperB: "wb"}, map[string]int{aliasA: 1, b: 7})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{a: "wa", b: "wb"}, keys)
		assert.Equal(t, map[string]int{a: 1, b: 7}, versions)
	})

	t.Run("two empty maps pass to the route's own empty-map check", func(t *testing.T) {
		keys, versions, err := validateWrappedKeyVersions(nil, nil)
		require.NoError(t, err)
		assert.Empty(t, keys)
		assert.Empty(t, versions)
	})
}

func TestWrappedKeyVersionsResponse(t *testing.T) {
	status, body, known := wrappedKeyVersionsResponse(&wrappedKeyVersionsError{reason: wrappedKeyVersionsExtra})
	require.True(t, known)
	assert.Equal(t, http.StatusBadRequest, status)
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	assert.JSONEq(t, `{"error":"Wrapped key versions must match wrapped keys","code":"wrapped_key_versions_invalid","reason":"extra"}`, string(encoded))

	status, body, known = wrappedKeyVersionsResponse(errDuplicateWrappedRecipient)
	require.True(t, known)
	assert.Equal(t, http.StatusBadRequest, status)
	encoded, err = json.Marshal(body)
	require.NoError(t, err)
	assert.JSONEq(t, `{"error":"Duplicate wrapped-key recipient"}`, string(encoded))

	_, _, known = wrappedKeyVersionsResponse(errInjected)
	assert.False(t, known)

	// The distribution error mapping answers the in-transaction backstop the
	// same way.
	status, _, known = keyDistributionErrorResponse(&wrappedKeyVersionsError{reason: wrappedKeyVersionsMissing})
	require.True(t, known)
	assert.Equal(t, http.StatusBadRequest, status)
}

// A direct caller that omits a version gets an error, never the unguarded
// insert the routes used to fall back to.
func TestSplitStaleChannelKeyTargets_MissingVersionFailsTheBatch(t *testing.T) {
	target := uuid.NewString()
	// The check runs before any statement, so no transaction is needed.
	insert, stale, err := splitStaleChannelKeyTargetsTx(context.Background(), nil, []string{target}, map[string]int{})
	assert.Equal(t, wrappedKeyVersionsMissing, wrappedKeyVersionsReason(t, err))
	assert.Nil(t, insert)
	assert.Nil(t, stale)
}

func TestDistributeDMKeys_MissingVersionFailsTheBatch(t *testing.T) {
	f := newBudgetFixture(t)
	late := dbtest.CreateUser(t, f.db).String()
	seedPublicKeys(t, f.db, late)
	_, err := f.db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, f.conv, late)
	require.NoError(t, err)
	one := 1

	_, err = f.h.distributeDMKeys(context.Background(), f.owner, "", f.conv, f.wraps(late), nil,
		dmRotationRequest{explicitVersion: &one})

	assert.Equal(t, wrappedKeyVersionsMissing, wrappedKeyVersionsReason(t, err))
	assert.Empty(t, f.versions(t, late), "nothing is written")
}

// floorRequest runs one request through handler and returns its recorder.
func floorRequest(t *testing.T, handler gin.HandlerFunc, platform, version string) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	r.POST("/wrap", handler, func(c *gin.Context) { c.Status(http.StatusNoContent) })
	req := httptest.NewRequest(http.MethodPost, "/wrap", nil)
	if platform != "" {
		req.Header.Set(middleware.ClientPlatformHeader, platform)
	}
	if version != "" {
		req.Header.Set(middleware.ClientVersionHeader, version)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestRequireDesktopWrappedKeyVersionsFloor(t *testing.T) {
	gin.SetMode(gin.TestMode)
	floor := RequireDesktopWrappedKeyVersionsFloor()

	t.Run("the floor constant is a stable version", func(t *testing.T) {
		_, err := clientversion.Parse(DesktopWrappedKeyVersionsFloor)
		require.NoError(t, err)
	})

	t.Run("an older Desktop gets CLIENT_MIN_VERSION's 403 byte for byte", func(t *testing.T) {
		gate := middleware.RequireClientVersion(middleware.ClientMinimums{Desktop: DesktopWrappedKeyVersionsFloor})
		for _, version := range []string{"0.4.3", "0.4.0-pilot.2", "0.1.0"} {
			got := floorRequest(t, floor, "", version)
			want := floorRequest(t, gate, "", version)
			require.Equal(t, http.StatusForbidden, got.Code, version)
			assert.Equal(t, want.Code, got.Code, version)
			assert.Equal(t, want.Body.String(), got.Body.String(), version)
			assert.Contains(t, got.Body.String(), `"code":"CLIENT_VERSION_TOO_OLD"`)
			assert.Contains(t, got.Body.String(), `"requiredMinVersion":"`+DesktopWrappedKeyVersionsFloor+`"`)
		}
	})

	passes := []struct{ name, platform, version string }{
		{"the floor release", "", DesktopWrappedKeyVersionsFloor},
		{"a newer release", "", "1.0.0"},
		{"a Pilot of a later base", "", "0.5.0-pilot.1"},
		{"no version header", "", ""},
		{"an unparseable version", "", "garbage"},
		{"an invalid Pilot spelling", "", "0.4.1-pilot.1"},
		{"iOS", "ios", "0.0.1"},
		{"Android", "android", "0.0.1"},
		{"an unknown platform, left to the group gate", "web", "0.0.1"},
	}
	for _, tc := range passes {
		t.Run("passes "+tc.name, func(t *testing.T) {
			w := floorRequest(t, floor, tc.platform, tc.version)
			assert.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
		})
	}

	t.Run("a floor that does not parse refuses every identified Desktop", func(t *testing.T) {
		w := floorRequest(t, requireDesktopClientFloor("not-a-version"), "", "9.9.9")
		assert.Equal(t, http.StatusForbidden, w.Code)
	})
}

// hookRequest builds a gin context for a distribution POST by actorID.
func hookRequest(t *testing.T, actorID string, body map[string]interface{}) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(encoded)))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user_id", actorID)
	return c, w
}

// rotatePublicKeyHook commits a recipient key rotation from inside the window
// between the route's map check and its transaction.
func rotatePublicKeyHook(t *testing.T, db *sql.DB, userID string, calls *int) func() {
	return func() {
		*calls++
		_, err := db.Exec(`UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`, userID)
		require.NoError(t, err)
	}
}

// A recipient key rotation that commits after the map check passed and before
// the distribution transaction opens is caught by the in-transaction freshness
// guard: the validated version is no longer current, so the wrap is skipped
// and the recipient gets a self-heal request. The channel paths are pinned
// against a rotation that holds its row lock across the request instead
// (TestDistributeChannelKeys_ConcurrentReset_ForShareSerializes and the
// creation lock test): their transactions need a login-family identity that
// this package cannot build without the router.
func TestWrappedKeyMapsAdmitted_RotationBeforeTheTransactionIsStale(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("dm rewrap", func(t *testing.T) {
		f := newBudgetFixture(t)
		late := dbtest.CreateUser(t, f.db).String()
		seedPublicKeys(t, f.db, late)
		_, err := f.db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, f.conv, late)
		require.NoError(t, err)
		calls := 0
		f.h.afterWrappedKeyMapsAdmitted = rotatePublicKeyHook(t, f.db, late, &calls)

		c, w := hookRequest(t, f.owner, map[string]interface{}{
			"wrapped_keys":         map[string]string{late: "wrapped-late"},
			"wrapped_key_versions": map[string]int{late: 1},
		})
		f.h.distributeDMKeysFromRequest(c, f.owner, f.conv)

		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, 1, calls)
		assert.JSONEq(t, `{"distributed":0,"context_type":"dm"}`, w.Body.String())
		assert.Empty(t, f.versions(t, late), "the stale wrap is not stored")
		var pending int
		require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM dm_pending_key_requests WHERE conversation_id = $1 AND user_id = $2`,
			f.conv, late).Scan(&pending))
		assert.Equal(t, 1, pending)
	})
}
