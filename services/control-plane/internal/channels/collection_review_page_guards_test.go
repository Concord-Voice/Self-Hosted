package channels_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCollectionReviewGroupPageGuards ensures negotiation does not bypass the
// route's identifier, membership, or signed-continuation checks.
func TestCollectionReviewGroupPageGuards(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	outsider := ts.CreateTestUser(t, "collection-page-outsider")

	t.Run("rejects malformed server identifier before paging", func(t *testing.T) {
		w := ts.DoRequest(http.MethodGet, groupsPath("not-a-uuid")+"?page=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	})

	t.Run("does not disclose group pages to non-members", func(t *testing.T) {
		w := ts.DoRequest(http.MethodGet, groupsPath(serverID)+"?page=v1", nil, testhelpers.AuthHeaders(outsider.AccessToken))
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	})

	t.Run("rejects an unsigned group continuation", func(t *testing.T) {
		w := ts.DoRequest(http.MethodGet, groupsPath(serverID)+"?page=v1&cursor=forged", nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	})

	t.Run("does not reuse a group continuation for channels", func(t *testing.T) {
		createGroup(t, ts, serverID, "collection-route-a", owner.AccessToken)
		createGroup(t, ts, serverID, "collection-route-b", owner.AccessToken)
		first := ts.DoRequest(http.MethodGet, groupsPath(serverID)+"?page=v1&limit=1", nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, first.Code, first.Body.String())
		var body map[string]interface{}
		testhelpers.ParseJSON(t, first, &body)
		cursor, ok := body["next_cursor"].(string)
		require.True(t, ok, "fixture must issue a group continuation: %v", body)

		channels := ts.DoRequest(http.MethodGet, pathServersPrefix+serverID+pathChannelsSuffix+"?page=v1&cursor="+cursor, nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, channels.Code, channels.Body.String())
	})
}

// TestCollectionReviewChannelPageRejectsUnsignedContinuation keeps the channel
// reader from treating an arbitrary cursor as a database ordering key.
func TestCollectionReviewChannelPageRejectsUnsignedContinuation(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	ts.CreateTestChannel(t, serverID, "collection-cursor-channel")

	w := ts.DoRequest(http.MethodGet, pathServersPrefix+serverID+pathChannelsSuffix+"?page=v1&cursor=forged", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
}
