package rbac_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Security#67 path 9: a plain channel VIEW deny written through the override
// route purges the denied member's wrapped key and pending key request in the
// same transaction and records a revocation. A member who keeps VIEW keeps both.
func TestUpsertChannelOverride_ViewDenyPurgesKeysAndPending(t *testing.T) {
	ts, owner, denied, serverID := setupOwnerAndMember(t)
	kept := ts.CreateTestUser(t, "hkept"+uuid.New().String()[:6])
	ts.AddMemberToServer(t, serverID, kept.ID, "member")
	channelID := ts.CreateTestChannel(t, serverID, "view-deny-purge")

	for _, userID := range []string{denied.ID, kept.ID} {
		_, err := ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
			channelID, userID,
		)
		require.NoError(t, err)
		_, err = ts.DB.Exec(
			`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, channelID, userID,
		)
		require.NoError(t, err)
	}

	w := ts.DoRequest("PUT", channelOverridesPath(channelID), map[string]interface{}{
		"target_type": "user",
		"target_id":   denied.ID,
		"allow":       "0",
		"deny":        bitsJSON(int64(rbac.PermViewTextChannels)),
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	count := func(query string, args ...interface{}) int {
		t.Helper()
		var n int
		require.NoError(t, ts.DB.QueryRow(query, args...).Scan(&n))
		return n
	}
	const keysQ = `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`
	const pendingQ = `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`

	assert.Zero(t, count(keysQ, channelID, denied.ID), "denied member keeps a wrapped key")
	assert.Zero(t, count(pendingQ, channelID, denied.ID), "denied member keeps a pending key request")
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, channelID))
	assert.Equal(t, 1, count(keysQ, channelID, kept.ID), "kept member lost its wrapped key")
	assert.Equal(t, 1, count(pendingQ, channelID, kept.ID), "kept member lost its pending key request")
}
