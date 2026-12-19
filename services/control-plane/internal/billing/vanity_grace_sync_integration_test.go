package billing

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
)

// The grace window moves only when the tier crosses the vanity entitlement, so
// a repeated or replayed reconcile at the same entitlement leaves it alone.
func TestSyncVanityInviteGraceTx_OnlyOnEntitlementTransition(t *testing.T) {
	env := newTestService(t, newFakeStripe(t))
	user := newPayer(t, env, "cus_vanity_grace")
	srv := createServerAndMember(t, env, user, false)
	_, err := env.DB.Exec(`INSERT INTO server_vanity_invites (server_id, slug, created_by) VALUES ($1, 'grace-sync', $2)`, srv, user)
	require.NoError(t, err)

	sync := func(before, after string) {
		tx, err := env.DB.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		require.NoError(t, syncVanityInviteGraceTx(t.Context(), tx, srv, before, after))
		require.NoError(t, tx.Commit())
	}
	grace := func() sql.NullTime {
		var g sql.NullTime
		require.NoError(t, env.DB.QueryRow(`SELECT grace_expires_at FROM server_vanity_invites WHERE server_id = $1`, srv).Scan(&g))
		return g
	}
	const up, down = entitlements.TierMach2, entitlements.TierGroundspeed

	sync(down, down)
	require.False(t, grace().Valid, "no transition must not arm grace")

	sync(up, down)
	armed := grace()
	require.True(t, armed.Valid, "losing the entitlement must arm grace")

	sync(down, down)
	require.WithinDuration(t, armed.Time, grace().Time, time.Microsecond, "a repeat below tier must not restart grace")

	sync(up, up)
	require.True(t, grace().Valid, "a repeat at tier must not clear a running grace")

	sync(down, up)
	require.False(t, grace().Valid, "regaining the entitlement must clear grace")
}
