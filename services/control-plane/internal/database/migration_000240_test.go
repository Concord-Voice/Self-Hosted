package database_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000240And000241_SchemaTriggerAndGuardedDown(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	admin := testdb.AdminDB(t)

	owner := testhelpers.CreateUser(t, ts.DB)
	serverID := testhelpers.CreateServer(t, ts.DB, owner)

	// CHECK constraint rejects double hyphens
	_, err := admin.Exec(`INSERT INTO server_vanity_invites (server_id, slug) VALUES ($1, 'bad--slug')`, serverID)
	require.Error(t, err)

	// Insert valid active vanity slug and delete server -> BEFORE DELETE trigger records holdback
	_, err = admin.Exec(`INSERT INTO server_vanity_invites (server_id, slug, created_by) VALUES ($1, 'mig-240', $2)`, serverID, owner)
	require.NoError(t, err)

	_, err = admin.Exec(`DELETE FROM servers WHERE id = $1`, serverID)
	require.NoError(t, err)

	var reason string
	var prevServerID *string
	err = admin.QueryRow(`SELECT reason, previous_server_id FROM server_vanity_invite_holdbacks WHERE slug = 'mig-240'`).Scan(&reason, &prevServerID)
	require.NoError(t, err)
	assert.Equal(t, "server_deleted", reason)
	assert.Nil(t, prevServerID)

	// Guarded down refuses while unexpired holdback exists
	down240 := migrationReadFile(t, "../../migrations/000240_create_server_vanity_invites.down.sql")
	_, err = admin.Exec(down240)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Refusing to drop vanity invite tables")

	// Clear holdback -> 000240 and 000241 down succeed and re-up symmetrically
	_, err = admin.Exec(`DELETE FROM server_vanity_invite_holdbacks WHERE slug = 'mig-240'`)
	require.NoError(t, err)
	down241 := migrationReadFile(t, "../../migrations/000241_index_server_invites_lower_code.down.sql")
	_, err = admin.Exec(down241)
	require.NoError(t, err)
	_, err = admin.Exec(down240)
	require.NoError(t, err)

	up240 := migrationReadFile(t, "../../migrations/000240_create_server_vanity_invites.up.sql")
	up241 := migrationReadFile(t, "../../migrations/000241_index_server_invites_lower_code.up.sql")
	_, err = admin.Exec(up240)
	require.NoError(t, err)
	_, err = admin.Exec(up241)
	require.NoError(t, err)
}
