package database_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000243And000244_SchemaTriggerAndGuardedDown(t *testing.T) {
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
	down243 := migrationReadFile(t, "../../migrations/000243_create_server_vanity_invites.down.sql")
	_, err = admin.Exec(down243)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Refusing to drop vanity invite tables")

	// Clear holdback -> 000243 and 000244 down succeed and re-up symmetrically
	_, err = admin.Exec(`DELETE FROM server_vanity_invite_holdbacks WHERE slug = 'mig-240'`)
	require.NoError(t, err)
	down244 := migrationReadFile(t, "../../migrations/000244_index_server_invites_lower_code.down.sql")
	_, err = admin.Exec(down244)
	require.NoError(t, err)
	_, err = admin.Exec(down243)
	require.NoError(t, err)

	up243 := migrationReadFile(t, "../../migrations/000243_create_server_vanity_invites.up.sql")
	up244 := migrationReadFile(t, "../../migrations/000244_index_server_invites_lower_code.up.sql")
	_, err = admin.Exec(up243)
	require.NoError(t, err)
	_, err = admin.Exec(up244)
	require.NoError(t, err)
}
