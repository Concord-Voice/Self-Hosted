package database_test

import (
	"context"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnsureServerIdentity(t *testing.T) {
	ctx := context.Background()

	t.Run("a random realm, stable over restarts and a later authority", func(t *testing.T) {
		db, cleanup := testhelpers.SetupTestDB(t)
		defer cleanup()
		first, err := database.EnsureServerIdentity(ctx, db, "")
		require.NoError(t, err)
		require.NotEqual(t, uuid.Nil, first.CredentialRealm)
		require.NotEqual(t, uuid.Nil, first.PublicServiceID)
		require.NotEqual(t, first.CredentialRealm, first.PublicServiceID)
		require.Len(t, first.SyntheticKey, 32)
		again, err := database.EnsureServerIdentity(ctx, db, uuid.NewString())
		require.NoError(t, err)
		require.Equal(t, first, again)
	})

	t.Run("the configured authority's realm", func(t *testing.T) {
		db, cleanup := testhelpers.SetupTestDB(t)
		defer cleanup()
		realm := uuid.New()
		id, err := database.EnsureServerIdentity(ctx, db, realm.String())
		require.NoError(t, err)
		require.Equal(t, realm, id.CredentialRealm)
		require.NotEqual(t, uuid.Nil, id.PublicServiceID)
		require.NotEqual(t, id.CredentialRealm, id.PublicServiceID)
	})

	t.Run("a malformed realm", func(t *testing.T) {
		db, cleanup := testhelpers.SetupTestDB(t)
		defer cleanup()
		_, err := database.EnsureServerIdentity(ctx, db, "x")
		require.ErrorContains(t, err, "authority realm")
	})

	t.Run("two servers start at once", func(t *testing.T) {
		db, cleanup := testhelpers.SetupTestDB(t)
		defer cleanup()
		var ids [8]database.ServerIdentity
		var wg sync.WaitGroup
		for i := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var err error
				ids[i], err = database.EnsureServerIdentity(ctx, db, "")
				assert.NoError(t, err)
			}()
		}
		wg.Wait()
		require.NotEqual(t, uuid.Nil, ids[0].PublicServiceID)
		require.NotEqual(t, ids[0].CredentialRealm, ids[0].PublicServiceID)
		for _, id := range ids {
			require.Equal(t, ids[0], id)
		}
	})

	t.Run("refuses a random realm beside a bound account", func(t *testing.T) {
		db, cleanup := testhelpers.SetupTestDB(t)
		defer cleanup()
		owner := testdb.AdminDB(t)
		p := m260GoodRow("pending")
		user := m260SeedUser(t, owner)
		m260DeleteUserAtCleanup(t, owner, user)
		_, err := owner.Exec(`INSERT INTO account_key_bindings (user_id, status) VALUES ($1, 'unenrolled')`, user)
		require.NoError(t, err)
		_, err = owner.Exec(`UPDATE account_key_bindings
			   SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $5,
			       ek_binding_digest = $6, key_version = 1, credential_epoch_digest = $7, receipt = 'none'
			 WHERE user_id = $1`,
			user, p.realmID, p.requestID, p.intentDigest, p.rootDigest, p.ekDigest, p.epochDigest)
		require.NoError(t, err)

		_, err = database.EnsureServerIdentity(ctx, db, "")
		require.ErrorContains(t, err, "ACCOUNT_AUTHORITY_URLS is not set")
		var rows int
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM server_identity`).Scan(&rows))
		require.Zero(t, rows)

		// A superseded binding needs no authority any more.
		_, err = owner.Exec(`UPDATE account_key_bindings SET status = 'superseded' WHERE user_id = $1`, user)
		require.NoError(t, err)
		_, err = database.EnsureServerIdentity(ctx, db, "")
		require.NoError(t, err)
	})
}
