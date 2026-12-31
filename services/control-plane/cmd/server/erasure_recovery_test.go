package main

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/require"
)

func TestStandaloneErasureRecoveryGuard(t *testing.T) {
	t.Run("permits clean legacy state", func(t *testing.T) {
		db, _ := testdb.SetupTestDB(t)

		require.NoError(t, verifyLegacyErasureState(t.Context(), db))
	})

	t.Run("refuses an admitted operation", func(t *testing.T) {
		db, _ := testdb.SetupTestDB(t)
		subject := testdb.CreateUser(t, db)
		_, err := db.Exec(`INSERT INTO erasure_history_tracking(id) VALUES (TRUE)`)
		require.NoError(t, err)
		var operationID string
		err = db.QueryRow(`INSERT INTO erasure_history_operations
			(subject_id, family_id, binding, nonce, action, review_revision, scope_revision,
			 capability_version, disclosure_version, manifest, receipt_digest, state, expires_at,
			 receipt_expires_at)
			VALUES ($1, gen_random_uuid(), decode(repeat('00', 32), 'hex'),
				gen_random_uuid(), 'keep_eligible', 'review', 'scope', '2', 'test', '{}'::jsonb,
				decode(repeat('00', 32), 'hex'), 'ready', NOW() + interval '1 hour',
				NOW() + interval '1 hour')
			RETURNING operation_id`, subject).Scan(&operationID)
		require.NoError(t, err)
		_, err = db.Exec(`UPDATE erasure_history_operations
			SET state = 'erasure_in_progress', admitted_at = NOW()
			WHERE operation_id = $1`, operationID)
		require.NoError(t, err)

		require.ErrorContains(t, verifyLegacyErasureState(t.Context(), db), "independent verification")
	})

	t.Run("refuses mutation evidence without an admitted operation", func(t *testing.T) {
		db, _ := testdb.SetupTestDB(t)
		subject := testdb.CreateUser(t, db)
		_, err := db.Exec(`INSERT INTO erasure_history_tracking(id) VALUES (TRUE)`)
		require.NoError(t, err)
		_, err = db.Exec(`WITH operation AS (
			INSERT INTO erasure_history_operations
				(subject_id, family_id, binding, nonce, action, review_revision, scope_revision,
				 capability_version, disclosure_version, manifest, receipt_digest, state, expires_at,
				 receipt_expires_at)
			VALUES ($1, gen_random_uuid(), decode(repeat('00', 32), 'hex'),
				gen_random_uuid(), 'keep_eligible', 'review', 'scope', '2', 'test', '{}'::jsonb,
				decode(repeat('00', 32), 'hex'), 'ready', NOW() + interval '1 hour',
				NOW() + interval '1 hour')
			RETURNING operation_id
		)
		INSERT INTO erasure_history_mutations
			(event_id, operation_id, deployment_id, generation, kind, revision)
		SELECT gen_random_uuid(), operation_id, gen_random_uuid(), gen_random_uuid(), 'history', 0
		FROM operation`, subject)
		require.NoError(t, err)

		require.ErrorContains(t, verifyLegacyErasureState(t.Context(), db), "independent verification")
	})

	t.Run("refuses an item audience limit", func(t *testing.T) {
		db, _ := testdb.SetupTestDB(t)
		_, err := db.Exec(`INSERT INTO erasure_history_item_audience_limits(kind, item_id, context_id, deny_all)
			VALUES ('dm', gen_random_uuid(), gen_random_uuid(), TRUE)`)
		require.NoError(t, err)

		require.ErrorContains(t, verifyLegacyErasureState(t.Context(), db), "independent verification")
	})

	t.Run("refuses a reclaim state without other legacy indicators", func(t *testing.T) {
		testdb.SetupTestDB(t)
		admin := testdb.AdminDB(t)
		// Keep the production table untouched. The guard only needs an existence
		// check, while the real table's foreign keys would require a mutation row
		// and conflate this reclaim-only case with the mutation-indicator case.
		// This owner pool belongs to the current test; keep the session-local
		// shadow on its sole connection and discard it even after an assertion fails.
		admin.SetMaxOpenConns(1)
		admin.SetMaxIdleConns(1)
		t.Cleanup(func() {
			_, err := admin.Exec(`DISCARD TEMP`)
			require.NoError(t, err)
		})
		_, err := admin.Exec(`CREATE TEMPORARY TABLE erasure_media_reclaim_states (
			file_id UUID PRIMARY KEY
		)`)
		require.NoError(t, err)
		_, err = admin.Exec(`INSERT INTO erasure_media_reclaim_states(file_id) VALUES (gen_random_uuid())`)
		require.NoError(t, err)

		require.ErrorContains(t, verifyLegacyErasureState(t.Context(), admin), "independent verification")
	})
}
