package presence_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestPresenceRecords_EndOrAreReported(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	user := func(name string) uuid.UUID {
		id := uuid.New()
		_, err := db.Exec(`INSERT INTO users (id, username, email, password_hash, age_verified)
			VALUES ($1, $2, $3, 'synthetic', TRUE)`, id, name, name+"@example.test")
		require.NoError(t, err)
		return id
	}
	away, recent := user("fence-away"), user("fence-recent")
	_, err := db.Exec(`INSERT INTO presence_offline_fences (user_id, offline_at, created_at)
		VALUES ($1, now() - interval '3 hours', now() - interval '1 year'),
		       ($2, now() - interval '50 minutes', now() - interval '1 year')`, away, recent)
	require.NoError(t, err)

	count, oldest, err := presence.OverdueOfflineFences(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 1, count)
	assert.InDelta(t, (2 * time.Hour).Seconds(), oldest.Seconds(), 60)

	changed, err := presence.SweepOfflineFences(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 1, changed)
	var left uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT user_id FROM presence_offline_fences`).Scan(&left))
	assert.Equal(t, recent, left, "the limit counts from the last disconnect, and an earlier row still protects")

	_, err = db.Exec(`INSERT INTO presence_active_pending_plans
		(user_id, category, operation_id, resolution, scope_event_at, attempts, created_at, reconcile_after)
		VALUES ($1, 'server_voice', gen_random_uuid(), 'conservative', now(), 9, now() - interval '4 hours', now())`, away)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO presence_settings_pending_operations (user_id, operation_id, prior_settings_version)
		VALUES ($1, gen_random_uuid(), 0)`, recent)
	require.NoError(t, err)
	count, oldest, err = presence.OverdueClears(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 1, count, "a clear that is still in time is not late")
	assert.InDelta(t, (3 * time.Hour).Seconds(), oldest.Seconds(), 60, "a retry does not restart the clock")

	for _, expired := range []string{"2 hours", "27 hours"} {
		_, err = db.Exec(`INSERT INTO presence_history
			(id, sender_id, category, payload_version, payload, started_at, ended_at, recorded_at, expires_at)
			VALUES (gen_random_uuid(), $1, 'custom_text', 1, '{}', now() - interval '30 days', now() - interval '29 days',
			        now() - interval '30 days', now() - $2::interval)`, away, expired)
		require.NoError(t, err)
	}
	count, oldest, err = presence.OverdueHistory(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 1, count, "the daily cleanup has a day")
	assert.InDelta(t, (2 * time.Hour).Seconds(), oldest.Seconds(), 60)

	_, err = db.Exec(`DELETE FROM presence_active_pending_plans`)
	require.NoError(t, err)
}
