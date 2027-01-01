package invites

import (
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestEndedCommunityRecordsGoAndLiveOnesStay(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.Exec(query, args...)
		require.NoError(t, err)
	}
	owner, other := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{owner, other} {
		name := "ended-" + id.String()[:8]
		exec(`INSERT INTO users (id, username, email, password_hash, age_verified)
			VALUES ($1, $2, $3, 'synthetic', TRUE)`, id, name, name+"@example.test")
	}
	server, bare := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{server, bare} {
		exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'ended', $2)`, id, owner)
	}
	t.Cleanup(func() {
		exec(`DELETE FROM server_vanity_invite_holdbacks WHERE slug LIKE 'ended-%' OR slug LIKE 'gone-%'`)
		exec(`DELETE FROM servers WHERE id IN ($1, $2)`, server, bare)
		exec(`DELETE FROM users WHERE id IN ($1, $2)`, owner, other)
	})
	_, err := SweepEnded(t.Context(), db)
	require.NoError(t, err)

	// Codes: which end, and which live.
	for _, c := range []struct {
		code    string
		revoked bool
		expires any
		max     any
		used    int
	}{
		{"Gone-Rev", true, nil, 0, 0},
		{"gone-exp", false, time.Now().Add(-2 * time.Hour), nil, 0},
		{"gone-use", false, nil, 1, 1},
		{"live-inf", false, nil, 0, 9},
		{"live-nil", false, nil, nil, 9},
		{"live-exp", false, time.Now().Add(time.Hour), 2, 1},
	} {
		exec(`INSERT INTO server_invites (server_id, created_by, code, is_revoked, expires_at, max_uses, use_count)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, server, owner, c.code, c.revoked, c.expires, c.max, c.used)
		exec(`INSERT INTO friend_codes (user_id, code, is_revoked, expires_at, max_uses, use_count)
			VALUES ($1, $2, $3, $4, $5, $6)`, owner, c.code, c.revoked, c.expires, c.max, c.used)
	}
	// Transfers: the token says which must stay.
	for token, set := range map[string]string{
		"gone-completed": `status = 'completed', completed_at = now() - interval '25 hours'`,
		"gone-cancelled": `status = 'cancelled', cancelled_at = now()`,
		"gone-reversed":  `status = 'reversed', completed_at = now(), reversed_at = now()`,
		"live-completed": `status = 'completed', completed_at = now() - interval '23 hours'`,
		"live-pending":   `status = 'pending', expires_at = now() - interval '3 days'`,
	} {
		exec(`INSERT INTO ownership_transfers (server_id, from_user_id, to_user_id, reversal_token, expires_at, status)
			VALUES ($1, $2, $3, $4, now(), 'cancelled')`, server, owner, other, token)
		// #nosec G202 -- a constant from the table above.
		exec(`UPDATE ownership_transfers SET `+set+` WHERE reversal_token = $1`, token)
	}
	exec(`INSERT INTO server_vanity_invite_holdbacks (slug, previous_server_id, held_until, reason)
		VALUES ('ended-gone', $1, now() - interval '1 hour', 'deleted'), ('ended-live', $1, now() + interval '1 hour', 'deleted')`, server)
	exec(`INSERT INTO server_vanity_invites (server_id, slug, cooldown_until, updated_at)
		VALUES ($1, NULL, now() - interval '1 minute', now() - interval '1 day'), ($2, NULL, now() + interval '1 hour', now())`, server, bare)

	count, oldest, err := OverdueEnded(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, 11, count)
	require.InDelta(t, 2, oldest.Hours(), 0.1)

	changed, err := SweepEnded(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, 11, changed)
	left := func(query string) (names []string) {
		t.Helper()
		rows, err := db.Query(query)
		require.NoError(t, err)
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var name string
			require.NoError(t, rows.Scan(&name))
			names = append(names, name)
		}
		require.NoError(t, rows.Err())
		return names
	}
	// Nobody can take a deleted invite code as a vanity name for 45 days.
	require.Equal(t, []string{"gone-exp", "gone-rev", "gone-use"}, left(`SELECT slug FROM server_vanity_invite_holdbacks
		WHERE slug LIKE 'gone-%' AND held_until BETWEEN now() + interval '1079 hours' AND now() + interval '1080 hours' ORDER BY slug`))
	tx, err := db.Begin()
	require.NoError(t, err)
	err = checkAndClearHoldbacksTx(t.Context(), tx, bare.String(), "gone-rev", "", time.Now())
	require.NoError(t, tx.Rollback())
	require.ErrorIs(t, err, errVanitySlugTaken)
	codes := []string{"live-exp", "live-inf", "live-nil"}
	require.Equal(t, codes, left(`SELECT code FROM server_invites WHERE code LIKE '____-___' ORDER BY code`))
	require.Equal(t, codes, left(`SELECT code FROM friend_codes WHERE code LIKE '____-___' ORDER BY code`))
	require.Equal(t, []string{"live-completed", "live-pending"},
		left(`SELECT reversal_token FROM ownership_transfers WHERE reversal_token LIKE '____-%' ORDER BY 1`))
	require.Equal(t, []string{"ended-live"}, left(`SELECT slug FROM server_vanity_invite_holdbacks WHERE slug LIKE 'ended-%'`))
	require.Equal(t, []string{bare.String()},
		left(`SELECT server_id FROM server_vanity_invites WHERE slug IS NULL AND server_id IN ('`+server.String()+`', '`+bare.String()+`')`))

	changed, err = SweepEnded(t.Context(), db)
	require.NoError(t, err)
	require.Zero(t, changed)

	count, oldest, err = OverdueTransfers(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	require.InDelta(t, 72, oldest.Hours(), 0.1)

	broken, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	require.NoError(t, broken.Close())
	_, err = SweepEnded(t.Context(), broken)
	require.Error(t, err)
	_, _, err = OverdueEnded(t.Context(), broken)
	require.Error(t, err)
	_, _, err = OverdueTransfers(t.Context(), broken)
	require.Error(t, err)
}

// A claim that runs while the sweep commits must see the invite or its
// reservation. The table lock makes the claim wait at its read of the invites.
func TestAVanityClaimCannotSlipPastTheSweep(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	owner, server, former := uuid.New(), uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.Exec(query, args...)
		require.NoError(t, err)
	}
	name := "race-" + owner.String()[:8]
	exec(`INSERT INTO users (id, username, email, password_hash, age_verified)
		VALUES ($1, $2, $3, 'synthetic', TRUE)`, owner, name, name+"@example.test")
	for _, id := range []uuid.UUID{server, former} {
		exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'race', $2)`, id, owner)
	}
	t.Cleanup(func() {
		exec(`DELETE FROM server_vanity_invite_holdbacks WHERE slug IN ('race-new', 'race-old')`)
		exec(`DELETE FROM servers WHERE id IN ($1, $2)`, server, former)
		exec(`DELETE FROM users WHERE id = $1`, owner)
	})
	// The old reservation of race-old ended, and named the server that had it.
	exec(`INSERT INTO server_vanity_invite_holdbacks (slug, previous_server_id, held_until, reason)
		VALUES ('race-old', $1, now() - interval '1 hour', 'deleted')`, former)
	exec(`INSERT INTO server_invites (server_id, created_by, code, is_revoked)
		VALUES ($1, $2, 'race-new', TRUE), ($1, $2, 'race-old', TRUE)`, server, owner)

	sweep, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = sweep.Rollback() }()
	_, err = sweep.Exec(`LOCK TABLE server_invites IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)
	_, err = sweep.Exec(ended[0].sweep, endedBatch)
	require.NoError(t, err)

	claim, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = claim.Rollback() }()
	var pid int
	require.NoError(t, claim.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid))
	claimed := make(chan error, 1)
	go func() {
		_, _, err := (&Handler{}).preparePutVanityTx(t.Context(), claim, former.String(), "race-new", time.Now())
		claimed <- err
	}()
	require.Eventually(t, func() bool {
		var waiting bool
		err := db.QueryRow(`SELECT cardinality(pg_blocking_pids($1)) > 0`, pid).Scan(&waiting)
		return err == nil && waiting
	}, 10*time.Second, 10*time.Millisecond)
	require.NoError(t, sweep.Commit())
	require.ErrorIs(t, <-claimed, errVanitySlugTaken)

	// The server that once had the code gets no exception either.
	again, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = again.Rollback() }()
	_, _, err = (&Handler{}).preparePutVanityTx(t.Context(), again, former.String(), "race-old", time.Now())
	require.ErrorIs(t, err, errVanitySlugTaken)
}
