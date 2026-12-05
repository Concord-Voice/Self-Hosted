//go:build integration

package members_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/members"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000212 keeps a running timeout on a departed member's kept row.
// Restore drops a kept timeout that has passed, but a member who never returns
// never reaches restore. The hourly cleanup removes the passed timeout instead:
// it deletes a kept row that holds nothing else, and sets the timeout to NULL
// on a kept row that still holds a flag.

type keptServerRow struct {
	muted, deafened bool
	until           sql.NullTime
}

// insertKeptServerRow writes a kept row directly. offset is added to now() for
// timed_out_until. An empty offset stores no timeout.
func insertKeptServerRow(t *testing.T, db *sql.DB, serverID, userID string, muted bool, offset string) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO departed_server_member_sanctions
		(user_id, server_id, server_muted, server_deafened, timed_out_until)
		VALUES ($1, $2, $3, false, now() + NULLIF($4, '')::interval)`,
		userID, serverID, muted, offset)
	require.NoError(t, err)
}

func readKeptServerRow(t *testing.T, db *sql.DB, serverID, userID string) (keptServerRow, bool) {
	t.Helper()
	var r keptServerRow
	err := db.QueryRow(`SELECT server_muted, server_deafened, timed_out_until
		FROM departed_server_member_sanctions WHERE server_id = $1 AND user_id = $2`,
		serverID, userID).Scan(&r.muted, &r.deafened, &r.until)
	if errors.Is(err, sql.ErrNoRows) {
		return keptServerRow{}, false
	}
	require.NoError(t, err)
	return r, true
}

func TestSweepLapsedKeptTimeouts(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "sweepOwner")
	serverID := ts.CreateTestServer(t, owner.ID, "SweepKept")
	lapsedOnly := ts.CreateTestUser(t, "sweepLapsedOnly")
	runningOnly := ts.CreateTestUser(t, "sweepRunningOnly")
	mutedLapsed := ts.CreateTestUser(t, "sweepMutedLapsed")
	mutedOnly := ts.CreateTestUser(t, "sweepMutedOnly")
	insertKeptServerRow(t, ts.DB, serverID, lapsedOnly.ID, false, "-1 minute")
	insertKeptServerRow(t, ts.DB, serverID, runningOnly.ID, false, "1 hour")
	insertKeptServerRow(t, ts.DB, serverID, mutedLapsed.ID, true, "-1 minute")
	insertKeptServerRow(t, ts.DB, serverID, mutedOnly.ID, true, "")
	runningBefore, found := readKeptServerRow(t, ts.DB, serverID, runningOnly.ID)
	require.True(t, found)

	n, err := members.SweepLapsedKeptTimeouts(context.Background(), ts.DB)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n, "one deleted row and one cleared timeout")

	_, found = readKeptServerRow(t, ts.DB, serverID, lapsedOnly.ID)
	assert.False(t, found, "a row that holds only a passed timeout must be deleted")

	got, found := readKeptServerRow(t, ts.DB, serverID, runningOnly.ID)
	require.True(t, found, "a running timeout must stay")
	assert.Equal(t, runningBefore, got, "a running timeout must not change")

	got, found = readKeptServerRow(t, ts.DB, serverID, mutedLapsed.ID)
	require.True(t, found, "a row that still holds a flag must stay")
	assert.True(t, got.muted, "the mute must stay")
	assert.False(t, got.until.Valid, "a passed timeout must be cleared on a flagged row")

	got, found = readKeptServerRow(t, ts.DB, serverID, mutedOnly.ID)
	require.True(t, found, "a flag with no timeout must stay")
	assert.Equal(t, keptServerRow{muted: true}, got)

	ts.AddMemberToServer(t, serverID, mutedLapsed.ID, "member")
	var muted bool
	var until sql.NullTime
	require.NoError(t, ts.DB.QueryRow(
		`SELECT server_muted, timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, mutedLapsed.ID).Scan(&muted, &until))
	assert.True(t, muted, "the rejoined member must still be muted")
	assert.False(t, until.Valid, "the rejoined member must have no timeout")
}

// The sweep skips a kept row another transaction holds, in both statements, so
// it never waits on a removal, a restore or a parent cascade.
func TestSweepLapsedKeptTimeoutsSkipsHeldRows(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "sweepHeldOwner")
	serverID := ts.CreateTestServer(t, owner.ID, "SweepKeptHeld")
	lapsedOnly := ts.CreateTestUser(t, "sweepHeldLapsed")
	mutedLapsed := ts.CreateTestUser(t, "sweepHeldMuted")
	insertKeptServerRow(t, ts.DB, serverID, lapsedOnly.ID, false, "-1 minute")
	insertKeptServerRow(t, ts.DB, serverID, mutedLapsed.ID, true, "-1 minute")

	holder, err := ts.DB.Begin()
	require.NoError(t, err)
	defer func() {
		if rbErr := holder.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback holder: %v", rbErr)
		}
	}()
	_, err = holder.Exec(`SELECT 1 FROM departed_server_member_sanctions WHERE server_id = $1 FOR UPDATE`, serverID)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	n, err := members.SweepLapsedKeptTimeouts(ctx, ts.DB)
	require.NoError(t, err, "the sweep must skip a held row, not wait on it")
	assert.Zero(t, n)
	_, found := readKeptServerRow(t, ts.DB, serverID, lapsedOnly.ID)
	assert.True(t, found, "a held row must be left for the next pass")
	got, found := readKeptServerRow(t, ts.DB, serverID, mutedLapsed.ID)
	require.True(t, found)
	assert.True(t, got.until.Valid, "a held row must be left for the next pass")

	require.NoError(t, holder.Rollback())
	n, err = members.SweepLapsedKeptTimeouts(context.Background(), ts.DB)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	_, found = readKeptServerRow(t, ts.DB, serverID, lapsedOnly.ID)
	assert.False(t, found, "the next pass must delete the released row")
	got, found = readKeptServerRow(t, ts.DB, serverID, mutedLapsed.ID)
	require.True(t, found)
	assert.False(t, got.until.Valid, "the next pass must clear the released timeout")
}
