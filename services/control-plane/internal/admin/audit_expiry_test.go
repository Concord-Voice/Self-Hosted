package admin_test

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

const auditDay = 24 * time.Hour

func countRow(t *testing.T, db *sql.DB, query string, args ...any) (n int) {
	t.Helper()
	require.NoError(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

// Both stores end at 45 days from the event, in batches, and only through the
// expiry function: the runtime that calls it cannot change or remove a row.
func TestAuditRecordsExpireAt45Days(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "auditexpiry")
	server := ts.CreateTestServer(t, user.ID, "audit")
	owner := ownerPool(t)
	fill := func(marker, age string, n int) {
		t.Helper()
		_, err := owner.Exec(`INSERT INTO admin_audit_log (ts, event_type, result) SELECT now() - $2::interval, $1, 'success' FROM generate_series(1, $3)`, marker, age, n)
		require.NoError(t, err)
		_, err = owner.Exec(`INSERT INTO audit_log (server_id, action, target_type, created_at) SELECT $4, $1, 'member', now() - $2::interval FROM generate_series(1, $3)`, marker, age, n, server)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := owner.Exec(`DELETE FROM admin_audit_log WHERE event_type IN ('expiry_due', 'expiry_kept')`)
		assert.NoError(t, err)
	})
	fill("expiry_due", "45 days", 1001) // more than one batch
	fill("expiry_kept", "44 days 23 hours 59 minutes", 1)

	for _, table := range []string{"audit_log", "admin_audit_log"} {
		_, err := ts.DB.Exec(`DELETE FROM ` + table) //nolint:gosec // fixed table names
		require.ErrorContains(t, err, "permission denied", table)
		_, err = ts.DB.Exec(`UPDATE ` + table + ` SET id = id`) //nolint:gosec // fixed table names
		require.ErrorContains(t, err, "permission denied", table)
	}
	_, err := ts.DB.Exec(`SELECT * FROM audit_holds`)
	require.ErrorContains(t, err, "permission denied")

	overdue, _, err := admin.OverdueAudit(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.EqualValues(t, 2002, overdue)
	_, err = owner.Exec(`INSERT INTO audit_log (server_id, action, target_type, created_at) VALUES ($1, 'expiry_no_date', 'member', NULL)`, server)
	require.NoError(t, err)
	undated, _, err := admin.OverdueAudit(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.EqualValues(t, 2003, undated, "a record without a date never expires, so it must be reported")
	_, err = owner.Exec(`DELETE FROM audit_log WHERE action = 'expiry_no_date'`)
	require.NoError(t, err)
	changed, err := admin.SweepExpiredAudit(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.EqualValues(t, 2002, changed)
	overdue, _, err = admin.OverdueAudit(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.Zero(t, overdue)
	assert.Equal(t, 1, countRow(t, ts.DB, `SELECT count(*) FROM audit_log WHERE action = 'expiry_kept'`))
	assert.Equal(t, 1, countRow(t, ts.DB, `SELECT count(*) FROM admin_audit_log WHERE event_type = 'expiry_kept'`))
}

// A calendar day follows the caller's TimeZone, and any role may set a zone whose
// clock jumped by 14 days. The age limit must not follow it.
func TestAuditExpiryIgnoresTheCallersTimeZone(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ownerPool(t)
	_, err := owner.Exec(`INSERT INTO admin_audit_log (ts, event_type, result) VALUES (now() - interval '32 days', 'expiry_zone', 'success')`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := owner.Exec(`DELETE FROM admin_audit_log WHERE event_type = 'expiry_zone'`)
		assert.NoError(t, err)
	})
	// Jn never counts February 29, so take the day number from a common year.
	day := func(offset int) int {
		at := time.Now().UTC().AddDate(0, 0, offset)
		return time.Date(2025, at.Month(), at.Day(), 0, 0, 0, 0, time.UTC).YearDay()
	}
	tx, err := ts.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SELECT set_config('TimeZone', $1, true)`, fmt.Sprintf("AAA+167BBB-167,J%d/0,J%d/0", day(-20), day(100)))
	require.NoError(t, err)
	var days float64
	require.NoError(t, tx.QueryRow(`SELECT extract(epoch FROM now() - (now() - interval '45 days')) / 86400`).Scan(&days))
	require.Less(t, days, 32.0, "the zone must shorten 45 calendar days")
	_, err = tx.Exec(`SELECT expire_audit_records(1000)`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	assert.Equal(t, 1, countRow(t, ts.DB, `SELECT count(*) FROM admin_audit_log WHERE event_type = 'expiry_zone'`))
}

// The notice compares created_at with the viewer's last notice once the audit row
// expired, so a creation that waited must not carry the time it began to wait.
func TestPendingAdminIsDatedWhenItIsInserted(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SELECT now(), pg_sleep(0.2)`)
	require.NoError(t, err)
	added, err := admin.NewAdminRepo(db).CreatePendingTx(t.Context(), tx, uniqueAdminUsername("waited"), "unused-hash")
	require.NoError(t, err)
	var late bool
	require.NoError(t, tx.QueryRow(`SELECT created_at >= now() + interval '0.2 seconds' FROM admin_users WHERE id = $1`, added.ID).Scan(&late))
	assert.True(t, late)
}

// The commands of the runbook: a hold outlives the ordinary record and the
// server, and its release removes it at once.
func TestAuditHoldOutlivesTheRecordAndEndsOnRelease(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "audithold")
	server := ts.CreateTestServer(t, user.ID, "held")
	owner := testdb.AdminDB(t)
	var id string
	require.NoError(t, owner.QueryRow(`INSERT INTO audit_log (server_id, action, target_type, created_at)
		VALUES ($1, 'member_banned', 'member', now() - interval '44 days') RETURNING id`, server).Scan(&id))
	_, err := owner.Exec(`INSERT INTO audit_holds (store, record_id, record, basis, custodian, review_at)
		SELECT 'audit_log', id::text, to_jsonb(a), 'case 1', 'security lead', now() + interval '30 days' FROM audit_log a WHERE id = $1`, id)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = owner.Exec(`DELETE FROM audit_holds WHERE record_id = $1`, id) })

	_, err = owner.Exec(`UPDATE audit_log SET created_at = now() - interval '46 days' WHERE id = $1`, id)
	require.NoError(t, err)
	_, err = admin.SweepExpiredAudit(t.Context(), ts.DB)
	require.NoError(t, err)
	_, err = owner.Exec(`DELETE FROM servers WHERE id = $1`, server)
	require.NoError(t, err)
	assert.Zero(t, countRow(t, owner, `SELECT count(*) FROM audit_log WHERE id = $1`, id))
	assert.Equal(t, 1, countRow(t, owner, `SELECT count(*) FROM audit_holds WHERE record_id = $1 AND record->>'action' = 'member_banned'`, id))

	_, err = owner.Exec(`DELETE FROM audit_holds WHERE record_id = $1`, id)
	require.NoError(t, err)
	assert.Zero(t, countRow(t, owner, `SELECT count(*) FROM audit_holds WHERE record_id = $1`, id))
}

// An admin away for longer than the audit rows last still learns who was
// added, once, whether or not the rows of the addition have expired.
func TestSignInNoticeSurvivesAuditExpiry(t *testing.T) {
	for name, acknowledged := range map[string]bool{"seen before": true, "never counted before": false} {
		t.Run(name, func(t *testing.T) {
			db, cleanup := testhelpers.SetupTestDB(t)
			t.Cleanup(cleanup)
			owner := ownerPool(t)
			audit := admin.NewAuditLog(db)
			addAdmin := func(prefix string, age time.Duration) string {
				t.Helper()
				id := pendingAdminNamed(t, db, uniqueAdminUsername(prefix))
				_, err := owner.Exec(`UPDATE admin_users SET created_at = now() - $2 * interval '1 second' WHERE id = $1`, id, age.Seconds())
				require.NoError(t, err)
				return id
			}
			viewer := addAdmin("away", 100*auditDay)
			before := addAdmin("before", 90*auditDay)
			if acknowledged {
				_, err := owner.Exec(`UPDATE admin_users SET signin_notice_at = now() - interval '80 days' WHERE id = $1`, viewer)
				require.NoError(t, err)
			}
			addAdmin("expired", 60*auditDay) // its audit row is gone
			recent := addAdmin("recent", 10*auditDay)
			createdRow(t, db, before, recent, "recent", "-10 days")

			want := 2
			if !acknowledged {
				want = 3 // nothing tells when this admin last looked, so it over-counts
			}
			first := requireCountedIn(t, audit, viewer, "away-1")
			assert.Equal(t, want, first.n)
			assert.Equal(t, want, requireCountedIn(t, audit, viewer, "away-2").n, "an unacknowledged notice returns")
			require.NoError(t, audit.AcknowledgeSignInNotice(t.Context(), viewer, "away-2", first.cursor))
			assert.Zero(t, requireCountedIn(t, audit, viewer, "away-3").n)
		})
	}
}

// When every addition has expired there is no audit row to point at, and the
// notice can still be acknowledged, repeatedly.
func TestSignInNoticeOfExpiredAdditionsOnlyCanBeAcknowledged(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner := ownerPool(t)
	viewer := pendingAdminNamed(t, db, uniqueAdminUsername("solo"))
	added := pendingAdminNamed(t, db, uniqueAdminUsername("old"))
	_, err := owner.Exec(`UPDATE admin_users SET created_at = now() - CASE WHEN id = $1 THEN interval '100 days' ELSE interval '60 days' END WHERE id IN ($1, $2)`, viewer, added)
	require.NoError(t, err)
	audit := admin.NewAuditLog(db)
	shown := requireCountedIn(t, audit, viewer, "solo-1")
	require.Equal(t, 1, shown.n)
	require.Positive(t, shown.cursor)
	require.NoError(t, audit.AcknowledgeSignInNotice(t.Context(), viewer, "solo-1", shown.cursor))
	require.NoError(t, audit.AcknowledgeSignInNotice(t.Context(), viewer, "solo-1", shown.cursor))
	assert.Zero(t, requireCountedIn(t, audit, viewer, "solo-2").n)
}
