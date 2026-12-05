package database_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000214: billing_grace_settlements, one settlement per Stripe
// subscription that ended while an invoice was unpaid. Round trips and
// refusals run in rolled-back transactions, as in the 000182 tests.

const migration000214Refusal = "cannot drop billing_grace_settlements while recorded settlement decisions exist"

func migration000214UpSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000214_billing_grace_settlements.up.sql")
}

func migration000214DownSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000214_billing_grace_settlements.down.sql")
}

// migration000214Insert writes a settlement row; decision "" leaves it undecided.
func migration000214Insert(q migrationExecer, origin, decision string, completed bool) error {
	var dec, decidedAt, completedAt any
	if decision != "" {
		dec, decidedAt = decision, time.Now()
	}
	if completed {
		completedAt = time.Now()
	}
	_, err := q.Exec(`
		INSERT INTO billing_grace_settlements
		    (stripe_subscription_id, stripe_customer_id, origin, decision, decided_at, completed_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		"sub_test_"+uuid.NewString(), "cus_test_"+uuid.NewString(), origin, dec, decidedAt, completedAt)
	return err
}

// migration000214InsertExit writes an exit row whose cancel request came gap after the failure.
func migration000214InsertExit(q migrationExecer, origin, gap string) error {
	_, err := q.Exec(`
		INSERT INTO billing_grace_settlements
		    (stripe_subscription_id, stripe_customer_id, origin, decision, decided_at,
		     grace_invoice_id, first_failed_at, cancel_requested_at)
		VALUES ($1, $2, $3, 'exit', NOW(), 'in_test', '2027-02-01T01:00:00Z',
		        '2027-02-01T01:00:00Z'::timestamptz + $4::interval)`,
		"sub_test_"+uuid.NewString(), "cus_test_"+uuid.NewString(), origin, gap)
	return err
}

func TestMigration000214_UpDownUpRoundTrip(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	applied := migrationSchemaSnapshot(t, tx, "billing_grace_settlements")
	for _, line := range []string{
		"column stripe_subscription_id text - NO -",
		"column decision character varying 16 YES -",
		"constraint billing_grace_settlements_stripe_subscription_id_key UNIQUE (stripe_subscription_id)",
	} {
		assert.Contains(t, applied, line)
	}
	for _, name := range []string{"decided_check", "completed_check", "exit_evidence_check", "decision_check", "origin_check", "enqueues_check"} {
		assert.NotEmpty(t, migrationSnapshotLine(applied, "constraint billing_grace_settlements_"+name+" "), name)
	}
	for _, line := range applied {
		assert.NotContains(t, line, "FOREIGN KEY")
	}

	_, err = tx.Exec(migration000214DownSQL(t))
	require.NoError(t, err, "the down must drop a table with no decided rows")
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "billing_grace_settlements"))
	_, err = tx.Exec(migration000214DownSQL(t))
	require.NoError(t, err, "a second down must return without error")

	_, err = tx.Exec(migration000214UpSQL(t))
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, "billing_grace_settlements"))
}

func TestMigration000214_BackfillsOnlyCanceledStripeRows(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(migration000214DownSQL(t))
	require.NoError(t, err)

	canceledSub := "sub_test_" + uuid.NewString()
	for _, row := range []struct{ status, sub string }{
		{"canceled", canceledSub},
		{"active", "sub_test_" + uuid.NewString()},
	} {
		_, err = tx.Exec(`
			INSERT INTO subscriptions
			    (user_id, tier, status, source, stripe_customer_id, stripe_subscription_id, current_period_end)
			VALUES ($1, 'premium', $2, 'stripe', $3, $4, NOW())`,
			testhelpers.CreateUser(t, db), row.status, "cus_test_"+uuid.NewString(), row.sub)
		require.NoError(t, err)
	}
	_, err = tx.Exec(`INSERT INTO subscriptions (user_id, tier, status, source) VALUES ($1, 'premium', 'canceled', 'code')`,
		testhelpers.CreateUser(t, db))
	require.NoError(t, err)

	_, err = tx.Exec(migration000214UpSQL(t))
	require.NoError(t, err)

	var n int
	require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM billing_grace_settlements`).Scan(&n))
	assert.Equal(t, 1, n, "only the canceled Stripe row is backfilled")
	var origin string
	var decided bool
	require.NoError(t, tx.QueryRow(`
		SELECT origin, decision IS NOT NULL FROM billing_grace_settlements WHERE stripe_subscription_id = $1`,
		canceledSub).Scan(&origin, &decided))
	assert.Equal(t, "backfill", origin)
	assert.False(t, decided)
}

func TestMigration000214_ExitEvidenceCheck(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	require.NoError(t, migration000214InsertExit(db, "event", "7 days"), "exactly 7 days is inside the exit")
	err := migration000214InsertExit(db, "event", "7 days 1 second")
	migrationRequirePQError(t, err, "23514", "billing_grace_settlements_exit_evidence_check")

	require.NoError(t, migration000214InsertExit(db, "event", "1 hour"), "control for the backfill refusal")
	err = migration000214InsertExit(db, "backfill", "1 hour")
	migrationRequirePQError(t, err, "23514", "billing_grace_settlements_exit_evidence_check")
}

func TestMigration000214_DecidedAndCompletedChecks(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	require.NoError(t, migration000214Insert(db, "event", "void_post_grace", true), "control")
	require.NoError(t, migration000214Insert(db, "event", "prorate_annual", false), "control: annual proration is a decision")

	_, err := db.Exec(`
		INSERT INTO billing_grace_settlements (stripe_subscription_id, stripe_customer_id, decision)
		VALUES ($1, 'cus_test', 'none')`, "sub_test_"+uuid.NewString())
	migrationRequirePQError(t, err, "23514", "billing_grace_settlements_decided_check")

	_, err = db.Exec(`
		INSERT INTO billing_grace_settlements (stripe_subscription_id, stripe_customer_id, completed_at)
		VALUES ($1, 'cus_test', NOW())`, "sub_test_"+uuid.NewString())
	migrationRequirePQError(t, err, "23514", "billing_grace_settlements_completed_check")

	err = migration000214Insert(db, "event", "refund", false)
	migrationRequirePQError(t, err, "23514", "billing_grace_settlements_decision_check")
}

func TestMigration000214_ColumnChecks(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	const head = `INSERT INTO billing_grace_settlements (stripe_subscription_id, stripe_customer_id, `
	for _, tc := range []struct{ name, query, good, bad, constraint string }{
		{"enqueues", head + `enqueues) VALUES ($1, 'cus_test', $2)`, "1", "0", "billing_grace_settlements_enqueues_check"},
		{"attempts", head + `attempts) VALUES ($1, 'cus_test', $2)`, "0", "-1", "billing_grace_settlements_attempts_check"},
		{"origin", head + `origin) VALUES ($1, 'cus_test', $2)`, "backfill", "x", "billing_grace_settlements_origin_check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := db.Exec(tc.query, "sub_test_"+uuid.NewString(), tc.good)
			require.NoError(t, err, "control")
			_, err = db.Exec(tc.query, "sub_test_"+uuid.NewString(), tc.bad)
			migrationRequirePQError(t, err, "23514", tc.constraint)
		})
	}
}

func TestMigration000214_DownRefusesDecidedRows(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	down := migration000214DownSQL(t)

	for _, tc := range []struct {
		name, decision string
		completed      bool
		refuse         bool
	}{
		{"void_post_grace", "void_post_grace", true, true},
		{"prorate_annual", "prorate_annual", true, true},
		{"decided but uncompleted none", "none", false, true},
		{"exit", "exit", true, true},
		{"completed none", "none", true, false},
		{"undecided", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			if tc.decision == "exit" {
				require.NoError(t, migration000214InsertExit(tx, "event", "1 hour"))
				// Completed, so only the exit arm of the guard can refuse it.
				_, err = tx.Exec(`UPDATE billing_grace_settlements SET completed_at = NOW() WHERE decision = 'exit'`)
				require.NoError(t, err)
			} else {
				require.NoError(t, migration000214Insert(tx, "event", tc.decision, tc.completed))
			}

			_, err = tx.Exec(down)
			if tc.refuse {
				migrationRequirePQError(t, err, "23001", "")
				assert.Contains(t, err.Error(), migration000214Refusal)
				return
			}
			require.NoError(t, err)
		})
	}

	t.Run("checks only after it holds the lock", func(t *testing.T) {
		migrationRequireGuardRunsUnderLock(t, db, down, "billing_grace_settlements", migration000214Refusal,
			func(tx *sql.Tx) error { return migration000214Insert(tx, "event", "void_post_grace", true) })
	})

	var present bool
	require.NoError(t, db.QueryRow(`SELECT to_regclass('billing_grace_settlements') IS NOT NULL`).Scan(&present))
	assert.True(t, present, "a refused or rolled-back down must leave the table in place")
}
