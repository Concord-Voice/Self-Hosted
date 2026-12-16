package database_test

import (
	"context"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000234PhoneDispatchGateUpDownUpAndSeed(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
	gateSchema := migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_gate")
	permitsSchema := migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_permits")
	require.NotEmpty(t, gateSchema)
	require.NotEmpty(t, permitsSchema)

	var revision int64
	var open bool
	var timestampsOrdered bool
	require.NoError(t, tx.QueryRow(`SELECT revision, admission_open, updated_at >= created_at
		FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&revision, &open, &timestampsOrdered))
	assert.EqualValues(t, 1, revision)
	assert.True(t, open)
	assert.True(t, timestampsOrdered)

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_gate"))
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_permits"))

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
	assert.Equal(t, gateSchema, migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_gate"))
	assert.Equal(t, permitsSchema, migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_permits"))
	require.NoError(t, tx.QueryRow(`SELECT revision, admission_open, updated_at >= created_at
		FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&revision, &open, &timestampsOrdered))
	assert.EqualValues(t, 1, revision)
	assert.True(t, open)
	assert.True(t, timestampsOrdered)
	var permits int
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM phone_mfa_dispatch_permits`).Scan(&permits))
	assert.Zero(t, permits)
}

func TestMigration000234PhoneDispatchGateDownRefusesClosedOrOutstandingPermit(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	t.Run("closed admission", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
		_, err = tx.Exec(`UPDATE phone_mfa_dispatch_gate SET admission_open=FALSE, updated_at=clock_timestamp() WHERE singleton`)
		require.NoError(t, err)
		_, err = tx.Exec(`SAVEPOINT phone_dispatch_gate_closed`)
		require.NoError(t, err)
		_, err = tx.Exec(downSQL)
		require.Error(t, err)
		migrationRequirePQError(t, err, "23001", "")
		assert.Contains(t, err.Error(), "admission is closed")
		_, err = tx.Exec(`ROLLBACK TO SAVEPOINT phone_dispatch_gate_closed`)
		require.NoError(t, err)
		var open bool
		require.NoError(t, tx.QueryRow(`SELECT admission_open FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&open))
		assert.False(t, open)
	})

	t.Run("outstanding permit", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
		permitID := uuid.NewString()
		_, err = tx.Exec(`INSERT INTO phone_mfa_dispatch_permits(dispatch_id, revision) VALUES ($1, 1)`, permitID)
		require.NoError(t, err)
		_, err = tx.Exec(`SAVEPOINT phone_dispatch_gate_permit`)
		require.NoError(t, err)
		_, err = tx.Exec(downSQL)
		require.Error(t, err)
		migrationRequirePQError(t, err, "23001", "")
		assert.Contains(t, err.Error(), "unresolved permit")
		_, err = tx.Exec(`ROLLBACK TO SAVEPOINT phone_dispatch_gate_permit`)
		require.NoError(t, err)
		var revision int64
		require.NoError(t, tx.QueryRow(`SELECT revision FROM phone_mfa_dispatch_permits WHERE dispatch_id=$1`, permitID).Scan(&revision))
		assert.EqualValues(t, 1, revision)
	})
}

func TestMigration000234PhoneDispatchGateDownUsesCurrentSchema(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	// Hide the public twins while the fixture is exercised. A hard-coded
	// public guard must refuse this migration; the current-schema guard must
	// operate only on the fixture and leave the public sentinels intact.
	_, err = tx.Exec(`ALTER TABLE public.phone_mfa_dispatch_gate RENAME TO phone_mfa_dispatch_gate_public_sentinel`)
	require.NoError(t, err)
	_, err = tx.Exec(`ALTER TABLE public.phone_mfa_dispatch_permits RENAME TO phone_mfa_dispatch_permits_public_sentinel`)
	require.NoError(t, err)
	_, err = tx.Exec(`CREATE SCHEMA phone_dispatch_gate_fixture`)
	require.NoError(t, err)
	_, err = tx.Exec(`SET LOCAL search_path = phone_dispatch_gate_fixture, public`)
	require.NoError(t, err)

	upSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
	_, err = tx.Exec(upSQL)
	require.NoError(t, err)

	var open bool
	require.NoError(t, tx.QueryRow(`SELECT admission_open FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&open))
	assert.True(t, open)
	_, err = tx.Exec(downSQL)
	require.NoError(t, err)

	var exists bool
	require.NoError(t, tx.QueryRow(`SELECT to_regclass('phone_dispatch_gate_fixture.phone_mfa_dispatch_gate') IS NOT NULL`).Scan(&exists))
	assert.False(t, exists)
	require.NoError(t, tx.QueryRow(`SELECT to_regclass('public.phone_mfa_dispatch_gate_public_sentinel') IS NOT NULL`).Scan(&exists))
	assert.True(t, exists)
	require.NoError(t, tx.QueryRow(`SELECT admission_open FROM public.phone_mfa_dispatch_gate_public_sentinel WHERE singleton`).Scan(&open))
	assert.True(t, open)
	var permits int
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM public.phone_mfa_dispatch_permits_public_sentinel`).Scan(&permits))
	assert.Zero(t, permits)

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
	require.NoError(t, tx.QueryRow(`SELECT admission_open FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&open))
	assert.True(t, open)
}

// An admission reads the gate (OpenRevision) before Admit inserts its permit.
// A down that starts in between must wait on the gate, let the admission
// commit, then refuse the permit it left: locking permits first deadlocks.
func TestMigration000234PhoneDispatchGateDownWaitsForLiveAdmission(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	admission, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer migrationRollback(t, admission)
	rev, err := phonedispatch.OpenRevision(ctx, admission)
	require.NoError(t, err)

	downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
	downErr := make(chan error, 1)
	go func() {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			downErr <- err
			return
		}
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(ctx, downSQL)
		downErr <- err
	}()
	testdb.WaitForRelationLockWaiter(t, db, "phone_mfa_dispatch_gate", "AccessExclusiveLock")

	require.NoError(t, phonedispatch.Admit(ctx, admission, rev, uuid.NewString()))
	require.NoError(t, admission.Commit())
	err = <-downErr
	require.Error(t, err)
	migrationRequirePQError(t, err, "23001", "")
}

func TestMigration000234PhoneDispatchGateDownHonorsLockTimeout(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
	blocker, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, blocker)
	_, err = blocker.Exec(`LOCK TABLE phone_mfa_dispatch_gate IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	attempt, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer migrationRollback(t, attempt)
	start := time.Now()
	_, err = attempt.ExecContext(ctx, downSQL)
	require.Error(t, err)
	migrationRequirePQError(t, err, "55P03", "")
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, 2*time.Second)
	assert.Less(t, elapsed, 6*time.Second)

	var exists bool
	require.NoError(t, blocker.QueryRow(`SELECT to_regclass('public.phone_mfa_dispatch_gate') IS NOT NULL`).Scan(&exists))
	assert.True(t, exists)
}
