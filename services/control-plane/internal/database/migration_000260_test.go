package database_test

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000260: account_key_bindings, the control plane's record of an
// account's enrollment with the account authority, and the fence trigger on
// public_keys that keeps a bound key from changing (spec
// docs/superpowers/specs/2026-12-22-authority-enroll-new-design.md § 4).
//
// SetupTestDB migrates to head. Every round trip, refusal and fence write runs
// in a transaction the test rolls back. A case that needs a second session
// commits its fixture and deletes the user in cleanup; the binding and the key
// row cascade with it.

const (
	m260UpPath            = "../../migrations/000260_account_key_bindings.up.sql"
	m260DownPath          = "../../migrations/000260_account_key_bindings.down.sql"
	m260FenceMessage      = "account_key_binding_fence"
	m260TransitionMessage = "account_key_binding_transition"
	m260DownMessage       = "cannot drop account_key_bindings while a key binding is pending, active or blocked"
)

// m260BoundStatuses is the bound set (decision 21).
var m260BoundStatuses = []string{"pending", "active", "blocked"}

// m260UnboundStatuses are the other statuses the table admits.
var m260UnboundStatuses = []string{"unenrolled", "superseded", "suspended"}

// m260Statuses is every status the table admits.
var m260Statuses = []string{"unenrolled", "pending", "active", "blocked", "superseded", "suspended"}

// m260Transitions is the transition guard's allowed set, one entry per change
// the application makes (spec § 5), written out so no test takes its
// expectation from the trigger it checks. An UPDATE that keeps the status
// always passes.
//
// pending to unenrolled is allowed only once the binding's own enroll_new
// outbox row holds a refused or rejected outcome. No such row exists here, so
// the move is refused here. The tests that store the outcome and see the
// move pass are in internal/authorityclient/outbox/receipts_test.go: no Go
// source outside internal/authorityclient names the outbox table.
var m260Transitions = map[[2]string]bool{
	{"unenrolled", "pending"}: true, // the submit
	{"pending", "active"}:     true, // the receipt or the sweep: verified
	{"pending", "blocked"}:    true, // a mismatch, a moved key or epoch, a conflict
	{"pending", "superseded"}: true, // the account reset
	{"active", "superseded"}:  true,
	{"blocked", "superseded"}: true,
}

// m260Paths is how a fixture reaches a status through m260Transitions after
// the unenrolled marker row. The reserved 'suspended' has no path.
var m260Paths = map[string][]string{
	"unenrolled": {},
	"pending":    {"pending"},
	"active":     {"pending", "active"},
	"blocked":    {"pending", "blocked"},
	"superseded": {"pending", "active", "superseded"},
}

// m260NamedChecks are the shape CHECKs the application code relies on.
var m260NamedChecks = []string{
	"account_key_bindings_active_shape",
	"account_key_bindings_blocked_reason_shape",
	"account_key_bindings_bound_shape",
	"account_key_bindings_challenge_digest_check",
	"account_key_bindings_challenge_shape",
	"account_key_bindings_epoch_digest_len",
	"account_key_bindings_unenrolled_shape",
}

// m260Row is one account_key_bindings row. A nil field is NULL.
type m260Row struct {
	status        string
	receipt       string
	registered    bool
	realmID       any
	requestID     any
	intentDigest  any
	rootDigest    any
	ekDigest      any
	keyVersion    any
	epochDigest   any
	blockedReason any
	activated     bool
}

const m260InsertSQL = `INSERT INTO account_key_bindings
	(user_id, status, registered_at, realm_id, request_id, intent_digest, root_digest,
	 ek_binding_digest, key_version, credential_epoch_digest, receipt, blocked_reason, activated_at)
	VALUES ($1, $2, CASE WHEN $3::boolean THEN NOW() END, $4, $5, $6, $7, $8, $9, $10, $11, $12,
	        CASE WHEN $13::boolean THEN NOW() END)`

// m260UpdateSQL rewrites every column but the marker, which is immutable.
const m260UpdateSQL = `UPDATE account_key_bindings
	SET status = $2, realm_id = $3, request_id = $4, intent_digest = $5, root_digest = $6,
	    ek_binding_digest = $7, key_version = $8, credential_epoch_digest = $9, receipt = $10,
	    blocked_reason = $11, activated_at = CASE WHEN $12::boolean THEN NOW() END, updated_at = NOW()
	WHERE user_id = $1`

// rawInsert writes r with one INSERT, which the transition trigger refuses
// for any status but 'unenrolled'.
func (r m260Row) rawInsert(q migrationExecer, userID uuid.UUID) error {
	_, err := q.Exec(m260InsertSQL, userID, r.status, r.registered, r.realmID, r.requestID,
		r.intentDigest, r.rootDigest, r.ekDigest, r.keyVersion, r.epochDigest, r.receipt,
		r.blockedReason, r.activated)
	return err
}

// update rewrites userID's binding to r, keeping its marker.
func (r m260Row) update(q migrationExecer, userID uuid.UUID) error {
	_, err := q.Exec(m260UpdateSQL, userID, r.status, r.realmID, r.requestID, r.intentDigest,
		r.rootDigest, r.ekDigest, r.keyVersion, r.epochDigest, r.receipt, r.blockedReason, r.activated)
	return err
}

// insert writes r for userID the way the application reaches it: the
// unenrolled marker row, then the transitions of m260Paths, the last of which
// writes r. 'suspended' has no path, so inside a transaction it is forced
// past the transition trigger (m260Force); on a pool it is an error.
func (r m260Row) insert(q migrationExecer, userID uuid.UUID) error {
	path, ok := m260Paths[r.status]
	if !ok {
		tx, isTx := q.(*sql.Tx)
		if !isTx {
			return fmt.Errorf("status %q has no transition path; force it inside a transaction", r.status)
		}
		return m260Force(tx, userID, r)
	}
	if len(path) == 0 {
		return r.rawInsert(q, userID)
	}
	marker := m260Row{status: "unenrolled", receipt: "none", registered: r.registered}
	if err := marker.rawInsert(q, userID); err != nil {
		return err
	}
	// The request fields are fixed while the binding is bound, so every step
	// carries r's.
	for _, step := range path[:len(path)-1] {
		if err := m260GoodRow(step).withRequest(r).update(q, userID); err != nil {
			return err
		}
	}
	return r.update(q, userID)
}

// withRequest returns r with from's request fields.
func (r m260Row) withRequest(from m260Row) m260Row {
	r.realmID, r.requestID = from.realmID, from.requestID
	r.intentDigest, r.rootDigest, r.ekDigest = from.intentDigest, from.rootDigest, from.ekDigest
	r.keyVersion, r.epochDigest = from.keyVersion, from.epochDigest
	return r
}

// m260Force writes r with one INSERT past the transition trigger, inside tx,
// which the caller rolls back. The shape checks need it, so that a bad row
// meets its CHECK and not the trigger, and so does the reserved 'suspended',
// which no transition reaches. The trigger is ENABLE ALWAYS again when the
// call returns nil; on an error the caller's rollback restores it.
func m260Force(tx *sql.Tx, userID uuid.UUID, r m260Row) error {
	if _, err := tx.Exec(`ALTER TABLE account_key_bindings DISABLE TRIGGER account_key_binding_transition`); err != nil {
		return err
	}
	if err := r.rawInsert(tx, userID); err != nil {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE account_key_bindings ENABLE ALWAYS TRIGGER account_key_binding_transition`)
	return err
}

func m260Digest(b byte) []byte { return bytes.Repeat([]byte{b}, 48) }

// m260GoodRow returns a well-formed row in status.
func m260GoodRow(status string) m260Row {
	if status == "unenrolled" {
		return m260Row{status: status, receipt: "none", registered: true}
	}
	r := m260Row{
		status: status, receipt: "none", registered: true,
		realmID: uuid.New(), requestID: uuid.New(),
		intentDigest: m260Digest(0x01), rootDigest: m260Digest(0x02), ekDigest: m260Digest(0x03),
		keyVersion: 1, epochDigest: m260Digest(0x04),
	}
	switch status {
	case "active", "superseded":
		r.receipt, r.activated = "verified", true
	case "blocked":
		r.receipt, r.blockedReason = "verified", "key_moved"
	}
	return r
}

// m260SeedUser inserts a bare user and returns its id.
func m260SeedUser(t *testing.T, q migrationExecer) uuid.UUID {
	t.Helper()
	id := uuid.New()
	require.NoError(t, migration000189InsertUser(q, id))
	return id
}

// m260SeedKey inserts a user with one public_keys row and returns the user id
// and the key bytes.
func m260SeedKey(t *testing.T, q migrationExecer) (uuid.UUID, []byte) {
	t.Helper()
	id := m260SeedUser(t, q)
	key := []byte("m260-ek-" + id.String())
	_, err := q.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 1)`, id, key)
	require.NoError(t, err)
	return id, key
}

// m260DeleteUserAtCleanup removes a committed fixture user. Its binding and its
// key row cascade.
func m260DeleteUserAtCleanup(t *testing.T, db *sql.DB, id uuid.UUID) {
	t.Helper()
	t.Cleanup(func() {
		_, err := db.Exec(`DELETE FROM users WHERE id = $1`, id)
		assert.NoError(t, err)
	})
}

// m260Func is one trigger function as the catalog holds it.
type m260Func struct {
	exists bool
	secdef bool
	config string
}

// m260Schema is what 000260 creates, as one transaction sees it.
type m260Schema struct {
	table             bool
	fence             m260Func
	transition        m260Func
	fenceTrigger      string // tgenabled, "" when absent
	transitionTrigger string // tgenabled, "" when absent
	indexDef          string // "" when absent
	checkCons         []string
}

func m260InspectFunc(t *testing.T, tx *sql.Tx, name string) m260Func {
	t.Helper()
	var f m260Func
	err := tx.QueryRow(`SELECT p.prosecdef, COALESCE(p.proconfig, '{}')::text
		  FROM pg_proc p
		 WHERE p.proname = $1
		   AND p.pronamespace = current_schema()::regnamespace`, name).Scan(&f.secdef, &f.config)
	if !errors.Is(err, sql.ErrNoRows) {
		require.NoError(t, err)
		f.exists = true
	}
	return f
}

// m260InspectTrigger returns the trigger's tgenabled, or "" when the trigger
// or its table is absent.
func m260InspectTrigger(t *testing.T, tx *sql.Tx, table, name string) string {
	t.Helper()
	var enabled string
	err := tx.QueryRow(`SELECT tg.tgenabled::text
		  FROM pg_trigger tg
		 WHERE tg.tgrelid = to_regclass(format('%I.%I', current_schema(), $1::text)) AND tg.tgname = $2`,
		table, name).Scan(&enabled)
	if !errors.Is(err, sql.ErrNoRows) {
		require.NoError(t, err)
	}
	return enabled
}

func m260Inspect(t *testing.T, tx *sql.Tx) m260Schema {
	t.Helper()
	var s m260Schema
	require.NoError(t, tx.QueryRow(
		`SELECT to_regclass(format('%I.account_key_bindings', current_schema())) IS NOT NULL`).Scan(&s.table))
	s.fence = m260InspectFunc(t, tx, "account_key_binding_fence")
	s.transition = m260InspectFunc(t, tx, "account_key_binding_transition")
	s.fenceTrigger = m260InspectTrigger(t, tx, "public_keys", "account_key_binding_fence")
	s.transitionTrigger = m260InspectTrigger(t, tx, "account_key_bindings", "account_key_binding_transition")

	err := tx.QueryRow(`SELECT indexdef FROM pg_indexes
		 WHERE schemaname = current_schema() AND indexname = 'idx_account_key_bindings_unverified'`).Scan(&s.indexDef)
	if !errors.Is(err, sql.ErrNoRows) {
		require.NoError(t, err)
	}

	rows, err := tx.Query(`SELECT conname FROM pg_constraint
		 WHERE conrelid = to_regclass(format('%I.account_key_bindings', current_schema()))
		   AND contype = 'c'
		 ORDER BY conname`)
	require.NoError(t, err)
	defer func() { assert.NoError(t, rows.Close()) }()
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		s.checkCons = append(s.checkCons, name)
	}
	require.NoError(t, rows.Err())
	return s
}

func m260RequireApplied(t *testing.T, tx *sql.Tx, when string) {
	t.Helper()
	s := m260Inspect(t, tx)
	assert.True(t, s.table, "table after %s", when)
	for name, f := range map[string]m260Func{"fence": s.fence, "transition": s.transition} {
		assert.True(t, f.exists, "%s function after %s", name, when)
		assert.False(t, f.secdef, "the %s runs as the caller, not SECURITY DEFINER", name)
		assert.Contains(t, f.config, "search_path=pg_catalog, public, pg_temp", "%s after %s", name, when)
		assert.Contains(t, f.config, "lock_timeout=3s", "%s after %s", name, when)
	}
	assert.Equal(t, "A", s.fenceTrigger, "the fence must be ENABLE ALWAYS after %s", when)
	assert.Equal(t, "A", s.transitionTrigger, "the transition guard must be ENABLE ALWAYS after %s", when)
	assert.Contains(t, s.indexDef, "(updated_at) WHERE ((status = 'pending'::text) AND (receipt = 'unverified'::text))", when)
	for _, name := range m260NamedChecks {
		assert.Contains(t, s.checkCons, name, when)
	}
}

func m260RequireDropped(t *testing.T, tx *sql.Tx, when string) {
	t.Helper()
	s := m260Inspect(t, tx)
	assert.False(t, s.table, "table after %s", when)
	assert.False(t, s.fence.exists, "fence function after %s", when)
	assert.False(t, s.transition.exists, "transition function after %s", when)
	assert.Empty(t, s.fenceTrigger, "fence trigger after %s", when)
	assert.Empty(t, s.transitionTrigger, "transition trigger after %s", when)
	assert.Empty(t, s.indexDef, "index after %s", when)
	assert.Empty(t, s.checkCons, "checks after %s", when)
}

func TestMigration000260RoundTrip(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	up := migrationReadFile(t, m260UpPath)
	down := migrationReadFile(t, m260DownPath)

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	m260RequireApplied(t, tx, "the test setup")
	for round := 0; round < 2; round++ {
		_, err = tx.Exec(down)
		require.NoError(t, err)
		m260RequireDropped(t, tx, "down")
		_, err = tx.Exec(up)
		require.NoError(t, err)
		m260RequireApplied(t, tx, "up")
	}
}

func TestMigration000260DownRefusesWhileBound(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	down := migrationReadFile(t, m260DownPath)

	for _, status := range m260BoundStatuses {
		t.Run(status, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			require.NoError(t, m260GoodRow(status).insert(tx, m260SeedUser(t, tx)))
			_, err = tx.Exec(down)
			migrationRequirePQError(t, err, "23001", "")
			assert.Contains(t, err.Error(), m260DownMessage)
		})
	}

	t.Run("control: unbound rows only", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		for _, status := range m260UnboundStatuses {
			require.NoError(t, m260GoodRow(status).insert(tx, m260SeedUser(t, tx)))
		}
		_, err = tx.Exec(down)
		require.NoError(t, err)
		m260RequireDropped(t, tx, "a down over unbound rows")
	})

	t.Run("control: empty table", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		_, err = tx.Exec(down)
		require.NoError(t, err)
		m260RequireDropped(t, tx, "a down over an empty table")
	})
}

// The blocker moves a committed unenrolled binding to pending. That UPDATE
// locks neither users nor public_keys, so the down takes both and parks on the
// bindings lock.
func TestMigration000260DownLocksBeforeItChecks(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	down := migrationReadFile(t, m260DownPath)

	userID := m260SeedUser(t, db)
	m260DeleteUserAtCleanup(t, db, userID)
	require.NoError(t, m260GoodRow("unenrolled").insert(db, userID))
	migrationRequireGuardRunsUnderLock(t, db, down, "account_key_bindings", m260DownMessage, func(tx *sql.Tx) error {
		return m260GoodRow("pending").update(tx, userID)
	})

	var exists bool
	require.NoError(t, db.QueryRow(`SELECT to_regclass('account_key_bindings') IS NOT NULL`).Scan(&exists))
	assert.True(t, exists, "the refused down must leave the table in place")
}

// The down locks users, then public_keys, as the up does, and only then the
// bindings: parked on the bindings, it already holds ACCESS EXCLUSIVE on the
// other two.
func TestMigration000260DownLocksUsersAndKeysFirst(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	down := migrationReadFile(t, m260DownPath)

	userID := m260SeedUser(t, db)
	m260DeleteUserAtCleanup(t, db, userID)
	require.NoError(t, m260GoodRow("unenrolled").insert(db, userID))

	probe, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, probe.Close()) })

	// downTx's rollback is deferred first so it runs last, as in
	// migrationRequireGuardRunsUnderLock.
	downTx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, downTx)
	blocker, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, blocker)
	require.NoError(t, m260GoodRow("pending").update(blocker, userID))

	result := make(chan error, 1)
	go func() {
		_, execErr := downTx.Exec(down)
		result <- execErr
	}()
	testdb.WaitForRelationLockWaiter(t, probe, "account_key_bindings", "AccessExclusiveLock")

	var held int
	require.NoError(t, probe.QueryRow(`SELECT count(*)
		  FROM pg_locks waiting
		  JOIN pg_locks held ON held.pid = waiting.pid
		 WHERE waiting.locktype = 'relation' AND NOT waiting.granted
		   AND waiting.relation = to_regclass('account_key_bindings')
		   AND held.locktype = 'relation' AND held.granted AND held.mode = 'AccessExclusiveLock'
		   AND held.relation IN (to_regclass('users'), to_regclass('public_keys'))`).Scan(&held))
	assert.Equal(t, 2, held, "the down must hold users and public_keys before it waits on the bindings")

	require.NoError(t, blocker.Rollback())
	require.NoError(t, <-result, "control: with the move rolled back the down drops")
}

func TestMigration000260ShapeChecks(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	type badRow struct {
		name       string
		row        m260Row
		constraint string
	}
	var bad []badRow
	add := func(name, constraint string, mutate func(*m260Row), status string) {
		r := m260GoodRow(status)
		mutate(&r)
		bad = append(bad, badRow{name: name, row: r, constraint: constraint})
	}

	add("unenrolled with a request id", "account_key_bindings_unenrolled_shape",
		func(r *m260Row) { r.requestID = uuid.New() }, "unenrolled")
	add("unenrolled with a key version", "account_key_bindings_unenrolled_shape",
		func(r *m260Row) { r.keyVersion = 1 }, "unenrolled")
	add("unenrolled with an epoch digest", "account_key_bindings_unenrolled_shape",
		func(r *m260Row) { r.epochDigest = []byte{} }, "unenrolled")
	add("unenrolled with receipt unverified", "account_key_bindings_unenrolled_shape",
		func(r *m260Row) { r.receipt = "unverified" }, "unenrolled")
	for _, status := range m260BoundStatuses {
		for _, field := range []struct {
			name  string
			clear func(*m260Row)
		}{
			{"realm_id", func(r *m260Row) { r.realmID = nil }},
			{"request_id", func(r *m260Row) { r.requestID = nil }},
			{"intent_digest", func(r *m260Row) { r.intentDigest = nil }},
			{"root_digest", func(r *m260Row) { r.rootDigest = nil }},
			{"ek_binding_digest", func(r *m260Row) { r.ekDigest = nil }},
			{"key_version", func(r *m260Row) { r.keyVersion = nil }},
			{"credential_epoch_digest", func(r *m260Row) { r.epochDigest = nil }},
		} {
			add(status+" without "+field.name, "account_key_bindings_bound_shape", field.clear, status)
		}
	}
	add("active without activated_at", "account_key_bindings_active_shape",
		func(r *m260Row) { r.activated = false }, "active")
	add("active with receipt none", "account_key_bindings_active_shape",
		func(r *m260Row) { r.receipt = "none" }, "active")
	add("blocked without a reason", "account_key_bindings_blocked_reason_shape",
		func(r *m260Row) { r.blockedReason = nil }, "blocked")
	add("pending with a reason", "account_key_bindings_blocked_reason_shape",
		func(r *m260Row) { r.blockedReason = "key_moved" }, "pending")
	add("superseded with a reason", "account_key_bindings_blocked_reason_shape",
		func(r *m260Row) { r.blockedReason = "receipt_mismatch" }, "superseded")
	add("epoch digest of 32 bytes", "account_key_bindings_epoch_digest_len",
		func(r *m260Row) { r.epochDigest = bytes.Repeat([]byte{0x05}, 32) }, "pending")
	add("unknown status", "account_key_bindings_status_check",
		func(r *m260Row) { r.status = "enrolled" }, "unenrolled")
	add("unknown receipt", "account_key_bindings_receipt_check",
		func(r *m260Row) { r.receipt = "accepted" }, "pending")
	add("unknown blocked reason", "account_key_bindings_blocked_reason_check",
		func(r *m260Row) { r.blockedReason = "operator" }, "blocked")
	add("intent digest of 47 bytes", "account_key_bindings_intent_digest_check",
		func(r *m260Row) { r.intentDigest = bytes.Repeat([]byte{0x01}, 47) }, "pending")
	add("root digest of 49 bytes", "account_key_bindings_root_digest_check",
		func(r *m260Row) { r.rootDigest = bytes.Repeat([]byte{0x02}, 49) }, "pending")
	add("ek binding digest of 32 bytes", "account_key_bindings_ek_binding_digest_check",
		func(r *m260Row) { r.ekDigest = bytes.Repeat([]byte{0x03}, 32) }, "pending")

	// A bad row is forced past the transition trigger, so it meets its CHECK.
	for _, tc := range bad {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			err = m260Force(tx, m260SeedUser(t, tx), tc.row)
			migrationRequirePQError(t, err, "23514", tc.constraint)
		})
	}

	controls := map[string]m260Row{}
	for _, status := range append(append([]string{}, m260BoundStatuses...), m260UnboundStatuses...) {
		controls[status] = m260GoodRow(status)
	}
	emptyEpoch := m260GoodRow("pending")
	emptyEpoch.epochDigest = []byte{}
	controls["pending with the empty epoch digest of a NULL epoch"] = emptyEpoch
	noMarker := m260GoodRow("unenrolled")
	noMarker.registered = false
	controls["unenrolled without a marker"] = noMarker
	for name, row := range controls {
		t.Run("control: "+name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			require.NoError(t, row.insert(tx, m260SeedUser(t, tx)))
		})
	}
}

// Erasing an enrolled account is allowed (decision 8): the users row's
// cascade removes the key row past the fence, and the binding with it. The
// erasure runs as the runtime role, which holds no DELETE on the binding.
func TestMigration000260BindingGoesWithTheUser(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)

	for _, status := range m260BoundStatuses {
		t.Run(status, func(t *testing.T) {
			userID, _ := m260SeedKey(t, owner)
			m260DeleteUserAtCleanup(t, owner, userID)
			require.NoError(t, m260GoodRow(status).insert(owner, userID))

			_, err := runtime.Exec(`DELETE FROM users WHERE id = $1`, userID)
			require.NoError(t, err)
			var bindings, keys int
			require.NoError(t, owner.QueryRow(`SELECT
				(SELECT count(*) FROM account_key_bindings WHERE user_id = $1),
				(SELECT count(*) FROM public_keys WHERE user_id = $1)`, userID).Scan(&bindings, &keys))
			assert.Zero(t, bindings)
			assert.Zero(t, keys)
		})
	}
}

// m260FenceWrite is one write on public_keys. user is the fixture user; other
// is a second user with its own key and no binding.
type m260FenceWrite struct {
	name string
	sql  string
	args func(user, other uuid.UUID) []any
}

var m260FenceWrites = []m260FenceWrite{
	{"update public_key", `UPDATE public_keys SET public_key = $2 WHERE user_id = $1`,
		func(u, _ uuid.UUID) []any { return []any{u, []byte("m260-replacement-key")} }},
	{"update key_version", `UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`,
		func(u, _ uuid.UUID) []any { return []any{u} }},
	{"move the key to another user", `UPDATE public_keys SET user_id = $2 WHERE user_id = $1`,
		func(u, o uuid.UUID) []any { return []any{u, o} }},
	{"move another user's key to this user", `UPDATE public_keys SET user_id = $1 WHERE user_id = $2`,
		func(u, o uuid.UUID) []any { return []any{u, o} }},
	{"insert a second key", `INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 2)`,
		func(u, _ uuid.UUID) []any { return []any{u, []byte("m260-second-key")} }},
	{"delete the key", `DELETE FROM public_keys WHERE user_id = $1`,
		func(u, _ uuid.UUID) []any { return []any{u} }},
}

// A bound account with no key row still cannot gain one: otherwise a DELETE
// and an INSERT would swap the bound key.
func TestFenceRefusesAFirstKeyUnderBound(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	for _, status := range append(append([]string{}, m260BoundStatuses...), m260UnboundStatuses...) {
		t.Run(status, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID := m260SeedUser(t, tx)
			require.NoError(t, m260GoodRow(status).insert(tx, userID))
			key := []byte("m260-first-key-" + userID.String())
			_, err = tx.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 1)`, userID, key)
			if status == "pending" || status == "active" || status == "blocked" {
				m260RequireFence(t, err, key)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestFenceRefusesDeleteThenInsert(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	for _, status := range m260BoundStatuses {
		t.Run(status, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID, key := m260SeedKey(t, tx)
			require.NoError(t, m260GoodRow(status).insert(tx, userID))
			_, err = tx.Exec(`DELETE FROM public_keys WHERE user_id = $1`, userID)
			m260RequireFence(t, err, key)
		})
		t.Run(status+"/control: demoted first in the same transaction", func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID, _ := m260SeedKey(t, tx)
			require.NoError(t, m260GoodRow(status).insert(tx, userID))
			_, err = tx.Exec(`UPDATE account_key_bindings SET status = 'superseded', blocked_reason = NULL WHERE user_id = $1`, userID)
			require.NoError(t, err)
			res, err := tx.Exec(`DELETE FROM public_keys WHERE user_id = $1`, userID)
			require.NoError(t, err)
			affected, err := res.RowsAffected()
			require.NoError(t, err)
			assert.Equal(t, int64(1), affected)
			_, err = tx.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 2)`,
				userID, []byte("m260-new-key"))
			require.NoError(t, err)
		})
	}
}

// The runtime role holds exactly the binding rights the application paths
// use: no DELETE (a binding leaves only with its user), INSERT of the marker
// columns only, and UPDATE of every column but user_id, registered_at and
// created_at.
func TestMigration000260RuntimeGrants(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)
	userID := m260SeedUser(t, owner)
	m260DeleteUserAtCleanup(t, owner, userID)

	_, err := runtime.Exec(`INSERT INTO account_key_bindings (user_id, status, registered_at) VALUES ($1, 'unenrolled', NOW())`, userID)
	require.NoError(t, err, "sign-up writes the marker as the runtime")
	tx, err := runtime.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`SELECT 1 FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`, userID)
	require.NoError(t, err)
	p := m260GoodRow("pending")
	_, err = tx.Exec(`UPDATE account_key_bindings
		   SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $5,
		       ek_binding_digest = $6, key_version = 1, credential_epoch_digest = $7, receipt = 'none',
		       blocked_reason = NULL, activated_at = NULL, updated_at = NOW()
		 WHERE user_id = $1`,
		userID, p.realmID, p.requestID, p.intentDigest, p.rootDigest, p.ekDigest, p.epochDigest)
	require.NoError(t, err, "the submit and the receipt update the request columns")
	require.NoError(t, tx.Rollback())

	for name, statement := range map[string]string{
		"delete":            `DELETE FROM account_key_bindings WHERE user_id = $1`,
		"update user_id":    `UPDATE account_key_bindings SET user_id = user_id WHERE user_id = $1`,
		"update the marker": `UPDATE account_key_bindings SET registered_at = NOW() WHERE user_id = $1`,
		"update created_at": `UPDATE account_key_bindings SET created_at = NOW() WHERE user_id = $1`,
		"insert a request":  `INSERT INTO account_key_bindings (user_id, status, request_id) VALUES ($1, 'unenrolled', NULL)`,
		"insert a receipt":  `INSERT INTO account_key_bindings (user_id, status, receipt) VALUES ($1, 'unenrolled', 'none')`,
		"truncate":          `TRUNCATE account_key_bindings`,
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			var execErr error
			if name == "truncate" {
				_, execErr = runtime.Exec(statement)
			} else {
				_, execErr = runtime.Exec(statement, userID)
			}
			migrationRequirePQError(t, execErr, "42501", "")
		})
	}
}

// m260SetChallengeSQL stores a fresh challenge as the challenge route does.
const m260SetChallengeSQL = `UPDATE account_key_bindings
	SET challenge_digest = $2, challenge_expires_at = NOW() + interval '5 minutes', updated_at = NOW()
	WHERE user_id = $1`

// m260ChallengeOf reads user's challenge columns.
func m260ChallengeOf(t *testing.T, q *sql.Tx, userID uuid.UUID) (digest []byte, expires sql.NullTime) {
	t.Helper()
	require.NoError(t, q.QueryRow(`SELECT challenge_digest, challenge_expires_at FROM account_key_bindings
		WHERE user_id = $1`, userID).Scan(&digest, &expires))
	return digest, expires
}

// The EK challenge (decision 25): the runtime may set, replace and clear it
// on an unenrolled row, the move to pending must clear it, and no row in
// another status may hold one or gain one.
func TestMigration000260Challenge(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)

	t.Run("the runtime sets, replaces and clears it while unenrolled", func(t *testing.T) {
		userID := m260SeedUser(t, owner)
		m260DeleteUserAtCleanup(t, owner, userID)
		_, err := runtime.Exec(`INSERT INTO account_key_bindings (user_id, status, registered_at) VALUES ($1, 'unenrolled', NOW())`, userID)
		require.NoError(t, err)
		tx, err := runtime.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		for _, b := range []byte{0x0a, 0x0b} {
			_, err = tx.Exec(m260SetChallengeSQL, userID, m260Digest(b))
			require.NoError(t, err)
			digest, expires := m260ChallengeOf(t, tx, userID)
			assert.Equal(t, m260Digest(b), digest)
			assert.True(t, expires.Valid)
		}
		_, err = tx.Exec(`UPDATE account_key_bindings SET challenge_digest = NULL, challenge_expires_at = NULL
			WHERE user_id = $1`, userID)
		require.NoError(t, err)
		digest, expires := m260ChallengeOf(t, tx, userID)
		assert.Nil(t, digest)
		assert.False(t, expires.Valid)
	})

	// On an unenrolled row the trigger admits the change, so only a CHECK can
	// refuse it.
	for name, tc := range map[string]struct {
		set        string
		args       []any
		constraint string
	}{
		"a digest without an expiry": {`UPDATE account_key_bindings SET challenge_digest = $2 WHERE user_id = $1`,
			[]any{m260Digest(0x0c)}, "account_key_bindings_challenge_shape"},
		"an expiry without a digest": {`UPDATE account_key_bindings SET challenge_expires_at = NOW() WHERE user_id = $1`,
			nil, "account_key_bindings_challenge_shape"},
		"a digest of 32 bytes": {m260SetChallengeSQL, []any{bytes.Repeat([]byte{0x0d}, 32)},
			"account_key_bindings_challenge_digest_check"},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			tx, err := owner.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID := m260SeedUser(t, tx)
			require.NoError(t, m260GoodRow("unenrolled").insert(tx, userID))
			_, err = tx.Exec(tc.set, append([]any{userID}, tc.args...)...)
			migrationRequirePQError(t, err, "23514", tc.constraint)
		})
	}

	for _, status := range []string{"pending", "active", "blocked", "superseded", "suspended"} {
		t.Run("refuses a challenge on "+status, func(t *testing.T) {
			tx, err := owner.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID := m260SeedUser(t, tx)
			require.NoError(t, m260GoodRow(status).insert(tx, userID))
			_, err = tx.Exec(m260SetChallengeSQL, userID, m260Digest(0x0e))
			m260RequireTransition(t, err)
		})
	}

	t.Run("unenrolled to pending must clear it", func(t *testing.T) {
		tx, err := owner.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		userID := m260SeedUser(t, tx)
		require.NoError(t, m260GoodRow("unenrolled").insert(tx, userID))
		_, err = tx.Exec(m260SetChallengeSQL, userID, m260Digest(0x0f))
		require.NoError(t, err)
		_, err = tx.Exec(`SAVEPOINT keep`)
		require.NoError(t, err)
		m260RequireTransition(t, m260GoodRow("pending").update(tx, userID))
		_, err = tx.Exec(`ROLLBACK TO SAVEPOINT keep`)
		require.NoError(t, err)

		_, err = tx.Exec(`UPDATE account_key_bindings SET challenge_digest = NULL, challenge_expires_at = NULL
			WHERE user_id = $1`, userID)
		require.NoError(t, err)
		require.NoError(t, m260GoodRow("pending").update(tx, userID), "control: the move with the challenge cleared")
	})
}

// The privilege assert refuses a runtime role set that lost UPDATE on either
// challenge column. The assert block is read from the up file and run against
// a revoked grant inside a transaction that rolls the REVOKE back.
func TestMigration000260GrantAssertNamesTheChallenge(t *testing.T) {
	_, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)
	up := migrationReadFile(t, m260UpPath)
	at := strings.Index(up, "-- Check by effective privilege")
	require.NotEqual(t, -1, at)
	start := strings.Index(up[at:], "DO $$")
	require.NotEqual(t, -1, start)
	block := up[at+start:]
	end := strings.Index(block, "\n$$;")
	require.NotEqual(t, -1, end)
	block = block[:end+len("\n$$;")]

	run := func(t *testing.T, revoke string) error {
		t.Helper()
		tx, err := owner.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		if revoke != "" {
			_, err = tx.Exec(fmt.Sprintf(`DO $$ BEGIN EXECUTE format('REVOKE UPDATE (%s) ON account_key_bindings FROM %%I',
				'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)); END $$`, revoke))
			require.NoError(t, err)
		}
		_, err = tx.Exec(block)
		return err
	}
	require.NoError(t, run(t, ""), "control: the applied grants pass the assert")
	for _, column := range []string{"challenge_digest", "challenge_expires_at"} {
		t.Run("refuses without UPDATE on "+column, func(t *testing.T) {
			err := run(t, column)
			migrationRequirePQError(t, err, "55000", "")
			assert.Contains(t, err.Error(), "cannot update a mutable account_key_bindings column")
		})
	}
}

// m260TryFenceWrite seeds a user with a key and, unless status is empty, a
// binding in status, plus a second user with a key and no binding. It runs
// write in that transaction and rolls it back. replica runs the write under
// session_replication_role = replica.
func m260TryFenceWrite(t *testing.T, db *sql.DB, status string, write m260FenceWrite, replica bool) (key []byte, affected int64, err error) {
	t.Helper()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	userID, key := m260SeedKey(t, tx)
	if status != "" {
		require.NoError(t, m260GoodRow(status).insert(tx, userID))
	}
	other, _ := m260SeedKey(t, tx)
	if replica {
		_, err = tx.Exec(`SET LOCAL session_replication_role = replica`)
		require.NoError(t, err)
	}
	res, err := tx.Exec(write.sql, write.args(userID, other)...)
	if err != nil {
		return key, 0, err
	}
	affected, err = res.RowsAffected()
	require.NoError(t, err)
	return key, affected, nil
}

// m260RequireFence asserts err is the fence's refusal and that no part of the
// error carries the key.
func m260RequireFence(t *testing.T, err error, key []byte) {
	t.Helper()
	migrationRequirePQError(t, err, "23001", "")
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr)
	assert.Equal(t, m260FenceMessage, pqErr.Message)
	text := strings.Join([]string{err.Error(), pqErr.Detail, pqErr.Hint, pqErr.Where, pqErr.InternalQuery}, "\n")
	for _, form := range []string{string(key), hex.EncodeToString(key)} {
		assert.NotContains(t, text, form, "the refusal must not carry key bytes")
	}
}

func TestFenceRefusesUnderBound(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	for _, status := range m260BoundStatuses {
		for _, write := range m260FenceWrites {
			t.Run(status+"/"+write.name, func(t *testing.T) {
				key, _, err := m260TryFenceWrite(t, db, status, write, false)
				m260RequireFence(t, err, key)
			})
		}
	}
}

func TestFenceHoldsUnderReplica(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	for _, status := range m260BoundStatuses {
		t.Run(status, func(t *testing.T) {
			key, _, err := m260TryFenceWrite(t, db, status, m260FenceWrites[0], true)
			m260RequireFence(t, err, key)
		})
	}
}

func TestFencePassesControls(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	for _, status := range append([]string{""}, m260UnboundStatuses...) {
		name := status
		if name == "" {
			name = "no binding"
		}
		for _, write := range m260FenceWrites {
			t.Run(name+"/"+write.name, func(t *testing.T) {
				_, affected, err := m260TryFenceWrite(t, db, status, write, false)
				require.NoError(t, err)
				assert.Equal(t, int64(1), affected)
			})
		}
	}
	for _, status := range m260BoundStatuses {
		for _, write := range []m260FenceWrite{
			{"update only created_at", `UPDATE public_keys SET created_at = NOW() WHERE user_id = $1`,
				func(u, _ uuid.UUID) []any { return []any{u} }},
			{"rewrite the same key", `UPDATE public_keys SET public_key = public_key, key_version = key_version WHERE user_id = $1`,
				func(u, _ uuid.UUID) []any { return []any{u} }},
		} {
			t.Run(status+"/"+write.name, func(t *testing.T) {
				_, affected, err := m260TryFenceWrite(t, db, status, write, false)
				require.NoError(t, err)
				assert.Equal(t, int64(1), affected)
			})
		}
	}
}

func TestFencePassesADemoteInTheSameTransaction(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	userID, _ := m260SeedKey(t, db)
	m260DeleteUserAtCleanup(t, db, userID)
	require.NoError(t, m260GoodRow("active").insert(db, userID))

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`UPDATE account_key_bindings SET status = 'superseded', updated_at = NOW() WHERE user_id = $1`, userID)
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE public_keys SET public_key = $2, key_version = key_version + 1 WHERE user_id = $1`,
		userID, []byte("m260-reset-key"))
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	var version int
	require.NoError(t, db.QueryRow(`SELECT key_version FROM public_keys WHERE user_id = $1`, userID).Scan(&version))
	assert.Equal(t, 2, version)
}

func TestFenceWaitsOutAnUncommittedTransition(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	userID, key := m260SeedKey(t, db)
	m260DeleteUserAtCleanup(t, db, userID)
	require.NoError(t, m260GoodRow("unenrolled").insert(db, userID))

	probe, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, probe.Close()) })

	// The writer's rollback is deferred first so it runs last: if the test
	// fails while the writer waits, the mover's rollback releases it first.
	writer, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, writer)

	mover, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, mover)
	p := m260GoodRow("pending")
	_, err = mover.Exec(`UPDATE account_key_bindings
		   SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $5,
		       ek_binding_digest = $6, key_version = 1, credential_epoch_digest = $7, updated_at = NOW()
		 WHERE user_id = $1`,
		userID, p.realmID, p.requestID, p.intentDigest, p.rootDigest, p.ekDigest, p.epochDigest)
	require.NoError(t, err)
	var moverXID int64
	require.NoError(t, mover.QueryRow(`SELECT txid_current()`).Scan(&moverXID))

	result := make(chan error, 1)
	go func() {
		_, execErr := writer.Exec(`UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`, userID)
		result <- execErr
	}()

	testdb.WaitForRowLockWaiter(t, probe, testdb.TransactionIDForLockProbe(moverXID))
	require.NoError(t, mover.Commit())

	m260RequireFence(t, <-result, key)
}

func TestFenceCannotBeDisabledByTheRuntimeRole(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)

	_, err := runtime.Exec(`ALTER TABLE public_keys DISABLE TRIGGER account_key_binding_fence`)
	migrationRequirePQError(t, err, "42501", "")

	// Positive control: the runtime role runs the fence, so its grants cover
	// the trigger's locking read of the binding.
	userID, key := m260SeedKey(t, owner)
	m260DeleteUserAtCleanup(t, owner, userID)
	require.NoError(t, m260GoodRow("unenrolled").insert(owner, userID))
	res, err := runtime.Exec(`UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`, userID)
	require.NoError(t, err)
	affected, err := res.RowsAffected()
	require.NoError(t, err)
	assert.Equal(t, int64(1), affected)

	_, err = owner.Exec(`DELETE FROM account_key_bindings WHERE user_id = $1`, userID)
	require.NoError(t, err)
	require.NoError(t, m260GoodRow("active").insert(owner, userID))
	_, err = runtime.Exec(`UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`, userID)
	m260RequireFence(t, err, key)

	var enabled string
	require.NoError(t, owner.QueryRow(`SELECT tgenabled::text FROM pg_trigger
		 WHERE tgrelid = 'public_keys'::regclass AND tgname = 'account_key_binding_fence'`).Scan(&enabled))
	assert.Equal(t, "A", enabled)
}

// m260RequireTransition asserts err is the transition guard's refusal, whose
// message is fixed and carries nothing of the row.
func m260RequireTransition(t *testing.T, err error) {
	t.Helper()
	migrationRequirePQError(t, err, "23001", "")
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr)
	assert.Equal(t, m260TransitionMessage, pqErr.Message)
	assert.Empty(t, pqErr.Detail)
	assert.Empty(t, pqErr.Hint)
}

// Every pair of distinct statuses: the transition guard admits exactly
// m260Transitions. Each case walks a fixture to from (forcing 'suspended') and
// writes a well-formed row in to, so only the trigger can refuse it.
func TestBindingTransitions(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	allowed := 0
	for _, from := range m260Statuses {
		for _, to := range m260Statuses {
			if from == to {
				continue
			}
			want := m260Transitions[[2]string{from, to}]
			if want {
				allowed++
			}
			t.Run(from+" to "+to, func(t *testing.T) {
				tx, err := db.Begin()
				require.NoError(t, err)
				defer migrationRollback(t, tx)
				userID := m260SeedUser(t, tx)
				fromRow := m260GoodRow(from)
				require.NoError(t, fromRow.insert(tx, userID))
				// A row that carries a request keeps the fixture's, which
				// is fixed while bound; unenrolled carries none.
				toRow := m260GoodRow(to)
				if from != "unenrolled" && to != "unenrolled" {
					toRow = toRow.withRequest(fromRow)
				}

				err = toRow.update(tx, userID)
				if !want {
					m260RequireTransition(t, err)
					return
				}
				require.NoError(t, err)
				var status string
				require.NoError(t, tx.QueryRow(`SELECT status FROM account_key_bindings WHERE user_id = $1`, userID).Scan(&status))
				assert.Equal(t, to, status)
			})
		}
	}
	assert.Equal(t, len(m260Transitions), allowed, "every allowed transition is exercised")
}

// An UPDATE that keeps the status passes in every status: the receipt and the
// sweep rewrite the receipt column and updated_at of a pending binding.
func TestBindingTransitionKeepsTheStatus(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	for _, status := range m260Statuses {
		t.Run(status, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID := m260SeedUser(t, tx)
			row := m260GoodRow(status)
			require.NoError(t, row.insert(tx, userID))
			_, err = tx.Exec(`UPDATE account_key_bindings SET status = status, updated_at = NOW() WHERE user_id = $1`, userID)
			require.NoError(t, err)
			require.NoError(t, row.update(tx, userID), "a rewrite of every column with its own value")
		})
	}
	for _, receipt := range []string{"unverified", "superseded", "none"} {
		t.Run("pending with receipt "+receipt, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID := m260SeedUser(t, tx)
			require.NoError(t, m260GoodRow("pending").insert(tx, userID))
			_, err = tx.Exec(`UPDATE account_key_bindings SET receipt = $2, updated_at = NOW() WHERE user_id = $1`, userID, receipt)
			require.NoError(t, err)
		})
	}
}

// INSERT admits only 'unenrolled', the registration marker. A well-formed row
// in any other status is refused by the trigger, not by a CHECK.
func TestBindingInsertAdmitsOnlyUnenrolled(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	rows := map[string]m260Row{}
	for _, status := range m260Statuses {
		rows[status] = m260GoodRow(status)
	}
	noMarker := m260GoodRow("unenrolled")
	noMarker.registered = false
	rows["unenrolled without a marker"] = noMarker
	for name, row := range rows {
		t.Run(name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			err = row.rawInsert(tx, m260SeedUser(t, tx))
			if row.status == "unenrolled" {
				require.NoError(t, err)
				return
			}
			m260RequireTransition(t, err)
		})
	}
}

// The runtime role may UPDATE status, so only the trigger keeps it from
// walking a bound binding out of the bound set to change the key. It may also
// INSERT a status, and no shape CHECK refuses a bare 'superseded' or
// 'suspended' row, so only the trigger refuses those.
func TestBindingTransitionHoldsForTheRuntimeRole(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)

	for _, status := range []string{"active", "blocked"} {
		t.Run(status+" to unenrolled", func(t *testing.T) {
			userID, key := m260SeedKey(t, owner)
			m260DeleteUserAtCleanup(t, owner, userID)
			require.NoError(t, m260GoodRow(status).insert(owner, userID))

			m260RequireTransition(t, m260GoodRow("unenrolled").update(runtime, userID))
			_, err := runtime.Exec(`UPDATE public_keys SET public_key = $2 WHERE user_id = $1`,
				userID, []byte("m260-walked-key"))
			m260RequireFence(t, err, key)
		})
	}
	// The control that the runtime may demote after a refusal is
	// TestBindingDemoteNeedsAFinalRefusal in the outbox package.
	t.Run("control: pending to superseded", func(t *testing.T) {
		userID := m260SeedUser(t, owner)
		m260DeleteUserAtCleanup(t, owner, userID)
		pending := m260GoodRow("pending")
		require.NoError(t, pending.insert(owner, userID))
		require.NoError(t, m260GoodRow("superseded").withRequest(pending).update(runtime, userID))
	})
	for _, status := range []string{"superseded", "suspended"} {
		t.Run("insert "+status, func(t *testing.T) {
			userID := m260SeedUser(t, owner)
			m260DeleteUserAtCleanup(t, owner, userID)
			_, err := runtime.Exec(`INSERT INTO account_key_bindings (user_id, status, registered_at) VALUES ($1, $2, NOW())`,
				userID, status)
			m260RequireTransition(t, err)
		})
	}
}

// m260RequestFields names each request field and a different, well-formed
// value for it.
var m260RequestFields = []struct {
	name   string
	change func(*m260Row)
}{
	{"realm_id", func(r *m260Row) { r.realmID = uuid.New() }},
	{"request_id", func(r *m260Row) { r.requestID = uuid.New() }},
	{"intent_digest", func(r *m260Row) { r.intentDigest = m260Digest(0x11) }},
	{"root_digest", func(r *m260Row) { r.rootDigest = m260Digest(0x12) }},
	{"ek_binding_digest", func(r *m260Row) { r.ekDigest = m260Digest(0x13) }},
	{"key_version", func(r *m260Row) { r.keyVersion = 2 }},
	{"credential_epoch_digest", func(r *m260Row) { r.epochDigest = []byte{} }},
}

// While a binding stays bound its request fields are fixed: a same-status
// UPDATE, pending to active and pending to blocked may not change one. The
// moves out of the bound set may keep or clear them.
func TestBindingRequestFieldsAreFixedWhileBound(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	moves := [][2]string{
		{"pending", "pending"}, {"active", "active"}, {"blocked", "blocked"},
		{"pending", "active"}, {"pending", "blocked"},
	}
	for _, move := range moves {
		for _, field := range m260RequestFields {
			t.Run(move[0]+" to "+move[1]+"/"+field.name, func(t *testing.T) {
				tx, err := db.Begin()
				require.NoError(t, err)
				defer migrationRollback(t, tx)
				userID := m260SeedUser(t, tx)
				fromRow := m260GoodRow(move[0])
				require.NoError(t, fromRow.insert(tx, userID))
				toRow := m260GoodRow(move[1]).withRequest(fromRow)
				field.change(&toRow)
				m260RequireTransition(t, toRow.update(tx, userID))
			})
		}
		t.Run(move[0]+" to "+move[1]+"/control: same request", func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID := m260SeedUser(t, tx)
			fromRow := m260GoodRow(move[0])
			require.NoError(t, fromRow.insert(tx, userID))
			require.NoError(t, m260GoodRow(move[1]).withRequest(fromRow).update(tx, userID))
		})
	}
	for _, status := range m260BoundStatuses {
		t.Run(status+" to superseded with a changed request", func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID := m260SeedUser(t, tx)
			require.NoError(t, m260GoodRow(status).insert(tx, userID))
			require.NoError(t, m260GoodRow("superseded").update(tx, userID))
		})
	}
}

// A pending binding's receipt never returns from 'unverified' or 'superseded'
// to 'none'. The receipt and the sweep move it only forward.
func TestBindingReceiptNeverReturnsToNone(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)

	for _, tc := range []struct {
		from, to string
		allow    bool
	}{
		{"unverified", "none", false},
		{"superseded", "none", false},
		{"none", "unverified", true},
		{"unverified", "unverified", true},
		{"unverified", "superseded", true},
		{"none", "none", true},
	} {
		t.Run(tc.from+" to "+tc.to, func(t *testing.T) {
			userID := m260SeedUser(t, owner)
			m260DeleteUserAtCleanup(t, owner, userID)
			require.NoError(t, m260GoodRow("pending").insert(owner, userID))
			_, err := owner.Exec(`UPDATE account_key_bindings SET receipt = $2 WHERE user_id = $1`, userID, tc.from)
			require.NoError(t, err)

			_, err = runtime.Exec(`UPDATE account_key_bindings SET receipt = $2, updated_at = NOW() WHERE user_id = $1`,
				userID, tc.to)
			if tc.allow {
				require.NoError(t, err)
				return
			}
			m260RequireTransition(t, err)
		})
	}
}

func TestBindingTransitionHoldsUnderReplica(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	for _, status := range []string{"active", "blocked"} {
		t.Run(status, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			userID := m260SeedUser(t, tx)
			require.NoError(t, m260GoodRow(status).insert(tx, userID))
			_, err = tx.Exec(`SET LOCAL session_replication_role = replica`)
			require.NoError(t, err)
			m260RequireTransition(t, m260GoodRow("unenrolled").update(tx, userID))
		})
	}
}

func TestBindingTransitionCannotBeDisabledByTheRuntimeRole(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)

	_, err := runtime.Exec(`ALTER TABLE account_key_bindings DISABLE TRIGGER account_key_binding_transition`)
	migrationRequirePQError(t, err, "42501", "")

	var enabled string
	require.NoError(t, owner.QueryRow(`SELECT tgenabled::text FROM pg_trigger
		 WHERE tgrelid = 'account_key_bindings'::regclass AND tgname = 'account_key_binding_transition'`).Scan(&enabled))
	assert.Equal(t, "A", enabled)
}
