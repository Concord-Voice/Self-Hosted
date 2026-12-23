package database_test

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"errors"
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
	m260UpPath       = "../../migrations/000260_account_key_bindings.up.sql"
	m260DownPath     = "../../migrations/000260_account_key_bindings.down.sql"
	m260FenceMessage = "account_key_binding_fence"
	m260DownMessage  = "cannot drop account_key_bindings while a key binding is pending, active or blocked"
)

// m260BoundStatuses is the bound set (decision 21).
var m260BoundStatuses = []string{"pending", "active", "blocked"}

// m260UnboundStatuses are the other statuses the table admits.
var m260UnboundStatuses = []string{"unenrolled", "superseded", "suspended"}

// m260NamedChecks are the shape CHECKs the application code relies on.
var m260NamedChecks = []string{
	"account_key_bindings_active_shape",
	"account_key_bindings_blocked_reason_shape",
	"account_key_bindings_bound_shape",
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

func (r m260Row) insert(q migrationExecer, userID uuid.UUID) error {
	_, err := q.Exec(m260InsertSQL, userID, r.status, r.registered, r.realmID, r.requestID,
		r.intentDigest, r.rootDigest, r.ekDigest, r.keyVersion, r.epochDigest, r.receipt,
		r.blockedReason, r.activated)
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

// m260Schema is what 000260 creates, as one transaction sees it.
type m260Schema struct {
	table     bool
	function  bool
	secdef    bool
	config    string
	trigger   string // tgenabled, "" when absent
	indexDef  string // "" when absent
	checkCons []string
}

func m260Inspect(t *testing.T, tx *sql.Tx) m260Schema {
	t.Helper()
	var s m260Schema
	require.NoError(t, tx.QueryRow(
		`SELECT to_regclass(format('%I.account_key_bindings', current_schema())) IS NOT NULL`).Scan(&s.table))

	err := tx.QueryRow(`SELECT p.prosecdef, COALESCE(p.proconfig, '{}')::text
		  FROM pg_proc p
		 WHERE p.proname = 'account_key_binding_fence'
		   AND p.pronamespace = current_schema()::regnamespace`).Scan(&s.secdef, &s.config)
	if !errors.Is(err, sql.ErrNoRows) {
		require.NoError(t, err)
		s.function = true
	}

	err = tx.QueryRow(`SELECT tg.tgenabled::text
		  FROM pg_trigger tg
		 WHERE tg.tgrelid = 'public_keys'::regclass AND tg.tgname = 'account_key_binding_fence'`).Scan(&s.trigger)
	if !errors.Is(err, sql.ErrNoRows) {
		require.NoError(t, err)
	}

	err = tx.QueryRow(`SELECT indexdef FROM pg_indexes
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
	assert.True(t, s.function, "function after %s", when)
	assert.False(t, s.secdef, "the fence runs as the caller, not SECURITY DEFINER")
	assert.Contains(t, s.config, "search_path=pg_catalog, public, pg_temp", when)
	assert.Contains(t, s.config, "lock_timeout=3s", when)
	assert.Equal(t, "A", s.trigger, "the fence must be ENABLE ALWAYS after %s", when)
	assert.Contains(t, s.indexDef, "(updated_at) WHERE ((status = 'pending'::text) AND (receipt = 'unverified'::text))", when)
	for _, name := range m260NamedChecks {
		assert.Contains(t, s.checkCons, name, when)
	}
}

func m260RequireDropped(t *testing.T, tx *sql.Tx, when string) {
	t.Helper()
	s := m260Inspect(t, tx)
	assert.False(t, s.table, "table after %s", when)
	assert.False(t, s.function, "function after %s", when)
	assert.Empty(t, s.trigger, "trigger after %s", when)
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

func TestMigration000260DownLocksBeforeItChecks(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	down := migrationReadFile(t, m260DownPath)

	userID := uuid.New()
	m260DeleteUserAtCleanup(t, db, userID)
	migrationRequireGuardRunsUnderLock(t, db, down, "account_key_bindings", m260DownMessage, func(tx *sql.Tx) error {
		if err := migration000189InsertUser(tx, userID); err != nil {
			return err
		}
		return m260GoodRow("pending").insert(tx, userID)
	})

	var exists bool
	require.NoError(t, db.QueryRow(`SELECT to_regclass('account_key_bindings') IS NOT NULL`).Scan(&exists))
	assert.True(t, exists, "the refused down must leave the table in place")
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

	for _, tc := range bad {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			err = tc.row.insert(tx, m260SeedUser(t, tx))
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
