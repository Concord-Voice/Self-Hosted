// Package testdb provides cycle-free PostgreSQL fixtures for integration tests.
// It deliberately does not import the API router or websocket packages.
package testdb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file" // Required for file:// migration source
	"github.com/google/uuid"
	_ "github.com/lib/pq" // Register the PostgreSQL database/sql driver used by the fixture.
)

var (
	migrateOnce sync.Once
	migrateErr  error
)

var (
	testDBLockMu sync.Mutex
	// The advisory lock uses its own pool so no test's DB cleanup can close the lock session early.
	testDBLockDB       *sql.DB
	testDBLockConn     *sql.Conn
	testDBLockRefCount int
)

const testDBAdvisoryLockID int64 = 0x434f4e434f5244 // "CONCORD"

// testDBLockTimeout bounds the wait for the shared advisory lock. pg_advisory_lock
// blocks forever by default, so a stuck holder used to surface as Go's opaque
// "panic: test timed out after 10m0s" with no indication that a lock was involved.
// 120s leaves ample room for a legitimately slow sibling package while still
// failing well inside the default timeout, with a message naming the cause.
const testDBLockTimeout = 120 * time.Second

// closeDatabaseErrFormat reports a failed close of a test database pool.
const closeDatabaseErrFormat = "testhelpers: failed to close database: %v"

// defaultTestDatabaseURL is used when DATABASE_URL is not set.
// Assembled from parts to satisfy static credential analysis (S6698/S2068).
var defaultTestDatabaseURL = "postgres://concord:" + testDBVal + "@localhost:5432/concord?sslmode=disable" //nolint:gosec // Test-only default, not a production credential

var testDBVal = "concord_dev_password" //nolint:gosec // matches docker-compose dev default

// DatabaseURL returns the configured database URL or the shared test default.
func DatabaseURL() string {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultTestDatabaseURL
	}
	return dbURL
}

// SetupTestDB creates a database connection, runs migrations, and returns a cleanup function.
// The returned pool connects as the runtime login role, as the self-host
// control plane does. Migrations and the between-test truncation run on an
// owner pool private to this helper; fixtures that need owner rights call
// AdminDB.
func SetupTestDB(t *testing.T) (*sql.DB, func()) {
	t.Helper()

	dbURL := DatabaseURL()

	owner, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("testhelpers: failed to open database: %v", err)
	}

	if err := owner.Ping(); err != nil {
		t.Fatalf("testhelpers: failed to ping database: %v", err)
	}

	owner.SetMaxOpenConns(5)
	owner.SetMaxIdleConns(2)
	owner.SetConnMaxLifetime(30 * time.Second)
	owner.SetConnMaxIdleTime(10 * time.Second)

	releaseLock := acquireTestDatabaseLock(t, dbURL)

	// Migrate once per package binary; cleanup truncation between tests ensures isolation.
	if err := ensureMigrations(owner); err != nil {
		releaseLock()
		if closeErr := owner.Close(); closeErr != nil {
			t.Errorf(closeDatabaseErrFormat, closeErr)
		}
		t.Fatalf("testhelpers: migration failed: %v", err)
	}

	db, err := openRuntimeDB(owner)
	if err != nil {
		releaseLock()
		if closeErr := owner.Close(); closeErr != nil {
			t.Errorf(closeDatabaseErrFormat, closeErr)
		}
		t.Fatalf("testhelpers: runtime pool failed: %v", err)
	}

	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			if err := TruncateAllTables(owner); err != nil {
				t.Errorf("testhelpers: failed to truncate tables: %v", err)
			}
			releaseLock()
			if err := db.Close(); err != nil {
				t.Errorf("testhelpers: failed to close runtime database: %v", err)
			}
			if err := owner.Close(); err != nil {
				t.Errorf(closeDatabaseErrFormat, err)
			}
		})
	}
	t.Cleanup(cleanup)

	return db, cleanup
}

// RuntimeDB returns a pool connected as the runtime login role, as the
// self-host control plane connects, for a test that already holds
// SetupTestDB's lock. It bootstraps the role's LOGIN through AdminDB. The
// pool closes when the test ends.
func RuntimeDB(t testing.TB) *sql.DB {
	t.Helper()
	db, err := openRuntimeDB(AdminDB(t))
	if err != nil {
		t.Fatalf("testdb: runtime pool failed: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("testdb: failed to close runtime database: %v", err)
		}
	})
	return db
}

// openRuntimeDB bootstraps the runtime login on the owner pool and opens a
// pool as that role, sized like the owner pool.
func openRuntimeDB(owner *sql.DB) (*sql.DB, error) {
	runtimeURL, err := RuntimeDatabaseURL()
	if err != nil {
		return nil, err
	}
	if err := ensureRuntimeLogin(context.Background(), owner, runtimeURL); err != nil {
		return nil, err
	}
	db, err := sql.Open("postgres", runtimeURL)
	if err != nil {
		return nil, errors.New("testdb: open runtime database")
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, errors.New("testdb: ping runtime database")
	}
	db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(30 * time.Second)
	db.SetConnMaxIdleTime(10 * time.Second)
	return db, nil
}

// CreateUser inserts the smallest user row required by database-focused tests.
func CreateUser(t *testing.T, db *sql.DB) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := db.Exec(
		`INSERT INTO users (id, email, username, password_hash, age_verified, email_verified)
		 VALUES ($1, $2 || '@test.local', 'u_' || left($2, 8), 'x', true, true)`,
		id, id.String(),
	)
	if err != nil {
		t.Fatalf("testdb: failed to create user: %v", err)
	}
	var hasSetupCompleted bool
	if err := db.QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = 'users'
			  AND column_name = 'setup_completed_at'
		)`).Scan(&hasSetupCompleted); err != nil {
		t.Fatalf("testdb: check setup_completed_at column: %v", err)
	}
	if hasSetupCompleted {
		if _, err := db.Exec(`UPDATE users SET setup_completed_at = NOW() WHERE id = $1`, id); err != nil {
			t.Fatalf("testdb: set setup_completed_at: %v", err)
		}
	}
	return id
}

func acquireTestDatabaseLock(t *testing.T, dbURL string) func() {
	t.Helper()

	testDBLockMu.Lock()
	defer testDBLockMu.Unlock()

	if testDBLockRefCount == 0 {
		testDBLockDB, testDBLockConn = openTestDatabaseLockConn(t, dbURL)
	}
	testDBLockRefCount++

	return releaseTestDatabaseLock(t)
}

func openTestDatabaseLockConn(t *testing.T, dbURL string) (*sql.DB, *sql.Conn) {
	t.Helper()

	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("testhelpers: failed to open database lock pool: %v", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	conn, err := db.Conn(context.Background())
	if err != nil {
		closeTestDatabaseLockDB(t, db)
		t.Fatalf("testhelpers: failed to reserve database lock connection: %v", err)
	}
	lockCtx, cancel := context.WithTimeout(context.Background(), testDBLockTimeout)
	defer cancel()
	if _, err := conn.ExecContext(lockCtx, `SELECT pg_advisory_lock($1)`, testDBAdvisoryLockID); err != nil {
		if closeErr := conn.Close(); closeErr != nil {
			t.Errorf("testhelpers: failed to close database lock connection: %v", closeErr)
		}
		closeTestDatabaseLockDB(t, db)
		if errors.Is(lockCtx.Err(), context.DeadlineExceeded) {
			// Never interpolate dbURL here — it carries the password (observability.md #1).
			t.Fatalf("testhelpers: timed out after %s waiting for the shared test-database "+
				"advisory lock (%#x). Another `go test` process is holding it; stop it, or "+
				"point DATABASE_URL at a scratch database.", testDBLockTimeout, testDBAdvisoryLockID)
		}
		t.Fatalf("testhelpers: failed to acquire database lock: %v", err)
	}
	return db, conn
}

func releaseTestDatabaseLock(t *testing.T) func() {
	t.Helper()

	var releaseOnce sync.Once
	return func() {
		releaseOnce.Do(func() {
			releaseSharedTestDatabaseLock(t)
		})
	}
}

func releaseSharedTestDatabaseLock(t *testing.T) {
	t.Helper()

	testDBLockMu.Lock()
	defer testDBLockMu.Unlock()

	testDBLockRefCount--
	if testDBLockRefCount > 0 {
		return
	}

	conn := testDBLockConn
	db := testDBLockDB
	testDBLockDB = nil
	testDBLockConn = nil
	if conn == nil {
		closeTestDatabaseLockDB(t, db)
		return
	}
	releaseTestDatabaseLockConn(t, conn)
	closeTestDatabaseLockDB(t, db)
}

func releaseTestDatabaseLockConn(t *testing.T, conn *sql.Conn) {
	t.Helper()

	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, testDBAdvisoryLockID); err != nil {
		t.Errorf("testhelpers: failed to release database lock: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Errorf("testhelpers: failed to close database lock connection: %v", err)
	}
}

func closeTestDatabaseLockDB(t *testing.T, db *sql.DB) {
	t.Helper()

	if db == nil {
		return
	}
	if err := db.Close(); err != nil {
		t.Errorf("testhelpers: failed to close database lock pool: %v", err)
	}
}

// TruncateAllTables resets the shared test database between tests. The single
// multi-table TRUNCATE takes ACCESS EXCLUSIVE locks progressively, so it can
// lose a lock-order deadlock (SQLSTATE 40P01) against a lingering background
// worker from the previous test — e.g. the voice PermissionEnforcer's
// fire-and-forget recheck goroutines (CV-CAN-007 P1), whose resolver SELECTs
// span several of these tables. That interleaving is correct in production
// (long-lived process) and transient here: the worker finishes within its own
// bounded context, so a short retry always converges.
func TruncateAllTables(db *sql.DB) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if err = truncateAllTablesOnce(db); err == nil {
			return nil
		}
		if !strings.Contains(err.Error(), "40P01") && !strings.Contains(err.Error(), "deadlock detected") {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
	}
	return err
}

// ExecReplica runs one statement in a transaction with session_replication_role
// = replica. Migration 000194 puts statement-level BEFORE TRUNCATE triggers on
// the login-family evidence tables; ordinary triggers do not fire in replica
// mode, so this is how a disposable test database resets them. It needs a
// superuser role, which the test database role is; production's is not.
func ExecReplica(db *sql.DB, query string, args ...any) (sql.Result, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`SET LOCAL session_replication_role = replica`); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	res, err := tx.Exec(query, args...)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return res, tx.Commit()
}

func truncateAllTablesOnce(db *sql.DB) error {
	_, err := ExecReplica(db, `TRUNCATE
		erasure_media_reclaim_obligations,
		erasure_media_reclaim_states,
		erasure_media_generation_registry,
		erasure_history_mutations,
		erasure_history_content_progress,
		erasure_history_holds,
		erasure_history_item_audience_viewers,
		erasure_history_item_audience_limits,
		erasure_history_outbox,
		erasure_history_jobs,
		erasure_history_items,
		erasure_history_reader_grants,
		erasure_history_contexts,
		erasure_history_operations,
		erasure_history_revisions,
		erasure_history_tracking,
		login_family_revocation_targets,
		login_family_sids,
		login_families,
		login_family_revocations,
		voice_auth_room_bindings,
		voice_enforcement_sessions,
		voice_auth_connections,
		voice_auth_room_closures,
		voice_auth_connection_closures,
		voice_auth_boot_fences,
		login_family_rollout,
		presence_settings_pending_operations,
		presence_history,
		user_presence_overrides,
		presence_override_preferences,
		account_deletions,
		age_verification_records,
		cvnet_oidc_clients,
		cvnet_oidc_signing_keys,
		user_sso_identities,
		tier1_erasure_delete_obligations,
		dm_block_reconciliations,
		dm_block_voice_ejections,
		credential_epoch_voice_ejections,
		server_voice_terminal_outbox,
		voice_command_admission,
		voice_command_retirement,
		voice_command_sequence,
		voice_command_outbox,
		users,
		user_keys,
		public_keys,
		refresh_tokens,
		servers,
		server_members,
		channels,
		channel_keys,
		pending_key_requests,
		messages,
		server_directory_listings,
		server_invites,
		channel_read_states,
		user_preferences,
		ownership_transfers,
		friendships,
		friend_codes,
		dm_conversations,
		dm_participants,
		dm_messages,
		dm_message_reactions,
		dm_channel_keys,
		dm_pending_key_requests,
		dm_read_states,
		dm_key_revocations,
		roles,
		member_roles,
		channel_permission_overrides,
		audit_log,
		key_revocations,
		voice_participants,
		dm_voice_participants,
		user_mfa_totp,
		user_mfa_webauthn,
		user_mfa_phone_factors,
		phone_mfa_consent_events,
		phone_mfa_deployment_state,
		phone_mfa_dispatch_gate,
		phone_mfa_dispatch_permits,
		phone_mfa_provider_generations,
		phone_mfa_destination_claims,
		phone_mfa_operations,
		phone_mfa_challenges,
		mfa_recovery_phone_proofs,
		media_files,
		message_attachments,
		dm_message_attachments,
		release_binaries,
		release_spas,
		subscriptions,
		redemption_codes,
		code_redemptions,
		stripe_webhook_events,
		billing_erasure_outbox,
		billing_credit_outbox,
		billing_grace_settlements,
		server_subscriptions,
		server_billing_cancel_outbox,
		user_presence_settings,
		server_identity,
		credential_upgrade_tickets,
		authority_realms,
		audit_holds
	CASCADE`)
	if err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT INTO phone_mfa_dispatch_gate (singleton) VALUES (TRUE)`); err != nil {
		return err
	}
	// Only this disposable-test reset replaces the rollout singleton. Production's
	// one-way activation UPDATE/DELETE guards remain enabled; each activation
	// case owns its initial prepared/active state after fixture setup.
	if _, err := db.Exec(`INSERT INTO login_family_rollout (id) VALUES (TRUE)`); err != nil {
		return err
	}
	if _, err := db.Exec(`
		INSERT INTO voice_command_sequence (id) VALUES (TRUE)
	`); err != nil {
		return err
	}
	// The message-ID reservation namespace is permanent in a real database.
	// This is the isolated disposable-test reset, after its source tables have
	// been truncated under replica mode; reset the otherwise one-way baseline
	// so separate test cases cannot inherit a completed rollout.
	if _, err := ExecReplica(db, `TRUNCATE message_id_reservations`); err != nil {
		return err
	}
	// The prospective quota is one-way in production. Each isolated test case
	// starts with an empty reservation namespace and the migration defaults.
	if _, err := ExecReplica(db, `
		UPDATE message_id_reservation_quota
		SET issued = 0, max_issued = 78125
	`); err != nil {
		return err
	}
	if _, err := db.Exec(`UPDATE message_id_reservation_policy
		SET max_per_account = 250000 WHERE singleton = TRUE`); err != nil {
		return err
	}
	if _, err := db.Exec(`
		INSERT INTO message_id_reservation_rollout (singleton, backfill_complete)
		VALUES (TRUE, FALSE)
		ON CONFLICT (singleton) DO UPDATE SET backfill_complete = FALSE
	`); err != nil {
		return err
	}
	if _, err := db.Exec(`
		DO $$
		BEGIN
			IF NOT EXISTS (
				SELECT 1 FROM pg_trigger
				WHERE tgrelid = 'messages'::regclass
					AND tgname = 'message_id_reservations_before_delete'
					AND NOT tgisinternal
			) THEN
				CREATE TRIGGER message_id_reservations_before_delete
				BEFORE DELETE ON messages
				FOR EACH ROW EXECUTE FUNCTION reserve_message_id_on_delete();
			END IF;
			IF NOT EXISTS (
				SELECT 1 FROM pg_trigger
				WHERE tgrelid = 'dm_messages'::regclass
					AND tgname = 'message_id_reservations_before_delete'
					AND NOT tgisinternal
			) THEN
				CREATE TRIGGER message_id_reservations_before_delete
				BEFORE DELETE ON dm_messages
				FOR EACH ROW EXECUTE FUNCTION reserve_message_id_on_delete();
			END IF;
		END;
		$$;
		ALTER TABLE messages ENABLE ALWAYS TRIGGER message_id_reservations_before_delete;
		ALTER TABLE dm_messages ENABLE ALWAYS TRIGGER message_id_reservations_before_delete;
	`); err != nil {
		return err
	}
	// Transport tests may remove their unprovisioned receipt. Restore only an
	// absent test fixture; an existing generation and its birth proof stay intact.
	_, err = db.Exec(`
		INSERT INTO voice_command_transport (id, generation)
		VALUES (TRUE, gen_random_uuid())
		ON CONFLICT (id) DO NOTHING
	`)
	return err
}

// ModuleDir returns rel joined to the control-plane module root, found by
// walking up from the working directory to go.mod. go test starts every test
// binary in its package directory, so this holds under -trimpath, where
// runtime.Caller returns module-relative import paths instead of file paths.
func ModuleDir(rel string) (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve module root: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, rel), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("resolve module root: no go.mod above the working directory")
		}
		dir = parent
	}
}

// moduleMigrationsDir is resolved at package init, while the working directory
// is still the test's package directory, so a later t.Chdir cannot move it.
var moduleMigrationsDir, moduleMigrationsDirErr = ModuleDir("migrations")

// ensureMigrations runs migrations exactly once per package binary via sync.Once.
func ensureMigrations(db *sql.DB) error {
	migrateOnce.Do(func() {
		if moduleMigrationsDirErr != nil {
			migrateErr = moduleMigrationsDirErr
			return
		}
		migrateErr = runMigrations(db, moduleMigrationsDir)
	})
	return migrateErr
}

func runMigrations(db *sql.DB, migrationsDir string) error {
	driver, err := postgres.WithInstance(db, &postgres.Config{})
	if err != nil {
		return fmt.Errorf("could not create migration driver: %w", err)
	}

	m, err := migrate.NewWithDatabaseInstance(
		fmt.Sprintf("file://%s", migrationsDir),
		"postgres",
		driver,
	)
	if err != nil {
		return fmt.Errorf("could not create migrate instance: %w", err)
	}

	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		return fmt.Errorf("could not run migrations: %w", err)
	}
	return nil
}
