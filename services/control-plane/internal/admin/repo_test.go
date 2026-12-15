package admin_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// uniqueAdminUsername returns a per-call unique handle. The admin_* tables are
// NOT in testhelpers.TruncateAllTables (out of this package's change scope), so
// each test self-isolates via a unique username + ON DELETE CASCADE cleanup.
var adminUsernameSeq atomic.Int64

func uniqueAdminUsername(prefix string) string {
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), adminUsernameSeq.Add(1))
}

// registerAdminCleanup arranges for the admin row (and, via CASCADE, its
// credentials) to be deleted at test end so the shared test DB does not
// accumulate rows across runs. Both this delete and testhelpers' DB-close are
// registered via t.Cleanup (LIFO): registering the delete AFTER the close means
// it runs BEFORE the close, so the DELETE still has a live connection.
func registerAdminCleanup(t *testing.T, db *sql.DB, adminID string) {
	t.Helper()
	t.Cleanup(func() {
		_, err := db.Exec(`DELETE FROM admin_users WHERE id = $1`, adminID)
		assert.NoError(t, err)
	})
}

func TestAdminRepo_CreatePending(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)

	t.Run("creates a pending admin", func(t *testing.T) {
		username := uniqueAdminUsername("create")
		u, err := repo.CreatePending(ctx, username, "$argon2id$v=19$m=65536,t=3,p=4$abc$def")
		require.NoError(t, err)
		registerAdminCleanup(t, db, u.ID)

		assert.NotEmpty(t, u.ID)
		assert.Equal(t, username, u.Username)
		assert.Equal(t, admin.StatusPending, u.Status)
		assert.False(t, u.CreatedAt.IsZero())
		_, err = db.ExecContext(ctx, `UPDATE admin_users SET session_generation = 0 WHERE id = $1`, u.ID)
		require.ErrorContains(t, err, "admin_users_session_generation_positive")
	})

	t.Run("rejects a duplicate username", func(t *testing.T) {
		username := uniqueAdminUsername("dup")
		u, err := repo.CreatePending(ctx, username, "hash1")
		require.NoError(t, err)
		registerAdminCleanup(t, db, u.ID)

		_, err = repo.CreatePending(ctx, username, "hash2")
		require.Error(t, err)
		assert.ErrorIs(t, err, admin.ErrDuplicateUsername)
	})
}

func TestAdminRepo_GetByUsername(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)

	t.Run("returns the stored admin", func(t *testing.T) {
		username := uniqueAdminUsername("get")
		created, err := repo.CreatePending(ctx, username, "stored-hash")
		require.NoError(t, err)
		registerAdminCleanup(t, db, created.ID)

		got, err := repo.GetByUsername(ctx, username)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, created.ID, got.ID)
		assert.Equal(t, "stored-hash", got.PasswordHash)
		assert.Equal(t, admin.StatusPending, got.Status)
	})

	t.Run("returns ErrAdminNotFound for an unknown username", func(t *testing.T) {
		got, err := repo.GetByUsername(ctx, uniqueAdminUsername("missing"))
		assert.Nil(t, got)
		assert.ErrorIs(t, err, admin.ErrAdminNotFound)
	})
}

func TestAdminRepo_SetStatusAndDisable(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)

	t.Run("SetStatus flips pending to active", func(t *testing.T) {
		u, err := repo.CreatePending(ctx, uniqueAdminUsername("setstatus"), "h")
		require.NoError(t, err)
		registerAdminCleanup(t, db, u.ID)

		require.NoError(t, repo.SetStatus(ctx, u.ID, admin.StatusActive))
		got, err := repo.GetByUsername(ctx, u.Username)
		require.NoError(t, err)
		assert.Equal(t, admin.StatusActive, got.Status)
	})

	t.Run("Disable sets status disabled and disabled_at", func(t *testing.T) {
		u, err := repo.CreatePending(ctx, uniqueAdminUsername("disable"), "h")
		require.NoError(t, err)
		registerAdminCleanup(t, db, u.ID)

		require.NoError(t, repo.Disable(ctx, u.ID))
		got, err := repo.GetByUsername(ctx, u.Username)
		require.NoError(t, err)
		assert.Equal(t, admin.StatusDisabled, got.Status)
		require.NotNil(t, got.DisabledAt)
		assert.False(t, got.DisabledAt.IsZero())
	})

	t.Run("SetStatus on an unknown id returns ErrAdminNotFound", func(t *testing.T) {
		err := repo.SetStatus(ctx, "00000000-0000-0000-0000-000000000000", admin.StatusActive)
		assert.ErrorIs(t, err, admin.ErrAdminNotFound)
	})
}

func TestAdminRepo_ResetEnrollmentAdvancesAuthorityGenerations(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)

	u, err := repo.CreatePending(ctx, uniqueAdminUsername("reset-authority"), "h")
	require.NoError(t, err)
	registerAdminCleanup(t, db, u.ID)
	require.NoError(t, repo.SetStatus(ctx, u.ID, admin.StatusActive))

	credentialID := []byte(uniqueAdminUsername("reset-authority-cred"))
	_, err = repo.AddCredential(ctx, admin.AdminCredential{ // #nosec G101 -- test fixture WebAuthn credential, not a secret
		AdminID: u.ID, CredentialID: credentialID, PublicKey: []byte{0x01}, AAGUID: []byte{0x02},
	})
	require.NoError(t, err)

	activeGeneration, err := repo.ActiveSessionGeneration(ctx, u.ID)
	require.NoError(t, err)
	assert.Equal(t, u.SessionGeneration, activeGeneration)

	revoked, previousCredentialGeneration, newCredentialGeneration, err := repo.ResetEnrollment(ctx, u.ID)
	require.NoError(t, err)
	assert.Equal(t, int64(1), revoked)
	assert.Equal(t, u.CredentialGeneration, previousCredentialGeneration)
	assert.Equal(t, previousCredentialGeneration+1, newCredentialGeneration)

	_, err = repo.ActiveSessionGeneration(ctx, u.ID)
	assert.ErrorIs(t, err, admin.ErrAdminNotFound, "pending administrators must have no active session authority")

	got, err := repo.GetByUsername(ctx, u.Username)
	require.NoError(t, err)
	assert.Equal(t, admin.StatusPending, got.Status)
	assert.Equal(t, activeGeneration+1, got.SessionGeneration)
	assert.Equal(t, newCredentialGeneration, got.CredentialGeneration)
	count, err := repo.CountActiveCredentials(ctx, u.ID)
	require.NoError(t, err)
	assert.Zero(t, count)

	require.NoError(t, repo.SetStatus(ctx, u.ID, admin.StatusActive))
	activeGeneration, err = repo.ActiveSessionGeneration(ctx, u.ID)
	require.NoError(t, err)
	assert.Equal(t, got.SessionGeneration, activeGeneration, "re-enrollment must preserve the advanced generation")
}

func TestAdminRepo_ResetEnrollmentRejectsUnknownAdmin(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)
	unknownID := "00000000-0000-0000-0000-000000000000"

	_, err := repo.ActiveSessionGeneration(ctx, unknownID)
	assert.ErrorIs(t, err, admin.ErrAdminNotFound)

	_, _, _, err = repo.ResetEnrollment(ctx, unknownID)
	assert.ErrorIs(t, err, admin.ErrAdminNotFound)
}

func TestAdminRepo_Credentials(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	rdb, redisCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(redisCleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)

	u, err := repo.CreatePending(ctx, uniqueAdminUsername("creds"), "h")
	require.NoError(t, err)
	registerAdminCleanup(t, db, u.ID)

	// credential_id is globally UNIQUE; the admin_* tables are not truncated
	// between runs (out of scope), so derive a per-run-unique credential_id to
	// avoid colliding with a leftover row from a prior run.
	credID := []byte(uniqueAdminUsername("cred-id"))
	cred := admin.AdminCredential{ // #nosec G101 -- test fixture WebAuthn credential, not a secret
		AdminID:        u.ID,
		CredentialID:   credID,
		PublicKey:      []byte{0x10, 0x11},
		AAGUID:         []byte{0xee, 0x88, 0x28, 0x79},
		SignCount:      0,
		CredentialName: "yubikey-primary",
		Transports:     []string{"usb", "nfc"},
	}

	t.Run("AddCredential then ListCredentials round-trips", func(t *testing.T) {
		stored, err := repo.AddCredential(ctx, cred)
		require.NoError(t, err)
		assert.NotEmpty(t, stored.ID)

		list, err := repo.ListCredentials(ctx, u.ID)
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, cred.CredentialID, list[0].CredentialID)
		assert.Equal(t, cred.PublicKey, list[0].PublicKey)
		assert.Equal(t, cred.AAGUID, list[0].AAGUID)
		assert.Equal(t, "yubikey-primary", list[0].CredentialName)
		assert.Equal(t, []string{"usb", "nfc"}, list[0].Transports)
	})

	t.Run("CountActiveCredentials reflects the stored count", func(t *testing.T) {
		n, err := repo.CountActiveCredentials(ctx, u.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
	})

	t.Run("UpdateCredentialSignCount permits a counterless authenticator", func(t *testing.T) {
		require.NoError(t, repo.UpdateCredentialSignCount(ctx, credID, 0))
	})

	t.Run("FinalizeWebAuthnLogin permits counterless authenticators", func(t *testing.T) {
		require.NoError(t, repo.SetStatus(ctx, u.ID, admin.StatusActive))
		first, err := repo.FinalizeWebAuthnLogin(ctx, admin.NewSessionStore(rdb, nil), u.ID, credID, 0)
		require.NoError(t, err)
		second, err := repo.FinalizeWebAuthnLogin(ctx, admin.NewSessionStore(rdb, nil), u.ID, credID, 0)
		require.NoError(t, err)
		assert.NotEmpty(t, first)
		assert.NotEmpty(t, second)
	})

	t.Run("UpdateCredentialSignCount advances the stored counter (clone-detection)", func(t *testing.T) {
		require.NoError(t, repo.UpdateCredentialSignCount(ctx, credID, 42))
		var got int64
		require.NoError(t, db.QueryRowContext(ctx,
			`SELECT sign_count FROM admin_webauthn_credentials WHERE credential_id = $1`, credID).Scan(&got))
		assert.Equal(t, int64(42), got)
	})

	t.Run("UpdateCredentialSignCount rejects repeated and lower nonzero counters", func(t *testing.T) {
		assert.Error(t, repo.UpdateCredentialSignCount(ctx, credID, 42))
		assert.Error(t, repo.UpdateCredentialSignCount(ctx, credID, 41))
		var got int64
		require.NoError(t, db.QueryRowContext(ctx,
			`SELECT sign_count FROM admin_webauthn_credentials WHERE credential_id = $1`, credID).Scan(&got))
		assert.Equal(t, int64(42), got)
	})

	t.Run("UpdateCredentialSignCount errors on an unknown credential", func(t *testing.T) {
		err := repo.UpdateCredentialSignCount(ctx, []byte(uniqueAdminUsername("missing-cred")), 7)
		require.Error(t, err)
	})

	t.Run("a duplicate credential_id is rejected", func(t *testing.T) {
		_, err := repo.AddCredential(ctx, cred)
		require.Error(t, err)
	})

	t.Run("FinalizeWebAuthnLogin mints for the active exact credential", func(t *testing.T) {
		require.NoError(t, repo.SetStatus(ctx, u.ID, admin.StatusActive))
		_, err := db.ExecContext(ctx,
			`UPDATE admin_users SET session_generation = session_generation + 7 WHERE id = $1`, u.ID)
		require.NoError(t, err)
		current, err := repo.GetByUsername(ctx, u.Username)
		require.NoError(t, err)

		sid, err := repo.FinalizeWebAuthnLogin(ctx, admin.NewSessionStore(rdb, nil), u.ID, credID, 43)
		require.NoError(t, err)
		require.NotEmpty(t, sid)

		sess, err := admin.NewSessionStore(rdb, nil).Get(ctx, sid)
		require.NoError(t, err)
		assert.Equal(t, u.ID, sess.AdminID)
		assert.Equal(t, current.SessionGeneration, sess.SessionGeneration,
			"finalization must mint with the generation read under the admin lock")

		var got int64
		require.NoError(t, db.QueryRowContext(ctx,
			`SELECT sign_count FROM admin_webauthn_credentials WHERE credential_id = $1`, credID).Scan(&got))
		assert.Equal(t, int64(43), got)
	})

	t.Run("FinalizeWebAuthnLogin rejects a repeated advanced counter before mint", func(t *testing.T) {
		before, err := rdb.DBSize(ctx).Result()
		require.NoError(t, err)
		sid, err := repo.FinalizeWebAuthnLogin(ctx, admin.NewSessionStore(rdb, nil), u.ID, credID, 43)
		require.ErrorIs(t, err, admin.ErrAdminAuthenticationStateChanged)
		assert.Empty(t, sid)
		after, sizeErr := rdb.DBSize(ctx).Result()
		require.NoError(t, sizeErr)
		assert.Equal(t, before, after, "a repeated advanced counter must not create a second Redis session")

		var got int64
		require.NoError(t, db.QueryRowContext(ctx,
			`SELECT sign_count FROM admin_webauthn_credentials WHERE credential_id = $1`, credID).Scan(&got))
		assert.Equal(t, int64(43), got, "rejecting a repeated assertion must preserve the advanced counter")
	})

	t.Run("FinalizeWebAuthnLogin rejects a revoked credential before mint", func(t *testing.T) {
		require.NoError(t, repo.DeleteCredentials(ctx, u.ID))
		before, err := rdb.DBSize(ctx).Result()
		require.NoError(t, err)
		sid, err := repo.FinalizeWebAuthnLogin(ctx, admin.NewSessionStore(rdb, nil), u.ID, credID, 44)
		require.ErrorIs(t, err, admin.ErrAdminAuthenticationStateChanged)
		assert.Empty(t, sid)
		after, sizeErr := rdb.DBSize(ctx).Result()
		require.NoError(t, sizeErr)
		assert.Equal(t, before, after, "failed credential persistence must not create a Redis session")
	})

}

// TestMigration000197Down_RefusesAfterReset runs the 000197 down migration in a
// transaction that is always rolled back: once a reset has revoked sessions, the
// guard must refuse, or a rollback would let those sessions revive.
func TestMigration000197Down_RefusesAfterReset(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)

	created, err := repo.CreatePending(ctx, uniqueAdminUsername("down-guard"), "test-hash")
	require.NoError(t, err)
	registerAdminCleanup(t, db, created.ID)
	assert.Equal(t, int64(1), created.SessionGeneration, "every administrator starts at the shared base")
	_, _, _, err = repo.ResetEnrollment(ctx, created.ID)
	require.NoError(t, err)

	down, err := os.ReadFile("../../migrations/000197_add_admin_session_generation.down.sql")
	require.NoError(t, err)
	tx, err := ownerPool(t).BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, string(down))
	require.Error(t, err, "down must refuse after a reset revoked sessions")
	assert.Contains(t, err.Error(), "cannot roll back 000197")
}

func TestMigration000199Up_RefusesExistingZero(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	var validated bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT convalidated FROM pg_constraint
		WHERE conrelid = 'admin_users'::regclass AND conname = 'admin_users_session_generation_positive'`).Scan(&validated))
	assert.True(t, validated, "000200 must validate the positive-generation check")
	created, err := admin.NewAdminRepo(db).CreatePending(ctx, uniqueAdminUsername("zero-guard"), "test-hash")
	require.NoError(t, err)
	registerAdminCleanup(t, db, created.ID)

	tx, err := ownerPool(t).BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "ALTER TABLE admin_users DROP CONSTRAINT admin_users_session_generation_positive")
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, "UPDATE admin_users SET session_generation = 0 WHERE id = $1", created.ID)
	require.NoError(t, err)

	up, err := os.ReadFile("../../migrations/000199_add_positive_admin_session_generation_check.up.sql")
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, string(up))
	require.ErrorContains(t, err, "cannot install positive admin session generation check while a nonpositive row exists")
}

// DeleteUnenrolledPending removes only the row CreateAdmin just committed, and
// only while it is still unenrolled. Each guard leaves the row in place.
func TestAdminRepo_DeleteUnenrolledPendingGuards(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)

	newPending := func(t *testing.T, prefix string) admin.AdminUser {
		t.Helper()
		u, err := repo.CreatePending(ctx, uniqueAdminUsername(prefix), "h")
		require.NoError(t, err)
		registerAdminCleanup(t, db, u.ID)
		return u
	}
	assertKept := func(t *testing.T, u admin.AdminUser) {
		t.Helper()
		_, err := repo.GetByUsername(ctx, u.Username)
		require.NoError(t, err, "the guarded row must not be deleted")
	}

	t.Run("deletes a fresh pending row", func(t *testing.T) {
		u := newPending(t, "del-fresh")
		require.NoError(t, repo.DeleteUnenrolledPending(ctx, u.ID, u.CredentialGeneration))
		_, err := repo.GetByUsername(ctx, u.Username)
		assert.ErrorIs(t, err, admin.ErrAdminNotFound)
	})

	t.Run("keeps an active row", func(t *testing.T) {
		u := newPending(t, "del-active")
		require.NoError(t, repo.SetStatus(ctx, u.ID, admin.StatusActive))
		assert.ErrorIs(t, repo.DeleteUnenrolledPending(ctx, u.ID, u.CredentialGeneration), admin.ErrAdminNotFound)
		assertKept(t, u)
	})

	t.Run("keeps a pending row that holds a credential", func(t *testing.T) {
		u := newPending(t, "del-cred")
		_, err := repo.AddCredential(ctx, admin.AdminCredential{ // #nosec G101 -- test fixture WebAuthn credential, not a secret
			AdminID: u.ID, CredentialID: []byte(uniqueAdminUsername("del-cred-id")), PublicKey: []byte{0x01}, AAGUID: []byte{0x02},
		})
		require.NoError(t, err)
		assert.ErrorIs(t, repo.DeleteUnenrolledPending(ctx, u.ID, u.CredentialGeneration), admin.ErrAdminNotFound)
		assertKept(t, u)
	})

	t.Run("keeps a row reset since creation", func(t *testing.T) {
		u := newPending(t, "del-reset")
		_, _, _, err := repo.ResetEnrollment(ctx, u.ID)
		require.NoError(t, err)
		assert.ErrorIs(t, repo.DeleteUnenrolledPending(ctx, u.ID, u.CredentialGeneration), admin.ErrAdminNotFound)
		assertKept(t, u)
	})

	t.Run("never touches another admin", func(t *testing.T) {
		target := newPending(t, "del-target")
		other := newPending(t, "del-other")
		require.NoError(t, repo.DeleteUnenrolledPending(ctx, target.ID, target.CredentialGeneration))
		assertKept(t, other)
	})
}

// The repository insert applies the username rule itself, so a caller that
// skips its own check (CreateAdmin and adminctl bootstrap both have one)
// still cannot store a name the audit writer would rewrite.
func TestAdminRepo_CreatePending_RejectsInvalidUsername(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	repo := admin.NewAdminRepo(db)

	for _, username := range []string{uniqueAdminUsername("repo") + "\x01", "\x01\x02", uniqueAdminUsername("repo") + " "} {
		cleanupAdminNamed(t, db, username)
		_, err := repo.CreatePending(t.Context(), username, "hash")
		require.ErrorIs(t, err, admin.ErrInvalidUsername, "%q", username)

		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		_, err = repo.CreatePendingTx(t.Context(), tx, username, "hash")
		require.ErrorIs(t, err, admin.ErrInvalidUsername, "%q", username)
		require.NoError(t, tx.Rollback())
		assertNoAdmin(t, db, username)
	}
}
