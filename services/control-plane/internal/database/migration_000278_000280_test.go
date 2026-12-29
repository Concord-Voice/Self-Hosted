package database_test

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func migrationGlobRead(t *testing.T, pattern string) string {
	t.Helper()
	matches, err := filepath.Glob(pattern)
	require.NoError(t, err)
	require.Len(t, matches, 1, "expected exactly 1 migration file matching %s", pattern)
	return migrationReadFile(t, matches[0])
}

func TestMigration000278_000280_CleanupConstraintsAndRoundTrip(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	up278 := migrationGlobRead(t, "../../migrations/000278_*.up.sql")
	down278 := migrationGlobRead(t, "../../migrations/000278_*.down.sql")
	up279 := migrationGlobRead(t, "../../migrations/000279_*.up.sql")
	down279 := migrationGlobRead(t, "../../migrations/000279_*.down.sql")
	up280 := migrationGlobRead(t, "../../migrations/000280_*.up.sql")
	down280 := migrationGlobRead(t, "../../migrations/000280_*.down.sql")

	restoreHead := func() {
		_, _ = db.Exec(up278)
		_, _ = db.Exec(up279)
		_, _ = db.Exec(up280)
	}
	defer restoreHead()

	// Step down to pre-000278 so violating legacy rows can be seeded.
	for _, stmt := range []string{down280, down279, down278} {
		_, err := db.Exec(stmt)
		require.NoError(t, err)
	}

	ownerID := uuid.New()
	_, err := db.Exec(
		`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig278u', 'mig278u@example.com', 'h')`,
		ownerID,
	)
	require.NoError(t, err)

	codeNullCap := uuid.New()
	codeSingleFive := uuid.New()
	codeZeroCap := uuid.New()

	_, err = db.Exec(`
		INSERT INTO redemption_codes (id, code_hash, grant_kind, grant_params, single_use, max_redemptions, expires_at)
		VALUES
			($1, 'mig278-null-cap', 'feature:custom_themes', '{}'::jsonb, TRUE, NULL, NULL),
			($2, 'mig278-single-five', 'feature:custom_themes', '{}'::jsonb, TRUE, 5, NOW() + INTERVAL '7 days'),
			($3, 'mig278-zero-cap', 'feature:custom_themes', '{}'::jsonb, FALSE, 0, NOW() + INTERVAL '7 days')
	`, codeNullCap, codeSingleFive, codeZeroCap)
	require.NoError(t, err)

	srvControl := uuid.New()
	srvAllControl := uuid.New()
	srvPadded := uuid.New()
	srvUnicode := uuid.New()

	_, err = db.Exec(`
		INSERT INTO servers (id, name, owner_id)
		VALUES
			($1, E'Bad\r\nName', $5),
			($2, E'\r\n\t', $5),
			($3, '  padded  ', $5),
			($4, E'\u00a0Caf\u00e9\r\nRoom\u00a0', $5)
	`, srvControl, srvAllControl, srvPadded, srvUnicode, ownerID)
	require.NoError(t, err)

	_, err = db.Exec(`
		INSERT INTO server_directory_listings (
			server_id, is_listed, description, primary_language, tags, keywords,
			is_adults_only, is_nsfw, auto_nsfw, search_document, listed_at, updated_at
		) VALUES
			($1, TRUE, 'dir desc', 'en', '{}', '{}',
			 FALSE, FALSE, FALSE, to_tsvector('simple', 'stale_old_token'), NOW(), NOW()),
			($2, TRUE, 'dir desc', 'en', '{}', '{}',
			 FALSE, FALSE, FALSE, to_tsvector('simple', 'stale_unicode_token'), NOW(), NOW())
	`, srvControl, srvUnicode)
	require.NoError(t, err)

	// Apply 000278 -> 000279 -> 000280.
	for _, stmt := range []string{up278, up279, up280} {
		_, err = db.Exec(stmt)
		require.NoError(t, err)
	}

	// Verify redemption_codes cleanup.
	var singleUse bool
	var maxRedeems sql.NullInt64
	var revokedAt sql.NullTime

	require.NoError(t, db.QueryRow(
		`SELECT single_use, max_redemptions, revoked_at FROM redemption_codes WHERE id = $1`, codeNullCap,
	).Scan(&singleUse, &maxRedeems, &revokedAt))
	assert.True(t, singleUse)
	assert.True(t, maxRedeems.Valid)
	assert.Equal(t, int64(1), maxRedeems.Int64)
	assert.False(t, revokedAt.Valid)

	require.NoError(t, db.QueryRow(
		`SELECT single_use, max_redemptions, revoked_at FROM redemption_codes WHERE id = $1`, codeSingleFive,
	).Scan(&singleUse, &maxRedeems, &revokedAt))
	assert.True(t, !singleUse || (maxRedeems.Valid && maxRedeems.Int64 == 1),
		"cleaned row must satisfy single_use => max_redemptions = 1")
	assert.True(t, !maxRedeems.Valid || maxRedeems.Int64 >= 1)

	require.NoError(t, db.QueryRow(
		`SELECT single_use, max_redemptions, revoked_at FROM redemption_codes WHERE id = $1`, codeZeroCap,
	).Scan(&singleUse, &maxRedeems, &revokedAt))
	assert.True(t, revokedAt.Valid, "0-cap code must be revoked")
	assert.True(t, !maxRedeems.Valid || maxRedeems.Int64 >= 1, "cleaned 0-cap row must satisfy CHECK")

	// Verify servers cleanup and directory search_document refresh.
	assertCleanServerName := func(id uuid.UUID) string {
		var name string
		require.NoError(t, db.QueryRow(`SELECT name FROM servers WHERE id = $1`, id).Scan(&name))
		assert.Equal(t, strings.TrimSpace(name), name, "server name must be trimmed")
		rc := utf8.RuneCountInString(name)
		assert.GreaterOrEqual(t, rc, 3)
		assert.LessOrEqual(t, rc, 100)
		for _, r := range name {
			assert.False(t, unicode.IsControl(r) || r == '\u2028' || r == '\u2029',
				"cleaned server name %q must have no control characters", name)
		}
		return name
	}

	cleanedControlName := assertCleanServerName(srvControl)
	assert.NotContains(t, cleanedControlName, "\r")
	assert.NotContains(t, cleanedControlName, "\n")
	assertCleanServerName(srvAllControl)
	assert.Equal(t, "padded", assertCleanServerName(srvPadded))
	assert.Equal(t, "Café Room", assertCleanServerName(srvUnicode))

	var matchesNew, matchesStale bool
	require.NoError(t, db.QueryRow(`
		SELECT search_document @@ plainto_tsquery('simple', $2),
		       search_document @@ plainto_tsquery('simple', 'stale_old_token')
		FROM server_directory_listings
		WHERE server_id = $1
	`, srvControl, cleanedControlName).Scan(&matchesNew, &matchesStale))
	assert.True(t, matchesNew, "search_document must reflect cleaned server name")
	assert.False(t, matchesStale, "stale search_document must be replaced")

	var matchesFolded, matchesUnicodeStale bool
	require.NoError(t, db.QueryRow(`
		SELECT search_document @@ to_tsquery('simple', 'cafe:* & room:*'),
		       search_document @@ plainto_tsquery('simple', 'stale_unicode_token')
		FROM server_directory_listings
		WHERE server_id = $1
	`, srvUnicode).Scan(&matchesFolded, &matchesUnicodeStale))
	assert.True(t, matchesFolded, "search_document must NFKD-fold diacritics for directory queries")
	assert.False(t, matchesUnicodeStale, "stale unicode search_document must be replaced")

	// Verify CHECK constraints fail with SQLSTATE 23514 on direct violating inserts.
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	assertPQError := func(spName, code, query string, args ...any) {
		t.Helper()
		_, spErr := tx.Exec("SAVEPOINT " + spName)
		require.NoError(t, spErr)
		_, execErr := tx.Exec(query, args...)
		migrationRequirePQError(t, execErr, code, "")
		_, spErr = tx.Exec("ROLLBACK TO SAVEPOINT " + spName)
		require.NoError(t, spErr)
		_, spErr = tx.Exec("RELEASE SAVEPOINT " + spName)
		require.NoError(t, spErr)
	}
	assertCheck23514 := func(spName, query string, args ...any) {
		t.Helper()
		assertPQError(spName, "23514", query, args...)
	}

	assertCheck23514("rc_single_null", `
		INSERT INTO redemption_codes (code_hash, grant_kind, grant_params, single_use, max_redemptions)
		VALUES ('chk-rc-1', 'feature:custom_themes', '{}'::jsonb, TRUE, NULL)
	`)
	assertCheck23514("rc_single_five", `
		INSERT INTO redemption_codes (code_hash, grant_kind, grant_params, single_use, max_redemptions, expires_at)
		VALUES ('chk-rc-2', 'feature:custom_themes', '{}'::jsonb, TRUE, 5, NOW() + INTERVAL '1 day')
	`)
	assertCheck23514("rc_zero_cap", `
		INSERT INTO redemption_codes (code_hash, grant_kind, grant_params, single_use, max_redemptions, expires_at)
		VALUES ('chk-rc-3', 'feature:custom_themes', '{}'::jsonb, FALSE, 0, NOW() + INTERVAL '1 day')
	`)
	assertCheck23514("rc_neg_cap", `
		INSERT INTO redemption_codes (code_hash, grant_kind, grant_params, single_use, max_redemptions, expires_at)
		VALUES ('chk-rc-4', 'feature:custom_themes', '{}'::jsonb, FALSE, -1, NOW() + INTERVAL '1 day')
	`)

	assertCheck23514("srv_cr", `INSERT INTO servers (id, name, owner_id) VALUES ($1, E'Bad\rName', $2)`, uuid.New(), ownerID)
	assertCheck23514("srv_lf", `INSERT INTO servers (id, name, owner_id) VALUES ($1, E'Bad\nName', $2)`, uuid.New(), ownerID)
	assertCheck23514("srv_tab", `INSERT INTO servers (id, name, owner_id) VALUES ($1, E'Bad\tName', $2)`, uuid.New(), ownerID)
	assertCheck23514("srv_pad", `INSERT INTO servers (id, name, owner_id) VALUES ($1, '  padded  ', $2)`, uuid.New(), ownerID)
	assertCheck23514("srv_nbsp", `INSERT INTO servers (id, name, owner_id) VALUES ($1, $2, $3)`, uuid.New(), "\u00a0padded\u00a0", ownerID)
	assertCheck23514("srv_lsep", `INSERT INTO servers (id, name, owner_id) VALUES ($1, $2, $3)`, uuid.New(), "Bad\u2028Name", ownerID)
	assertCheck23514("srv_psep", `INSERT INTO servers (id, name, owner_id) VALUES ($1, $2, $3)`, uuid.New(), "Bad\u2029Name", ownerID)
	assertCheck23514("srv_short", `INSERT INTO servers (id, name, owner_id) VALUES ($1, 'ab', $2)`, uuid.New(), ownerID)
	assertPQError("srv_long", "22001", `INSERT INTO servers (id, name, owner_id) VALUES ($1, $2, $3)`, uuid.New(), strings.Repeat("a", 101), ownerID)

	require.NoError(t, tx.Rollback())

	// Clean up seeded rows and verify down migrations 000280 -> 000279 -> 000278 cleanly.
	_, err = db.Exec(`DELETE FROM server_directory_listings WHERE server_id IN ($1, $2)`, srvControl, srvUnicode)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM servers WHERE id IN ($1, $2, $3, $4)`, srvControl, srvAllControl, srvPadded, srvUnicode)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM redemption_codes WHERE id IN ($1, $2, $3)`, codeNullCap, codeSingleFive, codeZeroCap)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM users WHERE id = $1`, ownerID)
	require.NoError(t, err)

	for _, stmt := range []string{down280, down279, down278} {
		_, err = db.Exec(stmt)
		require.NoError(t, err)
	}
	for _, stmt := range []string{up278, up279, up280} {
		_, err = db.Exec(stmt)
		require.NoError(t, err)
	}
}
