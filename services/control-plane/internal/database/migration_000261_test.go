package database_test

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000261 (#615): consent evidence columns on phone_mfa_consent_events.
// Every round trip and refusal runs in a transaction that is rolled back.

const m261Table = "phone_mfa_consent_events"

func m261SQL(t *testing.T, direction string) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Clean("../../migrations/000261_phone_consent_evidence." + direction + ".sql"))
	require.NoError(t, err)
	return string(contents)
}

// m261Insert writes one consent event with one extra column list and its values.
func m261Insert(q migrationExecer, action, columns, values string) error {
	statement := `INSERT INTO phone_mfa_consent_events
		(consent_id, destination_digest, action, route, consent_version, terms_url, privacy_url`
	tail := `) VALUES ($1, $2, $3, 'text', 'v1', 'https://terms.test', 'https://privacy.test'`
	if columns != "" {
		statement, tail = statement+", "+columns, tail+", "+values
	}
	_, err := q.Exec(statement+tail+")", uuid.New(), strings.Repeat("a", 64), action)
	return err
}

func TestMigration000261_RoundTripAndChecks(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	comments := func() (out string) {
		require.NoError(t, tx.QueryRow(`SELECT string_agg(description, E'\n' ORDER BY classoid, objsubid)
			FROM pg_description WHERE objoid IN ('phone_mfa_consent_events'::regclass,
				'phone_mfa_stamp_termination_retention()'::regprocedure)`).Scan(&out))
		return out
	}
	applied, appliedComments := migrationSchemaSnapshot(t, tx, m261Table), comments()
	for _, application := range []string{"desktop", "ios", "android", "web"} {
		require.NoError(t, m261Insert(tx, "grant", "client_application, client_version", "'"+application+"', repeat('1', 32)"))
	}
	_, err = tx.Exec("DELETE FROM phone_mfa_consent_events")
	require.NoError(t, err)
	// A record from before this change has no evidence and does not block the down.
	require.NoError(t, m261Insert(tx, "grant", "", ""))
	_, err = tx.Exec(m261SQL(t, "down"))
	require.NoError(t, err)
	assert.NotEqual(t, applied, migrationSchemaSnapshot(t, tx, m261Table))
	assert.Contains(t, comments(), "Consent and withdrawal receipts without OTPs or plaintext phone numbers.")
	assert.Contains(t, comments(), "Keyed destination digest; routable number is intentionally absent.")
	assert.Contains(t, comments(), "Operator-configured retention deadline for this pseudonymous receipt.")
	_, err = tx.Exec(m261SQL(t, "up"))
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, m261Table))
	assert.Equal(t, appliedComments, comments())

	for name, tc := range map[string]struct{ action, columns, values, constraint string }{
		"partial sealed number":    {"grant", "phone_ciphertext", `'\x01'`, "phone_mfa_consent_events_phone_check"},
		"number on a withdrawal":   {"withdraw", "phone_ciphertext, phone_nonce, encryption_key_version", `'\x01', '\x01', 1`, "phone_mfa_consent_events_phone_check"},
		"key version zero":         {"grant", "phone_ciphertext, phone_nonce, encryption_key_version", `'\x01', '\x01', 0`, "phone_mfa_consent_events_phone_check"},
		"unknown application":      {"grant", "client_application", `'toaster'`, "phone_mfa_consent_events_application_check"},
		"version too long":         {"grant", "client_version", `repeat('1', 33)`, "phone_mfa_consent_events_version_check"},
		"grant that names a grant": {"grant", "grant_consent_id", `gen_random_uuid()`, "phone_mfa_consent_events_grant_check"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tx.Exec("SAVEPOINT refused")
			require.NoError(t, err)
			migrationRequirePQError(t, m261Insert(tx, tc.action, tc.columns, tc.values), "23514", tc.constraint)
			_, err = tx.Exec("ROLLBACK TO SAVEPOINT refused")
			require.NoError(t, err)
		})
	}
}

func TestMigration000261_DownRefusesWhileEvidenceExists(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	const message = "cannot roll back phone consent evidence while a record holds it"

	for name, tc := range map[string]struct{ action, columns, values string }{
		"sealed number": {"grant", "phone_ciphertext, phone_nonce, encryption_key_version", `'\x01', '\x01', 1`},
		"address":       {"grant", "ip_address", `'192.0.2.1'`},
		"application":   {"grant", "client_application", `'web'`},
		"version":       {"grant", "client_version", `'1.2.3'`},
		"grant link":    {"withdraw", "grant_consent_id", `gen_random_uuid()`},
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			require.NoError(t, m261Insert(tx, tc.action, tc.columns, tc.values))
			_, err = tx.Exec(m261SQL(t, "down"))
			migrationRequirePQError(t, err, "23001", "")
			assert.Contains(t, err.Error(), message)
		})
	}

	t.Run("checks only after it holds the lock", func(t *testing.T) {
		migrationRequireGuardRunsUnderLock(t, db, m261SQL(t, "down"), m261Table, message,
			func(tx *sql.Tx) error { return m261Insert(tx, "grant", "client_version", `'1.2.3'`) })
	})
}
