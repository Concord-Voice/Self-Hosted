package main

import (
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestServePathRefusesInvalidAuthorityConfigBeforeOpeningDatabase drives the
// serve path with the account authority client switched on but incomplete.
// DATABASE_URL names a socket directory that does not exist, so a serve path
// that loaded the client after database.New would return the connection error
// instead; the control case proves the fixture reaches the database when the
// client is off.
func TestServePathRefusesInvalidAuthorityConfigBeforeOpeningDatabase(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("DATABASE_URL", "postgres:///concord?host=/nonexistent-concord-test-socket&sslmode=disable")
	t.Setenv("MIGRATIONS_MODE", "")
	for _, name := range []string{
		"ACCOUNT_AUTHORITY_TRUST_PATH", "ACCOUNT_AUTHORITY_ANCHORS_PATH", "ACCOUNT_AUTHORITY_CREDENTIALS_DIR",
	} {
		t.Setenv(name, "")
	}

	t.Run("an incomplete configuration stops before the database", func(t *testing.T) {
		t.Setenv("ACCOUNT_AUTHORITY_URLS", "https://authority.invalid")
		// Mutation: load the client after database.New, or ignore its error.
		err := runControlPlane()
		require.ErrorContains(t, err, "configure account authority client: ")
		require.NotContains(t, err.Error(), "connect to database")
	})

	t.Run("an empty URL list counts as set and also stops", func(t *testing.T) {
		t.Setenv("ACCOUNT_AUTHORITY_URLS", "")
		require.ErrorContains(t, runControlPlane(), "configure account authority client: ACCOUNT_AUTHORITY_URLS")
	})

	t.Run("control: with the client unset the database is reached", func(t *testing.T) {
		t.Setenv("ACCOUNT_AUTHORITY_URLS", "restored after the test")
		require.NoError(t, os.Unsetenv("ACCOUNT_AUTHORITY_URLS"))
		require.ErrorContains(t, runControlPlane(), "connect to database:")
	})
}
