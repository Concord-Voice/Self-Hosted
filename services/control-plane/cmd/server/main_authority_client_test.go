package main

import (
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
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
	// Every client variable starts unset; t.Setenv restores each afterwards.
	for _, name := range []string{
		"ACCOUNT_AUTHORITY_URLS", "ACCOUNT_AUTHORITY_TRUST_PATH", "ACCOUNT_AUTHORITY_ANCHORS_PATH", "ACCOUNT_AUTHORITY_CREDENTIALS_DIR",
	} {
		t.Setenv(name, "restored after the test")
		require.NoError(t, os.Unsetenv(name))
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

	t.Run("another variable without the URL list also stops", func(t *testing.T) {
		t.Setenv("ACCOUNT_AUTHORITY_TRUST_PATH", "/etc/concord/authority/trust")
		require.ErrorContains(t, runControlPlane(),
			"configure account authority client: ACCOUNT_AUTHORITY_TRUST_PATH is set but ACCOUNT_AUTHORITY_URLS is not")
	})

	t.Run("control: with the client unset the database is reached", func(t *testing.T) {
		require.ErrorContains(t, runControlPlane(), "connect to database:")
	})
}

// TestAuthorityClientRunsOnTheCleanupContextAndIsJoined reads main.go: the
// worker must start on the cleanup context with the server's emitter, and both
// exits must cancel that context before they wait, or shutdown hangs and a
// refusal recorded just before it can reach a closed writer.
func TestAuthorityClientRunsOnTheCleanupContextAndIsJoined(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	require.NoError(t, err)
	source := string(raw)

	// Mutation: start it on context.Background() or with Discard, or without
	// the enrollment factory.
	const start = "waitAuthorityClient, err := startup.Start(cleanupCtx, authorityConfig, db, securityEvents, log.Logger, bindAuthorityRoutes(authorityEnroller, authorityRelay, db, redisClient))"
	require.Equal(t, 1, strings.Count(source, start), "the client starts once, on the cleanup context, with the server's emitter")
	require.Equal(t, 1, strings.Count(source, "startup.Start("), "and nowhere else")
	startAt := strings.Index(source, start)
	// Start binds the routes, so it runs before the listener serves one.
	require.Less(t, startAt, strings.Index(source, "srv.ListenAndServe()"), "the routes bind before the listener starts")

	body := func(head string) string {
		t.Helper()
		at := strings.Index(source[startAt:], head)
		require.GreaterOrEqual(t, at, 0, "missing %q after the start", head)
		at += startAt
		end := strings.Index(source[at:], "\n\t}")
		require.Greater(t, end, 0)
		return source[at : at+end]
	}
	// The deferred exit: cancel, then wait. Mutation: wait first, and an exit
	// that skips the shutdown stage blocks for good.
	deferred := body("defer func() {\n\t\tcleanupCancel()")
	cancelAt := strings.Index(deferred, "cleanupCancel()")
	waitAt := strings.Index(deferred, "waitAuthorityClient()")
	require.GreaterOrEqual(t, cancelAt, 0)
	require.Greater(t, waitAt, cancelAt, "the deferred exit cancels before it waits")

	// The shutdown stage joins it with the other background workers.
	// Mutation: drop it from waitBackgroundWorkers.
	require.Contains(t, body("waitBackgroundWorkers := func() {"), "waitAuthorityClient()")
}

// TestRouterGetsTheDeferredRoutes reads main.go: the router's enroller and
// relay must be the ones Start's factory binds. A router handed nil still
// answers 404 before the bind, so the tests of the deferred types cannot see
// it.
func TestRouterGetsTheDeferredRoutes(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	require.NoError(t, err)
	source := string(raw)

	// Mutation: pass the router nil, or a second deferred enroller.
	assert.Len(t, regexp.MustCompile(`\bAuthorityEnroller:\s+authorityEnroller,`).FindAllString(source, -1), 1)
	assert.Equal(t, 1, strings.Count(source, "authorityEnroller := &deferredAuthorityEnroller{}"))
	assert.Len(t, regexp.MustCompile(`\bAuthorityRelay:\s+authorityRelay,`).FindAllString(source, -1), 1)
	assert.Equal(t, 1, strings.Count(source, "authorityRelay := &deferredAuthorityRelay{}"))
	// Sign-up writes the registration marker only while the client is set.
	assert.Len(t, regexp.MustCompile(`\bAuthorityConfigured:\s+authorityConfig != nil,`).FindAllString(source, -1), 1)
}
