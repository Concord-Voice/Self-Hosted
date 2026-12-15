package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func capturePhoneMFAControlOutput(t *testing.T, run func() int) (int, string, string) {
	t.Helper()
	oldStdout, oldStderr := os.Stdout, os.Stderr
	stdoutReader, stdoutWriter, err := os.Pipe()
	require.NoError(t, err)
	stderrReader, stderrWriter, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout, os.Stderr = stdoutWriter, stderrWriter
	defer func() { os.Stdout, os.Stderr = oldStdout, oldStderr }()
	code := run()
	require.NoError(t, stdoutWriter.Close())
	require.NoError(t, stderrWriter.Close())
	stdout, err := io.ReadAll(stdoutReader)
	require.NoError(t, err)
	stderr, err := io.ReadAll(stderrReader)
	require.NoError(t, err)
	require.NoError(t, stdoutReader.Close())
	require.NoError(t, stderrReader.Close())
	return code, string(stdout), string(stderr)
}

func TestRunPhoneMFAControlVerbLifecycleUsesInjectedDatabase(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	t.Setenv("DATABASE_URL", "postgres://invalid.invalid/test")

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	code, stdout, stderr := capturePhoneMFAControlOutput(t, func() int {
		return runPhoneMFAControlVerb(ctx, db, []string{"status"})
	})
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "revision=1")
	assert.Contains(t, stdout, "admission_open=true")
	assert.Empty(t, stderr)

	code, stdout, stderr = capturePhoneMFAControlOutput(t, func() int {
		return runPhoneMFAControlVerb(ctx, db, []string{"close"})
	})
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "revision=2")
	assert.Contains(t, stdout, "admission_open=false")
	assert.Empty(t, stderr)

	code, stdout, stderr = capturePhoneMFAControlOutput(t, func() int {
		return runPhoneMFAControlVerb(ctx, db, []string{"reopen", "--revision", "1"})
	})
	assert.Equal(t, 1, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "phone MFA dispatch control refused")
	assert.NotContains(t, stderr, "postgres")

	code, stdout, stderr = capturePhoneMFAControlOutput(t, func() int {
		return runPhoneMFAControlVerb(ctx, db, []string{"reopen", "--revision", "2"})
	})
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "revision=3")
	assert.Contains(t, stdout, "admission_open=true")
	assert.Empty(t, stderr)
}

func TestRunPhoneMFAControlVerbRejectsMalformedArguments(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	for _, args := range [][]string{
		nil,
		{"status", "extra"},
		{"close", "extra"},
		{"reopen"},
		{"reopen", "--revision", "zero"},
		{"reopen", "--revision", "0"},
		{"reopen", "--unexpected", "1"},
	} {
		t.Run(strings.Join(args, "-"), func(t *testing.T) {
			code, stdout, stderr := capturePhoneMFAControlOutput(t, func() int {
				return runPhoneMFAControlVerb(t.Context(), db, args)
			})
			assert.Equal(t, 64, code)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, "usage: control-plane phone-mfa")
		})
	}
}

func TestRunPhoneMFAControlOfflineValidationAndUsage(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("PHONE_MFA_ENABLED", "false")
	for _, tc := range []struct {
		args    []string
		code    int
		message string
	}{
		{nil, 64, "usage:"},
		{[]string{"unknown"}, 64, "usage:"},
		{[]string{"validate"}, 0, "phone MFA disabled"},
		{[]string{"validate", "--require-enabled"}, 1, "phone MFA validation failed"},
		{[]string{"status"}, 1, "database URL is required"},
	} {
		t.Run(strings.Join(tc.args, "-"), func(t *testing.T) {
			code, out, diag := capturePhoneMFAControlOutput(t, func() int { return runPhoneMFAControl(tc.args) })
			require.Equal(t, tc.code, code)
			assert.Contains(t, out+diag, tc.message)
		})
	}
}

func TestRunPhoneMFAControlUnconfirmedStop(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	t.Setenv("DATABASE_URL", testdb.DatabaseURL())
	code, out, diag := capturePhoneMFAControlOutput(t, func() int {
		return runPhoneMFAControl([]string{"close"})
	})
	require.Equal(t, 0, code, diag)
	require.Contains(t, out, "admission_open=false pending=0")

	// Model a closed deployment with an unresolved sender from revision one.
	_, err := db.ExecContext(t.Context(), "INSERT INTO phone_mfa_dispatch_permits(dispatch_id, revision) VALUES (gen_random_uuid(),1)")
	require.NoError(t, err)
	code, out, diag = capturePhoneMFAControlOutput(t, func() int {
		return runPhoneMFAControl([]string{"status"})
	})
	assert.Equal(t, 1, code)
	assert.Empty(t, out)
	assert.Contains(t, diag, "closure unconfirmed")
	assert.Contains(t, diag, "pending=1")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	code, out, diag = capturePhoneMFAControlOutput(t, func() int {
		return runPhoneMFAControlVerb(ctx, db, []string{"close"})
	})
	assert.Equal(t, 1, code)
	assert.Empty(t, out)
	assert.Contains(t, diag, "closure unconfirmed")
	assert.NotContains(t, diag, "pending=")
}
