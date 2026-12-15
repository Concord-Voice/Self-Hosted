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
