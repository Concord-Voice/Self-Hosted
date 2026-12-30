package admin

import (
	"bytes"
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunIssueUserRecoveryCLI_Guards(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := runIssueUserRecoveryCLI(context.Background(), adminCtlDeps{
		instanceType: config.InstanceTypeSaaS,
		stdout:       &stdout,
		stderr:       &stderr,
	}, []string{"--username", "alice"})
	require.ErrorContains(t, err, "only available on self-hosted")

	err = runIssueUserRecoveryCLI(context.Background(), adminCtlDeps{
		instanceType: config.InstanceTypeSelfHosted,
		stdout:       &stdout,
		stderr:       &stderr,
	}, []string{"--username", "alice"})
	require.ErrorContains(t, err, "database is required")

	// Non-nil DB stub exercises flag parsing and argument validation before any query.
	deps := adminCtlDeps{
		db:           new(sql.DB),
		instanceType: config.InstanceTypeSelfHosted,
		stdout:       &stdout,
		stderr:       &stderr,
	}
	err = runIssueUserRecoveryCLI(context.Background(), deps, []string{"--unknown-flag"})
	require.Error(t, err)

	err = runIssueUserRecoveryCLI(context.Background(), deps, []string{"--username", "alice", "extra"})
	require.ErrorContains(t, err, "unexpected positional arguments")

	err = runIssueUserRecoveryCLI(context.Background(), deps, []string{})
	require.ErrorContains(t, err, "--username is required")
}

func TestRunAdminCtl_IssueUserRecoveryDispatch(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runAdminCtl(context.Background(), adminCtlDeps{
		instanceType: config.InstanceTypeSaaS,
		stdout:       &stdout,
		stderr:       &stderr,
	}, []string{verbIssueUserRecovery, "--username", "alice"})
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "admin issue-user-recovery failed")
}
