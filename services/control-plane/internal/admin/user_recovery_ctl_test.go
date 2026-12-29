package admin

import (
	"bytes"
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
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
}
