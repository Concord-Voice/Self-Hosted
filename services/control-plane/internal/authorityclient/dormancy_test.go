package authorityclient

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const moduleInternal = "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/"

// TestNothingInTheServerDependsOnTheClient pins that the client ships
// dormant: neither the server binary nor the API layer reaches any
// authorityclient package, directly or through another import. go list runs
// from the module root, which `go env GOMOD` names.
func TestNothingInTheServerDependsOnTheClient(t *testing.T) {
	gomod, err := exec.CommandContext(t.Context(), "go", "env", "GOMOD").Output()
	require.NoError(t, err)
	root := filepath.Dir(strings.TrimSpace(string(gomod)))
	require.True(t, filepath.IsAbs(root), "go env GOMOD named no module")

	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "./cmd/server", "./internal/api/...")
	cmd.Dir = root
	out, err := cmd.Output()
	require.NoError(t, err, "go list must run for the dormancy guard to mean anything")
	deps := strings.Fields(string(out))
	// Positive controls: the list holds both roots, so an empty or
	// misdirected run cannot pass.
	require.True(t, slices.Contains(deps, "github.com/Concord-Voice/Self-Hosted/services/control-plane/cmd/server"))
	require.True(t, slices.Contains(deps, moduleInternal+"api"))
	for _, dep := range deps {
		require.False(t, strings.HasPrefix(dep, moduleInternal+"authorityclient"), "the server depends on %s", dep)
	}
}
