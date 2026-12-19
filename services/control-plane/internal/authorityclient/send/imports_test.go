package send

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSendCannotSign pins that nothing under authorityclient/sign is in this
// package's closure: a retry can resend stored bytes, never sign new ones.
// go list reports the whole non-test closure, so an indirect import fails
// here too.
func TestSendCannotSign(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	require.NoError(t, err, "go list must run for the import guard to mean anything")
	deps := strings.Fields(string(out))
	// Positive control: the closure was read, and it holds the pinned-TLS
	// package this one is built on.
	require.True(t, slices.Contains(deps, "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"),
		"the closure does not hold tlspin: go list read the wrong package")
	for _, dep := range deps {
		require.NotContains(t, dep, "/authorityclient/sign", "send must not depend on %s", dep)
	}
}
