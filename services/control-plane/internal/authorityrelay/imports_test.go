package authorityrelay

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A database that is down or hostile cannot stop a cancel, because the relay
// reaches none.
func TestTheRelayReachesNoDatabase(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	require.NoError(t, err, "go list must run for the import guard to mean anything")
	deps := strings.Fields(string(out))
	for _, dep := range []string{"github.com/redis/go-redis/v9",
		"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/relaysign"} {
		require.Contains(t, deps, dep, "positive control")
	}
	for _, dep := range []string{"database/sql", "github.com/lib/pq"} {
		assert.NotContains(t, deps, dep)
	}
}
