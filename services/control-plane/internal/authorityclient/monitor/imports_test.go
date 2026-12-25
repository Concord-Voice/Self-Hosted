package monitor

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const client = "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"

// goList is the output of go list, a line a package, run in this directory.
func goList(t *testing.T, args ...string) []string {
	t.Helper()
	// #nosec G204 -- the go tool with list arguments fixed in this file
	out, err := exec.CommandContext(t.Context(), "go", append([]string{"list"}, args...)...).Output()
	require.NoError(t, err, "go list must run for the import guard to mean anything")
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

// The monitor has no database, signs nothing and sends nothing that is stored.
func TestMonitorReachesNoDatabaseNoSignerAndNoOutbox(t *testing.T) {
	deps := goList(t, "-deps", ".")
	require.Contains(t, deps, client+"/send", "positive control: the closure was read")
	for _, dep := range deps {
		assert.NotEqual(t, "database/sql", dep)
		assert.False(t, strings.HasPrefix(dep, client+"/sign"), dep)
		assert.NotEqual(t, client+"/outbox", dep)
	}
}

// Only startup imports the monitor, tests included.
func TestOnlyStartupImportsTheMonitor(t *testing.T) {
	var importers []string
	for _, line := range goList(t, "-test", "-f", `{{.ImportPath}}|{{join .Imports " "}}`, client+"/../../...") {
		path, imports, ok := strings.Cut(line, "|")
		require.True(t, ok, "unexpected go list line %q", line)
		if slices.ContainsFunc(strings.Fields(imports), func(i string) bool { return i == client+"/monitor" }) {
			pkg, _, _ := strings.Cut(path, " ") // a test variant prints as "pkg [pkg.test]"
			importers = append(importers, strings.TrimSuffix(pkg, ".test"))
		}
	}
	slices.Sort(importers)
	assert.Equal(t, []string{client + "/monitor", client + "/startup"}, slices.Compact(importers))
}
