package keystatus_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestKeystatusImportsOnlyTheStandardLibrary pins the leaf: internal/users,
// members, auth and oauth import keystatus, so a non-standard import here
// would reach internal/api through all of them.
func TestKeystatusImportsOnlyTheStandardLibrary(t *testing.T) {
	command := exec.Command("go", "list", "-f", "{{join .Imports \" \"}}", "./internal/keystatus")
	command.Dir = "../.."
	output, err := command.Output()
	require.NoError(t, err)

	imports := strings.Fields(string(output))
	require.Contains(t, imports, "database/sql", "positive control: go list must report the package's imports")
	for _, imported := range imports {
		first, _, _ := strings.Cut(imported, "/")
		assert.NotContains(t, first, ".", "keystatus imports a package outside the standard library: %s", imported)
	}
}
