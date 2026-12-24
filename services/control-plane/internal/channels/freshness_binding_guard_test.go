package channels_test

// The distribution freshness check (recipientKeyFresh,
// currentPublicKeyVersionsTx) never reads the account key binding (spec
// decision 22, § 6). The distribution transaction locks public_keys FOR SHARE
// and holds no users lock, so a binding read there would add a lock edge the
// lock order does not allow, and a status filter would drop a recipient.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFreshnessCheckNeverNamesTheBinding(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)

	read := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) //nolint:gosec // G304: the package's own source files, from filepath.Glob
		require.NoError(t, err)
		read++
		assert.NotContains(t, string(src), "account_key_bindings",
			"%s names the key binding; the distribution path must never read it", name)
	}
	require.Positive(t, read, "the scan read no source file")

	// Positive control: the scan reads the file that holds the freshness check.
	handlers, err := os.ReadFile("handlers.go")
	require.NoError(t, err)
	assert.Contains(t, string(handlers), "func recipientKeyFresh(")
	assert.Contains(t, string(handlers), "func currentPublicKeyVersionsTx(")
}
