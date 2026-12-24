package rbac

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeleteCategoryOverride_OpenAPIDeclaresTemporaryGrant409 pins the 409
// that deleteCategoryOverrideWithCapture returns when a synced child holds a
// temporary move grant for the row's target. The 403 text points at it, so
// the spec must declare it. The module carries no YAML parser as a direct
// dependency, so the test reads the spec by its two-space indentation, as the
// stepup contract tests do.
func TestDeleteCategoryOverride_OpenAPIDeclaresTemporaryGrant409(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "docs", "api", "openapi.yaml")
	contents, err := os.ReadFile(path) // #nosec G304 -- path is fixed relative to the package directory.
	require.NoError(t, err)
	lines := strings.Split(string(contents), "\n")

	conflict := openAPIBlock(t, lines,
		"  /categories/{id}/overrides/{override_id}:",
		"    delete:",
		"      responses:",
		"        '409':",
	)
	trimmed := make([]string, 0, len(conflict))
	for _, line := range conflict {
		trimmed = append(trimmed, strings.TrimSpace(line))
	}
	assert.Contains(t, strings.Join(trimmed, " "), errMsgTemporaryOverrideManaged)
}

// openAPIBlock returns the lines nested under the first line equal to each
// header in turn: the lines after it, up to the next non-blank line indented
// no deeper than the header.
func openAPIBlock(t *testing.T, lines []string, headers ...string) []string {
	t.Helper()
	for _, header := range headers {
		indent := len(header) - len(strings.TrimLeft(header, " "))
		start := slices.Index(lines, header)
		require.NotEqualf(t, -1, start, "openapi.yaml: %q not found", header)
		end := start + 1
		for end < len(lines) {
			line := lines[end]
			if strings.TrimSpace(line) != "" && len(line)-len(strings.TrimLeft(line, " ")) <= indent {
				break
			}
			end++
		}
		lines = lines[start+1 : end]
	}
	return lines
}
