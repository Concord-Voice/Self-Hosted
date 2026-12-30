package rbac

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSharedLockCallers_Allowlist(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		node, parseErr := parser.ParseFile(fset, f, nil, 0)
		require.NoError(t, parseErr)
		ast.Inspect(node, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			ident, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			if ident.Name == "LockServerVisibilityCaptureShared" {
				assert.Equal(t, "authorized_write_tx.go", f, "only authorized_write_tx.go may call LockServerVisibilityCaptureShared")
			}
			if f == "authorized_write_tx.go" && ident.Name == "LockServerVisibilityCapture" {
				t.Errorf("authorized_write_tx.go must never acquire exclusive LockServerVisibilityCapture")
			}
			return true
		})
	}
}
