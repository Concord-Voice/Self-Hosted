package members_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func walkInternalNonTestGoFiles(t *testing.T, fn func(relPath string, fset *token.FileSet, file *ast.File)) {
	t.Helper()
	internalRoot := filepath.Clean("..")
	fset := token.NewFileSet()
	err := filepath.WalkDir(internalRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		parsed, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		rel, relErr := filepath.Rel(internalRoot, path)
		if relErr != nil {
			return relErr
		}
		fn(filepath.ToSlash(rel), fset, parsed)
		return nil
	})
	require.NoError(t, err)
}

func TestOnlyKnownMemberInserts(t *testing.T) {
	allowed := map[string]bool{
		"invites/handlers.go": true, // invite join (000213 BEFORE INSERT restores retained sanctions)
		"servers/handlers.go": true, // creator owner row on server creation
	}

	var unexpected []string
	var found []string

	walkInternalNonTestGoFiles(t, func(relPath string, fset *token.FileSet, file *ast.File) {
		if strings.HasPrefix(relPath, "testhelpers/") {
			return
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, err := strconv.Unquote(lit.Value)
			if err != nil || !strings.Contains(val, "INSERT INTO server_members") {
				return true
			}
			pos := fset.Position(lit.Pos())
			loc := relPath + ":" + strconv.Itoa(pos.Line)
			if allowed[relPath] {
				found = append(found, loc)
			} else {
				unexpected = append(unexpected, loc)
			}
			return true
		})
	})

	assert.Empty(t, unexpected, "unexpected INSERT INTO server_members outside invites/handlers.go and servers/handlers.go")
	assert.Len(t, found, 2, "expected exactly 2 production INSERT INTO server_members sites, got: %v", found)
}
