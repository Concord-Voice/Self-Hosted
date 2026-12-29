package serviceinvites

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoSecretLogEmissions ensures production files in internal/serviceinvites
// never log invite codes, raw secrets, or digests.
func TestNoSecretLogEmissions(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	forbidden := []string{"invite_code", "service_invite_code", "code_digest", "rawsecret", "owner_digest"}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Clean(name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "Debug", "Info", "Warn", "Error", "Fatal", "Printf", "Println":
				for _, arg := range call.Args {
					lit, ok := arg.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					lower := strings.ToLower(lit.Value)
					for _, word := range forbidden {
						if strings.Contains(lower, word) {
							t.Errorf("%s:%d logs forbidden secret field %q", name, fset.Position(lit.Pos()).Line, word)
						}
					}
				}
			}
			return true
		})
	}
}
