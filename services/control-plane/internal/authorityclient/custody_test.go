package authorityclient

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const keyReaderImport = "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/credfile"

// cakReaders are the only files that may hand the CAK's credential name to
// credfile.ReadKey: the startup check and the signing tree's CAK package.
var cakReaders = []string{"internal/authorityclient/config.go", "internal/authorityclient/sign/internal/cak/cak.go"}

// TestOnlyTheStartupCheckAndTheSigningTreeReadTheCAK parses every non-test
// Go file of the module, whatever its build constraints, and resolves the
// name passed to each credfile.ReadKey call: a string literal, or a constant
// of the file's package declared by one. A call whose name it cannot resolve,
// or a use of ReadKey other than a call, fails, so the rule cannot be dodged
// through an expression. The name "cak" may reach ReadKey only from
// cakReaders. The walk reads through an os.Root, so it cannot leave the
// module.
func TestOnlyTheStartupCheckAndTheSigningTreeReadTheCAK(t *testing.T) {
	root, err := os.OpenRoot(moduleRoot(t))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, root.Close()) })
	fsys := root.FS()

	fset := token.NewFileSet()
	byDir := map[string][]*ast.File{}
	paths := map[*ast.File]string{}
	err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && p != "." && skippedDir(d.Name()):
			return fs.SkipDir
		case d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go"):
			return nil
		}
		src, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, p, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		byDir[path.Dir(p)] = append(byDir[path.Dir(p)], f)
		paths[f] = p
		return nil
	})
	require.NoError(t, err)

	var calls int
	cakCallers := map[string]bool{}
	for dir, files := range byDir {
		consts := stringConsts(files)
		for _, f := range files {
			name := credfileName(f, dir)
			if name == "" {
				continue
			}
			for _, use := range readKeyUses(f, name) {
				where := fset.Position(use.pos).String()
				if use.call == nil {
					t.Errorf("%s: credfile.ReadKey is used other than in a call", where)
					continue
				}
				calls++
				if len(use.call.Args) != 2 {
					t.Errorf("%s: a ReadKey call without two arguments", where)
					continue
				}
				v, ok := stringValue(use.call.Args[1], consts)
				if !ok {
					t.Errorf("%s: the guard cannot resolve the credential name passed to ReadKey", where)
					continue
				}
				if v == credCAK {
					cakCallers[paths[f]] = true
				}
			}
		}
	}
	// Positive controls: the walk found ReadKey calls, among them both the
	// expected readers of the CAK.
	require.Positive(t, calls, "the walk found no ReadKey call")
	for _, p := range cakReaders {
		assert.True(t, cakCallers[p], "positive control: %s reads the CAK", p)
	}
	for p := range cakCallers {
		assert.Contains(t, cakReaders, p, "%s passes the CAK's credential name to credfile.ReadKey", p)
	}
}

// skippedDir is a directory the go tool never builds from.
func skippedDir(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "vendor" || name == "testdata"
}

// credfileName is the name f calls credfile by: its import name, "" when f
// does not import it, or "." inside credfile itself, where ReadKey is
// unqualified.
func credfileName(f *ast.File, dir string) string {
	if dir == "internal/authority/credfile" {
		return "."
	}
	for _, imp := range f.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err != nil || p != keyReaderImport {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return "credfile"
	}
	return ""
}

// readKeyUse is one reference to credfile.ReadKey, and the call it is the
// callee of, if any.
type readKeyUse struct {
	pos  token.Pos
	call *ast.CallExpr
}

// readKeyUses finds every reference to ReadKey through name: qualified by
// it, or unqualified when name is "." (inside credfile, or a dot import).
func readKeyUses(f *ast.File, name string) []readKeyUse {
	isReadKey := func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.SelectorExpr:
			x, ok := e.X.(*ast.Ident)
			return ok && name != "." && x.Name == name && e.Sel.Name == "ReadKey"
		case *ast.Ident:
			return name == "." && e.Name == "ReadKey"
		}
		return false
	}
	callees := map[ast.Expr]*ast.CallExpr{}
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && isReadKey(c.Fun) {
			callees[c.Fun] = c
		}
		return true
	})
	var uses []readKeyUse
	var visit func(ast.Node) bool
	visit = func(n ast.Node) bool {
		if fd, ok := n.(*ast.FuncDecl); ok {
			// Only a body can use ReadKey; a declaration's own name is not
			// a use.
			if fd.Body != nil {
				ast.Inspect(fd.Body, visit)
			}
			return false
		}
		if e, ok := n.(ast.Expr); ok && isReadKey(e) {
			uses = append(uses, readKeyUse{pos: e.Pos(), call: callees[e]})
			return false
		}
		return true
	}
	ast.Inspect(f, visit)
	return uses
}

// stringConsts is the package-level string constants of files whose value
// is a string literal.
func stringConsts(files []*ast.File) map[string]string {
	consts := map[string]string{}
	for _, f := range files {
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || len(vs.Values) != len(vs.Names) {
					continue
				}
				for i, n := range vs.Names {
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if v, err := strconv.Unquote(lit.Value); err == nil {
							consts[n.Name] = v
						}
					}
				}
			}
		}
	}
	return consts
}

// stringValue resolves e to a string: a literal, or one of consts.
func stringValue(e ast.Expr, consts map[string]string) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(e.Value)
		return v, err == nil
	case *ast.Ident:
		v, ok := consts[e.Name]
		return v, ok
	case *ast.ParenExpr:
		return stringValue(e.X, consts)
	}
	return "", false
}
