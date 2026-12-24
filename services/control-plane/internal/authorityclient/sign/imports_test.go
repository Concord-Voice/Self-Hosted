// Package sign_test pins the signing tree's place in the import graph and
// its exported surface. The tree has five entry points; each lives in its
// own package with its own importer allowlist, the CAK package is reachable
// only from inside the tree, and the relay's entry point uses no database.
package sign_test

import (
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	modulePath     = "github.com/Concord-Voice/Self-Hosted/services/control-plane"
	moduleInternal = modulePath + "/internal/"
	signTree       = moduleInternal + "authorityclient/sign/"
	cakPkg         = signTree + "internal/cak"
	txsignPkg      = signTree + "txsign"
	relaysignPkg   = signTree + "relaysign"
)

// entryPoints are the only exported functions an entry package may declare.
var entryPoints = []string{"TxSign", "RelayCancelSign", "ErasureRemintSign", "OperatorTxSign", "RelayRecoverSign"}

// importerAllowlist names, per entry package, the packages outside the tree
// that may import it. Each later step adds its own importers.
var importerAllowlist = map[string][]string{
	txsignPkg:    {moduleInternal + "authorityclient/enroll"},
	relaysignPkg: {moduleInternal + "authorityrelay"},
}

// internalFuncs is the exported functions of the tree's internal packages,
// which only the tree can import. A new one is a deliberate change here.
var internalFuncs = map[string][]string{
	"internal/authz": {"Constant", "Sign"},
	"internal/cak":   {"ForConfig", "New"},
}

// moduleRoot is the module's root directory, which `go env GOMOD` names.
func moduleRoot(t *testing.T) string {
	t.Helper()
	gomod, err := exec.CommandContext(t.Context(), "go", "env", "GOMOD").Output()
	require.NoError(t, err)
	root := filepath.Dir(strings.TrimSpace(string(gomod)))
	require.True(t, filepath.IsAbs(root), "go env GOMOD named no module")
	return root
}

// goList runs go list from the module root, with env added to the
// environment.
func goList(t *testing.T, env []string, args ...string) []byte {
	t.Helper()
	// #nosec G204 -- the go tool with list arguments fixed in this file
	cmd := exec.CommandContext(t.Context(), "go", append([]string{"list"}, args...)...)
	cmd.Dir = moduleRoot(t)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	require.NoError(t, err, "go list must run for the import guard to mean anything")
	return out
}

// skippedDir is a directory the go tool never builds from.
func skippedDir(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "vendor" || name == "testdata"
}

// importers maps each module package, by import path, to every package its
// .go files import, test files included. The files are parsed, not built,
// so every file is read whatever its build constraints: go list reads only
// the files that build for this platform and tag set, and would miss an
// import in an integration test or a linux-only file.
func importers(t *testing.T) map[string][]string {
	t.Helper()
	root := moduleRoot(t)
	m := map[string][]string{}
	fset := token.NewFileSet()
	excluded := 0 // files the host's default build would not compile
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path != root && skippedDir(d.Name()):
			return fs.SkipDir
		case d.IsDir() || !strings.HasSuffix(d.Name(), ".go"):
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly|parser.ParseComments)
		if err != nil {
			return err
		}
		if !buildsOnHost(f) {
			excluded++
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		pkg := modulePath
		if rel != "." {
			pkg += "/" + filepath.ToSlash(rel)
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			m[pkg] = append(m[pkg], p)
		}
		return nil
	})
	require.NoError(t, err)
	require.Contains(t, m, txsignPkg, "the package map holds the tree: the walk read the wrong module")
	require.Positive(t, excluded, "positive control: the walk read files the host's default build excludes")
	return m
}

// buildsOnHost reports whether f's //go:build line, if any, holds for the
// host's default build: its GOOS and GOARCH, gc, unix where Go counts the
// host as one, and no custom tag.
func buildsOnHost(f *ast.File) bool {
	for _, g := range f.Comments {
		if g.Pos() > f.Package {
			break
		}
		for _, c := range g.List {
			if !constraint.IsGoBuild(c.Text) {
				continue
			}
			x, err := constraint.Parse(c.Text)
			if err != nil {
				return false
			}
			return x.Eval(func(tag string) bool {
				switch tag {
				case runtime.GOOS, runtime.GOARCH, "gc":
					return true
				case "unix":
					return !slices.Contains([]string{"windows", "plan9", "js", "wasip1"}, runtime.GOOS)
				}
				return false
			})
		}
	}
	return true
}

// TestRelaySignUsesNoDatabase pins that neither database/sql nor lib/pq is
// in relaysign's closure. go list reports the whole non-test closure, so an
// indirect import fails here too. It runs for the host and again for linux
// with the integration tag, so a file built only there cannot add either.
// database/sql/driver, which the uuid package's Value method needs, opens no
// connection and is not refused.
func TestRelaySignUsesNoDatabase(t *testing.T) {
	for name, build := range map[string]struct {
		env  []string
		args []string
	}{
		"host":              {nil, nil},
		"linux integration": {[]string{"GOOS=linux"}, []string{"-tags=integration"}},
	} {
		t.Run(name, func(t *testing.T) {
			args := append(append([]string{"-deps"}, build.args...), "./internal/authorityclient/sign/relaysign")
			deps := strings.Fields(string(goList(t, build.env, args...)))
			require.Contains(t, deps, moduleInternal+"authoritycontract", "positive control: the closure was read")
			require.Contains(t, deps, cakPkg, "positive control: relaysign signs with the CAK")
			for _, dep := range deps {
				assert.NotEqual(t, "database/sql", dep)
				assert.NotEqual(t, "github.com/lib/pq", dep)
			}
		})
	}
}

// TestOnlyTheTreeImportsTheCAK pins that the CAK package is imported only
// from inside the signing tree, in any file of any module package, whatever
// its build constraints. The Go toolchain already refuses an import from
// outside the tree; this keeps the rule if the package ever moves.
func TestOnlyTheTreeImportsTheCAK(t *testing.T) {
	seen := false
	for pkg, imps := range importers(t) {
		if slices.Contains(imps, cakPkg) {
			seen = true
			assert.True(t, strings.HasPrefix(pkg, signTree), "%s imports the CAK package", pkg)
		}
	}
	require.True(t, seen, "positive control: the tree's own entry packages import the CAK package")
}

// TestEntryImporterAllowlists pins who may import each entry package, in any
// file whatever its build constraints: a package outside the tree that is
// not on the entry's allowlist fails.
func TestEntryImporterAllowlists(t *testing.T) {
	for pkg, imps := range importers(t) {
		for entry, allowed := range importerAllowlist {
			if pkg == entry || !slices.Contains(imps, entry) {
				continue
			}
			assert.True(t, slices.Contains(allowed, pkg), "%s imports %s, which allows only %v", pkg, entry, allowed)
		}
	}
}

// TestExportedFunctionsAreTheEntryPoints parses every non-test file of the
// tree. An entry package may declare only entry-point functions and no
// exported methods. Its exported package-level variables may not hold a
// function or an interface (error variables excepted), nor have a type the
// syntax cannot show is neither, and none of its struct types may have an
// exported field of function type: each would let an importer replace part
// of the signing path. Types, constants and error variables are allowed; Go
// gives no constant a function or interface type. The internal packages'
// exported functions are pinned exactly.
func TestExportedFunctionsAreTheEntryPoints(t *testing.T) {
	dir := filepath.Join(moduleRoot(t), "internal", "authorityclient", "sign")
	got := map[string][]string{}      // package dir (relative) → exported funcs
	decls := map[string][]*ast.File{} // package dir (relative) → its files
	fset := token.NewFileSet()
	files := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		rel, err := filepath.Rel(dir, filepath.Dir(path))
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		decls[rel] = append(decls[rel], f)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() {
				continue
			}
			if fn.Recv != nil && strings.HasPrefix(rel, "internal/") {
				continue // an internal type's methods; only the tree reaches them
			}
			name := fn.Name.Name
			if fn.Recv != nil {
				name = "method " + name
			}
			got[rel] = append(got[rel], name)
		}
		return nil
	})
	require.NoError(t, err)
	require.Positive(t, files, "positive control: the tree's files were read")
	require.Contains(t, got, "txsign")
	require.Contains(t, got, "relaysign")

	for rel, funcs := range got {
		if want, ok := internalFuncs[rel]; ok {
			slices.Sort(funcs)
			assert.Equal(t, want, funcs, "the exported functions of %s", rel)
			continue
		}
		require.False(t, strings.HasPrefix(rel, "internal/"), "internal package %s is not pinned", rel)
		for _, name := range funcs {
			assert.Contains(t, entryPoints, name, "%s exports %s, which is not an entry point", rel, name)
		}
	}
	entries := 0
	for rel, pkgFiles := range decls {
		if strings.HasPrefix(rel, "internal/") || rel == "." {
			continue
		}
		entries++
		for _, problem := range replaceableSurface(pkgFiles) {
			t.Errorf("%s: %s", rel, problem)
		}
	}
	require.Positive(t, entries, "positive control: the entry packages' declarations were read")
}

// The shapes of a static type that the syntax can show.
const (
	shapeFunc = 1 << iota
	shapeInterface
	shapeUnknown // another package's type, or an expression the syntax does not type
)

// replaceableSurface is every exported variable and struct field of a
// package's files that an importer could use to replace part of its
// behavior.
func replaceableSurface(files []*ast.File) []string {
	local := map[string]ast.Expr{} // the package's type names → their definitions
	for _, f := range files {
		for _, decl := range f.Decls {
			if g, ok := decl.(*ast.GenDecl); ok && g.Tok == token.TYPE {
				for _, spec := range g.Specs {
					if ts, ok := spec.(*ast.TypeSpec); ok {
						local[ts.Name.Name] = ts.Type
					}
				}
			}
		}
	}
	var problems []string
	for _, f := range files {
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range g.Specs {
				switch spec := spec.(type) {
				case *ast.ValueSpec:
					if g.Tok == token.VAR {
						problems = append(problems, replaceableVars(spec, local)...)
					}
				case *ast.TypeSpec:
					if st, ok := spec.Type.(*ast.StructType); ok {
						for _, name := range funcFields(st, local, spec.Name.Name) {
							problems = append(problems, "exported struct field "+name+" has a function type")
						}
					}
				}
			}
		}
	}
	return problems
}

// replaceableVars names the exported variables of spec whose type can hold
// a function or an interface, or is not shown.
func replaceableVars(spec *ast.ValueSpec, local map[string]ast.Expr) []string {
	var out []string
	for i, n := range spec.Names {
		if !n.IsExported() {
			continue
		}
		s := shapeUnknown
		switch {
		case spec.Type != nil:
			s = typeShape(spec.Type, local, 0)
		case i < len(spec.Values):
			s = valueShape(spec.Values[i], local)
		}
		if s != 0 {
			out = append(out, "exported variable "+n.Name+" can hold a function or an interface, or its type is not shown")
		}
	}
	return out
}

// funcFields names the exported fields of st, nested struct types included,
// whose type holds a function.
func funcFields(st *ast.StructType, local map[string]ast.Expr, prefix string) []string {
	var out []string
	for _, field := range st.Fields.List {
		for _, n := range field.Names {
			if !n.IsExported() {
				continue
			}
			if typeShape(field.Type, local, 0)&shapeFunc != 0 {
				out = append(out, prefix+"."+n.Name)
			}
			if nested, ok := field.Type.(*ast.StructType); ok {
				out = append(out, funcFields(nested, local, prefix+"."+n.Name)...)
			}
		}
	}
	return out
}

// predeclared is Go's predeclared types other than error and any.
var predeclared = []string{"bool", "byte", "complex64", "complex128", "float32", "float64", "int", "int8",
	"int16", "int32", "int64", "rune", "string", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr"}

// typeShape is the shapes the type expression e can hold: 0 for a type that
// is neither a function nor an interface and holds neither, error included.
func typeShape(e ast.Expr, local map[string]ast.Expr, depth int) int {
	if depth > 16 {
		return shapeUnknown
	}
	switch e := e.(type) {
	case *ast.FuncType:
		return shapeFunc
	case *ast.InterfaceType:
		return shapeInterface
	case *ast.Ident:
		switch {
		case e.Name == "error" || slices.Contains(predeclared, e.Name):
			return 0
		case e.Name == "any":
			return shapeInterface
		}
		if def, ok := local[e.Name]; ok {
			return typeShape(def, local, depth+1)
		}
	case *ast.ParenExpr:
		return typeShape(e.X, local, depth+1)
	case *ast.StarExpr:
		return typeShape(e.X, local, depth+1)
	case *ast.ArrayType:
		return typeShape(e.Elt, local, depth+1)
	case *ast.MapType:
		return typeShape(e.Key, local, depth+1) | typeShape(e.Value, local, depth+1)
	case *ast.ChanType:
		return typeShape(e.Value, local, depth+1)
	case *ast.StructType:
		s := 0
		for _, field := range e.Fields.List {
			exported := len(field.Names) == 0 // an embedded field is promoted
			for _, n := range field.Names {
				exported = exported || n.IsExported()
			}
			if exported {
				s |= typeShape(field.Type, local, depth+1)
			}
		}
		return s
	}
	return shapeUnknown // another package's type, a generic instance, ...
}

// valueShape is the shapes of an untyped variable's initial value: an error
// from errors.New or fmt.Errorf, a literal, or a composite literal of a type
// whose shape shows; anything else is unknown.
func valueShape(e ast.Expr, local map[string]ast.Expr) int {
	switch e := e.(type) {
	case *ast.FuncLit:
		return shapeFunc
	case *ast.BasicLit:
		return 0
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok &&
				((x.Name == "errors" && sel.Sel.Name == "New") || (x.Name == "fmt" && sel.Sel.Name == "Errorf")) {
				return 0
			}
		}
	case *ast.CompositeLit:
		if e.Type != nil {
			return typeShape(e.Type, local, 0)
		}
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return valueShape(e.X, local)
		}
	case *ast.ParenExpr:
		return valueShape(e.X, local)
	}
	return shapeUnknown
}
