// Package sign_test pins the signing tree's place in the import graph and
// its exported surface. The tree has five entry points; each lives in its
// own package with its own importer allowlist, the CAK package is reachable
// only from inside the tree, and the relay's entry point uses no database.
package sign_test

import (
	"bufio"
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	moduleInternal = "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/"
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
	txsignPkg:    {},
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

// goList runs go list from the module root.
func goList(t *testing.T, args ...string) []byte {
	t.Helper()
	// #nosec G204 -- the go tool with list arguments fixed in this file
	cmd := exec.CommandContext(t.Context(), "go", append([]string{"list"}, args...)...)
	cmd.Dir = moduleRoot(t)
	out, err := cmd.Output()
	require.NoError(t, err, "go list must run for the import guard to mean anything")
	return out
}

// importers maps each module package to every package its non-test and
// test files import.
func importers(t *testing.T) map[string][]string {
	t.Helper()
	out := goList(t, "-e", "-f", `{{.ImportPath}} {{join .Imports " "}} {{join .TestImports " "}} {{join .XTestImports " "}}`, "./...")
	m := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 0 {
			m[f[0]] = f[1:]
		}
	}
	require.NoError(t, sc.Err())
	require.Contains(t, m, txsignPkg, "the package list holds the tree: go list read the wrong module")
	return m
}

// TestRelaySignUsesNoDatabase pins that neither database/sql nor lib/pq is
// in relaysign's closure. go list reports the whole non-test closure, so an
// indirect import fails here too. database/sql/driver, which the uuid
// package's Value method needs, opens no connection and is not refused.
func TestRelaySignUsesNoDatabase(t *testing.T) {
	deps := strings.Fields(string(goList(t, "-deps", "./internal/authorityclient/sign/relaysign")))
	require.Contains(t, deps, moduleInternal+"authoritycontract", "positive control: the closure was read")
	require.Contains(t, deps, cakPkg, "positive control: relaysign signs with the CAK")
	for _, dep := range deps {
		assert.NotEqual(t, "database/sql", dep)
		assert.NotEqual(t, "github.com/lib/pq", dep)
	}
}

// TestOnlyTheTreeImportsTheCAK pins that the CAK package is imported only
// from inside the signing tree, in any file of any module package. The Go
// toolchain already refuses an import from outside the tree; this keeps the
// rule if the package ever moves.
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

// TestEntryImporterAllowlists pins who may import each entry package: a
// package outside the tree that is not on the entry's allowlist fails.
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
// tree. An entry package may declare only entry-point functions, and no
// exported methods; types, constants and error variables are allowed. The
// internal packages' exported functions are pinned exactly.
func TestExportedFunctionsAreTheEntryPoints(t *testing.T) {
	dir := filepath.Join(moduleRoot(t), "internal", "authorityclient", "sign")
	got := map[string][]string{} // package dir (relative) → exported funcs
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
}
