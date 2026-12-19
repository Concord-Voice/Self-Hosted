package authorityclient

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const moduleInternal = "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/"

// moduleRoot is the module's root directory, which `go env GOMOD` names.
func moduleRoot(t *testing.T) string {
	t.Helper()
	gomod, err := exec.CommandContext(t.Context(), "go", "env", "GOMOD").Output()
	require.NoError(t, err)
	root := filepath.Dir(strings.TrimSpace(string(gomod)))
	require.True(t, filepath.IsAbs(root), "go env GOMOD named no module")
	return root
}

// TestNothingInTheServerDependsOnTheClient pins that the client ships
// dormant: neither the server binary nor the API layer reaches any
// authorityclient package, directly or through another import. go list runs
// from the module root.
func TestNothingInTheServerDependsOnTheClient(t *testing.T) {
	root := moduleRoot(t)

	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "./cmd/...", "./internal/api/...")
	cmd.Dir = root
	out, err := cmd.Output()
	require.NoError(t, err, "go list must run for the dormancy guard to mean anything")
	deps := strings.Fields(string(out))
	// Positive controls: the list holds both roots, so an empty or
	// misdirected run cannot pass.
	require.True(t, slices.Contains(deps, "github.com/Concord-Voice/Self-Hosted/services/control-plane/cmd/server"))
	require.True(t, slices.Contains(deps, "github.com/Concord-Voice/Self-Hosted/services/control-plane/cmd/account-authority"))
	require.True(t, slices.Contains(deps, moduleInternal+"api"))
	for _, dep := range deps {
		require.False(t, strings.HasPrefix(dep, moduleInternal+"authorityclient"), "the server depends on %s", dep)
	}
}

// TestOnlyTheSignerImportsTheOutbox pins the outbox's Go API, which the
// table-name walk below cannot see: only sign/txsign, which stores signed
// requests, and the outbox's own tests import it, tests included. The future
// worker wiring joins outboxImporters deliberately.
func TestOnlyTheSignerImportsTheOutbox(t *testing.T) {
	outboxPkg := moduleInternal + "authorityclient/outbox"
	outboxImporters := []string{moduleInternal + "authorityclient/sign/txsign"}
	cmd := exec.CommandContext(t.Context(), "go", "list", "-test", "-f", `{{.ImportPath}}|{{join .Imports " "}}`, "./...")
	cmd.Dir = moduleRoot(t)
	out, err := cmd.Output()
	require.NoError(t, err, "go list must run for the import guard to mean anything")
	var importers []string
	for line := range strings.Lines(string(out)) {
		path, imports, ok := strings.Cut(strings.TrimSpace(line), "|")
		require.True(t, ok, "unexpected go list line %q", line)
		if !slices.Contains(strings.Fields(imports), outboxPkg) {
			continue
		}
		// A test variant prints as "pkg [pkg.test]"; judge it by its package.
		pkg, _, _ := strings.Cut(path, " ")
		importers = append(importers, pkg)
		if pkg == outboxPkg || pkg == outboxPkg+"_test" || pkg == outboxPkg+".test" {
			continue
		}
		assert.Contains(t, outboxImporters, pkg, "%s imports the outbox", pkg)
	}
	// Positive control: the listing saw the one importer.
	require.Contains(t, importers, outboxImporters[0])
}

// outboxTable is the outbox's table, which migration 000250 creates.
const outboxTable = "authority_outbox"

// TestOnlyTheClientNamesTheOutboxTable pins that no Go source outside
// internal/authorityclient names the outbox table, tests included: a reader
// or writer anywhere else would bypass the outbox's write and delivery rules.
// The migrations that create the table are SQL and are not walked. The walk
// reads through an os.Root, so it cannot leave the module.
//
// sourcePins are the one exception: files that hold a copy of the claim's
// source text to pin it, and run no query.
func TestOnlyTheClientNamesTheOutboxTable(t *testing.T) {
	sourcePins := []string{
		// The pooled-lock guard pins the worker's claim, which takes a row lock
		// on the pool; it parses the copy and never executes it.
		"internal/presencehook/invariant_guards_test.go",
	}
	root, err := os.OpenRoot(moduleRoot(t))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, root.Close()) })
	fsys := root.FS()
	var hits []string
	err = fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor"):
			return fs.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go"):
			return nil
		}
		b, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(outboxTable)) {
			hits = append(hits, path)
		}
		return nil
	})
	require.NoError(t, err)
	// Positive control: the walk read the outbox package itself.
	require.Contains(t, hits, "internal/authorityclient/outbox/outbox.go", "the walk did not reach the outbox package")
	for _, p := range sourcePins {
		require.Contains(t, hits, p, "%s no longer pins the claim; drop it from sourcePins", p)
	}
	for _, h := range hits {
		if slices.Contains(sourcePins, h) {
			continue
		}
		assert.True(t, strings.HasPrefix(h, "internal/authorityclient/"), "%s names %s outside internal/authorityclient", h, outboxTable)
	}
}
