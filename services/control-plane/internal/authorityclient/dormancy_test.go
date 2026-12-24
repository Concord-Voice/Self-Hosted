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

// TestOnlyTheServerDependsOnTheClient pins where the client runs: of the
// commands and the API layer, only cmd/server reaches an authorityclient
// package, directly or through another import. Under sign/ it reaches only
// txsign, which signs and stores the route's enroll_new, relaysign, which signs
// a relayed cancel, and what both sign with. Of the authority's own packages it
// reaches the signer through cak alone, and never the store. go list runs
// from the module root.
func TestOnlyTheServerDependsOnTheClient(t *testing.T) {
	const module = "github.com/Concord-Voice/Self-Hosted/services/control-plane/"
	server := module + "cmd/server"
	client := moduleInternal + "authorityclient"
	signer := client + "/sign"
	serverSigning := []string{signer + "/txsign", signer + "/relaysign", signer + "/internal/cak", signer + "/internal/authz"}

	cmd := exec.CommandContext(t.Context(), "go", "list", "-f", `{{.ImportPath}}|{{join .Deps " "}}`, "./cmd/...", "./internal/api/...")
	cmd.Dir = moduleRoot(t)
	out, err := cmd.Output()
	require.NoError(t, err, "go list must run for the dependency guard to mean anything")
	roots := map[string][]string{}
	for line := range strings.Lines(string(out)) {
		path, deps, ok := strings.Cut(strings.TrimSpace(line), "|")
		require.True(t, ok, "unexpected go list line %q", line)
		roots[path] = strings.Fields(deps)
	}
	// Positive controls: the listing holds every root the guard names, so an
	// empty or misdirected run cannot pass.
	require.Contains(t, roots, server)
	require.Contains(t, roots, module+"cmd/account-authority")
	require.Contains(t, roots, moduleInternal+"api")
	for path, deps := range roots {
		for _, dep := range deps {
			if dep != client && !strings.HasPrefix(dep, client+"/") {
				continue
			}
			if path != server {
				assert.Failf(t, "only cmd/server may depend on the client", "%s depends on %s", path, dep)
				continue
			}
			underSign := dep == signer || strings.HasPrefix(dep, signer+"/")
			assert.False(t, underSign && !slices.Contains(serverSigning, dep), "the server depends on %s", dep)
		}
	}
	// Positive controls: the server does reach the client, through startup,
	// and signs through txsign and relaysign, so the allowance above is not dead.
	for _, pkg := range []string{client + "/startup", signer + "/txsign", signer + "/relaysign"} {
		require.Contains(t, roots[server], pkg)
	}

	// Nor does the server carry the authority's store: it reads credentials
	// (credfile) and pins TLS (tlspin). It carries the authority's signer, an
	// in-memory P-384 signing primitive, only because sign/internal/cak signs
	// with it, and the signer reaches nothing but the standard library and the
	// wire contract.
	signerPkg, storePkg := moduleInternal+"authority/signer", moduleInternal+"authority/store"
	assert.NotContains(t, roots[server], storePkg, "the server depends on the authority's store")
	for _, pkg := range []string{signerPkg, storePkg} {
		// Positive control: the authority's command does, so the name is right.
		require.Contains(t, roots[module+"cmd/account-authority"], pkg)
	}
	if !slices.Contains(roots[server], signerPkg) {
		return
	}
	cmd = exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", `{{.ImportPath}}|{{.Standard}}|{{join .Imports " "}}`, "./cmd/server")
	cmd.Dir = moduleRoot(t)
	out, err = cmd.Output()
	require.NoError(t, err, "go list must run for the signer guard to mean anything")
	standard, imports := map[string]bool{}, map[string][]string{}
	for line := range strings.Lines(string(out)) {
		fields := strings.SplitN(strings.TrimSpace(line), "|", 3)
		require.Len(t, fields, 3, "unexpected go list line %q", line)
		standard[fields[0]], imports[fields[0]] = fields[1] == "true", strings.Fields(fields[2])
	}
	var signerImporters []string
	for path, deps := range imports {
		if slices.Contains(deps, signerPkg) {
			signerImporters = append(signerImporters, path)
		}
	}
	slices.Sort(signerImporters)
	assert.Equal(t, []string{signer + "/internal/cak"}, signerImporters, "only cak brings the authority's signer into the server")
	require.Contains(t, imports, signerPkg)
	for _, dep := range imports[signerPkg] {
		assert.True(t, standard[dep] || dep == moduleInternal+"authoritycontract", "the authority's signer imports %s", dep)
	}
}

// TestOnlyTheSignerImportsTheOutbox pins the outbox's Go API, which the
// table-name walk below cannot see: only sign/txsign, which stores signed
// requests, startup, which runs the worker and stores relayed cancels, and the
// outbox's own tests import it, tests included.
func TestOnlyTheSignerImportsTheOutbox(t *testing.T) {
	outboxPkg := moduleInternal + "authorityclient/outbox"
	outboxImporters := []string{
		moduleInternal + "authorityclient/sign/txsign",
		moduleInternal + "authorityclient/startup",
	}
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
	// Positive control: the listing saw every allowed importer.
	for _, pkg := range outboxImporters {
		require.Contains(t, importers, pkg)
	}
}

// outboxTable is the outbox's table, which migration 000258 creates.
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
