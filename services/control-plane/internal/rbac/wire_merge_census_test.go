package rbac

// D-P31 (Review Focus 3): the census of the functions that put a
// role's permissions or an override's allow on the wire. Every function under
// internal/ that builds a Role, ChannelOverride or CategoryOverride, or scans
// a row into one of their fields, is an emitter, and each must be listed in
// wireMergeEmitters with the subtests of TestWireMerge_EveryRoleAndOverridePayload
// (wire_merge_integration_test.go) that pin its merged value. A new emitter
// fails here until it merges and a payload subtest covers it.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wireMergeRBACImport = "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"

// wireMergeTypes are the payload types whose bitfield is a flag state.
var wireMergeTypes = map[string]bool{"Role": true, "ChannelOverride": true, "CategoryOverride": true}

// wireMergeEmitters maps each emitter, "<dir under internal>.<receiver>.<func>",
// to the payload subtests that cover it.
var wireMergeEmitters = map[string][]string{
	"rbac.Handler.ListRoles":             {"GET /servers/{id}/roles"},
	"rbac.Handler.CreateRole":            {"POST /servers/{id}/roles", "role_created"},
	"rbac.Handler.createRoleTx":          {"POST /servers/{id}/roles", "role_created"},
	"rbac.Handler.updateRoleTx":          {"PATCH /servers/{id}/roles/{role_id}", "role_updated"},
	"rbac.Handler.ListChannelOverrides":  {"GET /channels/{id}/overrides"},
	"rbac.Handler.UpsertChannelOverride": {"PUT /channels/{id}/overrides"},
	"rbac.writeChannelOverrideTx":        {"PUT /channels/{id}/overrides"},
	"rbac.Handler.ListCategoryOverrides": {"GET /categories/{id}/overrides"},
	"rbac.queryOverridePage":             {"GET /channels/{id}/overrides", "GET /categories/{id}/overrides"},
	"rbac.newCategoryOverrideWriteState": {"PUT /categories/{id}/overrides"},
	"rbac.upsertCategoryOverrideRow":     {"PUT /categories/{id}/overrides"},
}

// wireMergeFile is one parsed source file with its package directory.
type wireMergeFile struct {
	dir  string
	file *ast.File
}

// wireMergeTypeNames resolves a type expression to a payload type: a bare
// name in package rbac, or a selector on the rbac import elsewhere.
type wireMergeTypeNames struct {
	inRBAC    bool
	rbacNames map[string]bool
}

func newWireMergeTypeNames(f wireMergeFile) wireMergeTypeNames {
	names := wireMergeTypeNames{inRBAC: f.dir == "rbac", rbacNames: map[string]bool{}}
	for _, imp := range f.file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != wireMergeRBACImport {
			continue
		}
		local := "rbac"
		if imp.Name != nil {
			local = imp.Name.Name
		}
		names.rbacNames[local] = true
	}
	return names
}

func (n wireMergeTypeNames) isPayload(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return n.isPayload(e.X)
	case *ast.ParenExpr:
		return n.isPayload(e.X)
	case *ast.Ident:
		return n.inRBAC && wireMergeTypes[e.Name]
	case *ast.SelectorExpr:
		x, ok := e.X.(*ast.Ident)
		return ok && n.rbacNames[x.Name] && wireMergeTypes[e.Sel.Name]
	}
	return false
}

// wireMergeSources parses every non-test Go file under internal/.
func wireMergeSources(t *testing.T) []wireMergeFile {
	t.Helper()
	root := ".."
	fset := token.NewFileSet()
	var files []wireMergeFile
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != root && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		parsed, parseErr := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if parseErr != nil {
			return parseErr
		}
		rel, relErr := filepath.Rel(root, filepath.Dir(path))
		if relErr != nil {
			return relErr
		}
		files = append(files, wireMergeFile{dir: filepath.ToSlash(rel), file: parsed})
		return nil
	})
	require.NoError(t, err)
	return files
}

// wireMergeCarrierFields is, per package directory, the struct field names
// whose type is a payload type (channelOverrideWriteState.override).
func wireMergeCarrierFields(files []wireMergeFile) map[string]map[string]bool {
	fields := map[string]map[string]bool{}
	for _, f := range files {
		names := newWireMergeTypeNames(f)
		ast.Inspect(f.file, func(node ast.Node) bool {
			st, ok := node.(*ast.StructType)
			if !ok {
				return true
			}
			for _, field := range st.Fields.List {
				if !names.isPayload(field.Type) {
					continue
				}
				if fields[f.dir] == nil {
					fields[f.dir] = map[string]bool{}
				}
				for _, name := range field.Names {
					fields[f.dir][name.Name] = true
				}
			}
			return true
		})
	}
	return fields
}

// wireMergeFunc tracks one function's payload-typed variables and whether it
// builds or scans a payload.
type wireMergeFunc struct {
	names    wireMergeTypeNames
	fields   map[string]bool
	carriers map[string]bool
	emits    bool
}

func (w *wireMergeFunc) declare(list *ast.FieldList) {
	if list == nil {
		return
	}
	for _, field := range list.List {
		if !w.names.isPayload(field.Type) {
			continue
		}
		for _, name := range field.Names {
			w.carriers[name.Name] = true
		}
	}
}

// isCarrier reports whether expr is a payload value: a payload-typed variable
// or a payload-typed struct field.
func (w *wireMergeFunc) isCarrier(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return w.carriers[e.Name]
	case *ast.SelectorExpr:
		return w.fields[e.Sel.Name]
	case *ast.ParenExpr:
		return w.isCarrier(e.X)
	case *ast.StarExpr:
		return w.isCarrier(e.X)
	}
	return false
}

// scansIntoPayload reports a Scan call with &<payload>.<field> among its
// destinations.
func (w *wireMergeFunc) scansIntoPayload(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Scan" {
		return false
	}
	for _, arg := range call.Args {
		addr, ok := arg.(*ast.UnaryExpr)
		if !ok || addr.Op != token.AND {
			continue
		}
		if field, ok := addr.X.(*ast.SelectorExpr); ok && w.isCarrier(field.X) {
			return true
		}
	}
	return false
}

// buildsElided reports a slice, array or map literal of a payload type with an
// element written without its type: []Role{{...}}. Such an element is a
// composite literal whose Type is nil, so isPayload never sees it.
func (w *wireMergeFunc) buildsElided(lit *ast.CompositeLit) bool {
	var elem ast.Expr
	switch t := lit.Type.(type) {
	case *ast.ArrayType:
		elem = t.Elt
	case *ast.MapType:
		elem = t.Value
	}
	if elem == nil || !w.names.isPayload(elem) {
		return false
	}
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			e = kv.Value
		}
		if inner, ok := e.(*ast.CompositeLit); ok && inner.Type == nil {
			return true
		}
	}
	return false
}

func (w *wireMergeFunc) visit(node ast.Node) bool {
	switch n := node.(type) {
	case *ast.CompositeLit:
		w.emits = w.emits || w.names.isPayload(n.Type) || w.buildsElided(n)
	case *ast.ValueSpec:
		if n.Type != nil && w.names.isPayload(n.Type) {
			for _, name := range n.Names {
				w.carriers[name.Name] = true
			}
		}
	case *ast.CallExpr:
		if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 && w.names.isPayload(n.Args[0]) {
			w.emits = true
		}
		w.emits = w.emits || w.scansIntoPayload(n)
	}
	return true
}

func wireMergeFuncKey(dir string, fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return dir + "." + fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if idx, ok := recv.(*ast.IndexExpr); ok {
		recv = idx.X
	}
	if id, ok := recv.(*ast.Ident); ok {
		return dir + "." + id.Name + "." + fn.Name.Name
	}
	return dir + ".?." + fn.Name.Name
}

// wireMergeCensus is every function, and every package-level declaration,
// that builds or scans a payload.
func wireMergeCensus(files []wireMergeFile) []string {
	fields := wireMergeCarrierFields(files)
	found := map[string]bool{}
	for _, f := range files {
		names := newWireMergeTypeNames(f)
		for _, decl := range f.file.Decls {
			w := &wireMergeFunc{names: names, fields: fields[f.dir], carriers: map[string]bool{}}
			key := f.dir + ".<package scope>"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				key = wireMergeFuncKey(f.dir, fn)
				w.declare(fn.Recv)
				w.declare(fn.Type.Params)
				w.declare(fn.Type.Results)
			}
			ast.Inspect(decl, w.visit)
			if w.emits {
				found[key] = true
			}
		}
	}
	census := make([]string, 0, len(found))
	for key := range found {
		census = append(census, key)
	}
	sort.Strings(census)
	return census
}

// A slice, array or map literal whose payload elements omit their type,
// []Role{{...}}, builds a payload. A literal that only collects existing
// values, or is empty, does not. Kills: a census that reads only the literal's
// own type.
func TestWireMerge_CensusSeesElidedLiterals(t *testing.T) {
	const src = `package rbac
func sliceOf() []Role { return []Role{{ID: "x"}} }
func pointersOf() []*ChannelOverride { return []*ChannelOverride{{}} }
func arrayOf() [1]CategoryOverride { return [1]CategoryOverride{{}} }
func mapOf() map[string]Role { return map[string]Role{"k": {}} }
func empty() []Role { return []Role{} }
func collects(r Role) []Role { return []Role{r} }
func other() []int { return []int{1} }
`
	file, err := parser.ParseFile(token.NewFileSet(), "snippet.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	assert.Equal(t, []string{"rbac.arrayOf", "rbac.mapOf", "rbac.pointersOf", "rbac.sliceOf"},
		wireMergeCensus([]wireMergeFile{{dir: "rbac", file: file}}))
}

// The census sees the other ways to build or scan a payload: new(Role), a Scan
// into a payload's field (through a variable, a parameter or a carrier struct
// field), and, in a package outside rbac, every one of those through the rbac
// import, aliased or not. A bare Role in another package is that package's own
// type, a type from another import is not rbac's, and a Scan into a non-payload
// is not an emitter. Kills: a census that drops the new branch, the Scan branch
// or the cross-package selector branch; one that counts a look-alike.
func TestWireMerge_CensusSeesNewScanAndCrossPackagePayloads(t *testing.T) {
	census := func(t *testing.T, dir, src string) []string {
		t.Helper()
		file, err := parser.ParseFile(token.NewFileSet(), "snippet.go", src, parser.SkipObjectResolution)
		require.NoError(t, err)
		return wireMergeCensus([]wireMergeFile{{dir: dir, file: file}})
	}

	t.Run("package rbac", func(t *testing.T) {
		const src = `package rbac
type holder struct{ role Role }
func newRole() *Role { return new(Role) }
func newChannel() any { return new(ChannelOverride) }
func newCategory() any { return new((*CategoryOverride)) }
func scanVar(row scanner) { var r Role; _ = row.Scan(&r.Permissions) }
func scanParam(row scanner, o *ChannelOverride) { _ = row.Scan(&o.Allow) }
func scanField(row scanner, h holder) { _ = row.Scan(&h.role.Permissions) }
func scanOther(row scanner) { var n int; _ = row.Scan(&n) }
func newOther() *int { return new(int) }
func declaresOnly() { var r Role; _ = r }
`
		assert.Equal(t, []string{"rbac.newCategory", "rbac.newChannel", "rbac.newRole", "rbac.scanField", "rbac.scanParam", "rbac.scanVar"},
			census(t, "rbac", src))
	})

	t.Run("another package through the rbac import", func(t *testing.T) {
		const src = `package voice
import "` + wireMergeRBACImport + `"
func newRole() *rbac.Role { return new(rbac.Role) }
func literal() any { return rbac.ChannelOverride{} }
func scanVar(row scanner) { var o rbac.CategoryOverride; _ = row.Scan(&o.Allow) }
func scanParam(row scanner, r *rbac.Role) { _ = row.Scan(&r.Permissions) }
func scanOther(row scanner) { var n int; _ = row.Scan(&n) }
func bare() any { return Role{} }
func bareNew() *Role { return new(Role) }
func other() any { return rbac.Handler{} }
`
		assert.Equal(t, []string{"voice.literal", "voice.newRole", "voice.scanParam", "voice.scanVar"}, census(t, "voice", src))
	})

	t.Run("another package through an aliased rbac import", func(t *testing.T) {
		const src = `package voice
import r "` + wireMergeRBACImport + `"
func newRole() any { return new(r.Role) }
`
		assert.Equal(t, []string{"voice.newRole"}, census(t, "voice", src))
	})

	t.Run("another package's own Role is not a payload", func(t *testing.T) {
		const src = `package voice
import rbac "example.com/other/rbac"
func newRole() any { return new(rbac.Role) }
func literal() any { return rbac.Role{} }
`
		assert.Empty(t, census(t, "voice", src))
	})
}

// The census equals the emitter list, and every subtest the list names exists
// in the payload test. Kills: an emitter added without a payload subtest; a
// list entry for a function that no longer emits.
func TestWireMerge_CensusCoversEveryEmitter(t *testing.T) {
	files := wireMergeSources(t)
	require.NotEmpty(t, files)

	want := make([]string, 0, len(wireMergeEmitters))
	for key := range wireMergeEmitters {
		want = append(want, key)
	}
	sort.Strings(want)
	assert.Equal(t, want, wireMergeCensus(files),
		"a function builds or scans a Role, ChannelOverride or CategoryOverride: merge its bitfield with "+
			"mergeAnyRank, cover it in TestWireMerge_EveryRoleAndOverridePayload and list it in wireMergeEmitters")

	src, err := os.ReadFile("wire_merge_integration_test.go")
	require.NoError(t, err)
	payload, err := parser.ParseFile(token.NewFileSet(), "wire_merge_integration_test.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	subtests := map[string]bool{}
	ast.Inspect(payload, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		lit, isLit := call.Args[0].(*ast.BasicLit)
		if ok && isLit && sel.Sel.Name == "Run" && lit.Kind == token.STRING {
			if name, unquoteErr := strconv.Unquote(lit.Value); unquoteErr == nil {
				subtests[name] = true
			}
		}
		return true
	})
	for key, cases := range wireMergeEmitters {
		for _, name := range cases {
			assert.True(t, subtests[name], "%s names payload subtest %q, which does not exist", key, name)
		}
	}
}
