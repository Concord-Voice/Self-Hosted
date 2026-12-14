package loginfamily_test

import (
	"crypto/sha256"
	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func displacementStagingQuery(t *testing.T, fallback bool) string {
	t.Helper()
	raw, err := os.ReadFile("targets.go")
	require.NoError(t, err)
	tree, err := parser.ParseFile(token.NewFileSet(), "targets.go", raw, 0)
	require.NoError(t, err)
	consts := map[string]ast.Expr{}
	for _, decl := range tree.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, spec := range g.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				consts[name.Name] = vs.Values[i]
			}
		}
	}
	var expand func(ast.Expr) string
	expand = func(e ast.Expr) string {
		switch v := e.(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(v.Value)
			require.NoError(t, err)
			return s
		case *ast.Ident:
			def, ok := consts[v.Name]
			require.True(t, ok, "unknown const %s", v.Name)
			return expand(def)
		case *ast.BinaryExpr:
			require.Equal(t, token.ADD, v.Op)
			return expand(v.X) + expand(v.Y)
		default:
			t.Fatalf("unsupported query node %T", e)
			return ""
		}
	}
	// Tie the constants to the production call: the function must assign
	// exactly these two constants to `query` and pass `query` to QueryRowContext.
	var fn *ast.FuncDecl
	for _, decl := range tree.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "CaptureDisplacementTargetsTx" {
			require.Nil(t, fn)
			fn = f
		}
	}
	require.NotNil(t, fn)
	var assigned []string
	calls := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range v.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == "query" {
					rhs, ok := v.Rhs[i].(*ast.Ident)
					require.True(t, ok, "query must be assigned a named constant")
					assigned = append(assigned, rhs.Name)
				}
			}
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "QueryRowContext" {
				calls++
				arg, ok := v.Args[1].(*ast.Ident)
				require.True(t, ok && arg.Name == "query", "QueryRowContext must run the selected constant")
			}
		}
		return true
	})
	require.Equal(t, 1, calls)
	require.ElementsMatch(t, []string{"displacementByMachineSQL", "displacementByFallbackSQL"}, assigned)
	name := "displacementByMachineSQL"
	if fallback {
		name = "displacementByFallbackSQL"
	}
	query := expand(&ast.Ident{Name: name})
	require.True(t, strings.Contains(query, "array_agg(DISTINCT family_id ORDER BY family_id)"))
	require.False(t, strings.Contains(query, "pg_temp"))
	t.Logf("task8-displacement-source sha256=%x const=%s", sha256.Sum256(raw), name)
	return query
}
func TestDisplacementQueryWorkloadActualStagingCTEs(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		name := "machine"
		if fallback {
			name = "ip-agent"
		}
		t.Run(name, func(t *testing.T) {
			db := database(t)
			user := testdb.CreateUser(t, db)
			seed := transaction(t, db)
			u := authority(t, seed, user, lf.UserNoKeyUpdate)
			for n := 0; n < 207; n++ {
				displacementFamily(t, seed, u, user, "workload-machine", "198.51.100.1", "fixture-agent", n%2 == 0, 3)
			}
			displacementFamily(t, seed, u, user, "excluded-machine", "198.51.100.2", "excluded-agent", false, 3)
			require.NoError(t, seed.Commit())
			for _, table := range []string{"refresh_tokens", "login_family_sids", "login_families"} {
				_, err := db.Exec(`ANALYZE ` + table)
				require.NoError(t, err)
			}
			tx := transaction(t, db)
			actor := authority(t, tx, user, lf.UserNoKeyUpdate)
			machine := "workload-machine"
			if fallback {
				machine = ""
			}
			_, err := lf.CaptureDisplacementTargetsTx(ctx, tx, actor, machine, "198.51.100.1", "fixture-agent")
			require.NoError(t, err)
			args := []any{user, machine}
			if fallback {
				args = []any{user, "198.51.100.1", "fixture-agent"}
			}
			query := displacementStagingQuery(t, fallback)
			workloadPlan(t, tx, "actual-displacement-staging-"+name, query, args...)
			var valid bool
			var staged pq.StringArray
			require.NoError(t, tx.QueryRow(query, args...).Scan(&valid, &staged))
			require.True(t, valid)
			require.Len(t, staged, 207)
			require.True(t, slices.IsSorted(staged))
			var temps int
			require.NoError(t, tx.QueryRow(`SELECT count(*) FROM pg_class WHERE relpersistence = 't'`).Scan(&temps))
			require.Zero(t, temps)
			t.Logf("task8-displacement matched_refresh_rows=621 excluded_refresh_rows=3 distinct_staged_families=%d temporary_relations=0 rollback=true", len(staged))
			require.NoError(t, tx.Rollback())
			require.EqualValues(t, 208, count(t, db, `SELECT count(*) FROM login_families`))
			require.EqualValues(t, 624, count(t, db, `SELECT count(*) FROM refresh_tokens`))
			require.Zero(t, count(t, db, `SELECT count(*) FROM login_families WHERE terminal_at IS NOT NULL`))
			require.Zero(t, count(t, db, `SELECT count(*) FROM login_family_revocations`))
			require.Zero(t, count(t, db, `SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NOT NULL`))
		})
	}
}
