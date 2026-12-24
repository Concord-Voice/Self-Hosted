package servers_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// UpdateServer's database reads run on the request context, so a client that
// hangs up stops them. The context-free database/sql methods are refused here
// by name; their *Context forms are what the handler must call.
func TestUpdateServer_DatabaseCallsCarryRequestContext(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "handlers.go", nil, 0)
	require.NoError(t, err)

	var body *ast.BlockStmt
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "UpdateServer" && fn.Recv != nil {
			body = fn.Body
		}
	}
	require.NotNil(t, body, "UpdateServer not found in handlers.go")

	contextFree := map[string]bool{"Query": true, "QueryRow": true, "Exec": true, "Prepare": true}
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !contextFree[sel.Sel.Name] {
			return true
		}
		if recv, ok := sel.X.(*ast.SelectorExpr); ok && recv.Sel.Name == "db" {
			t.Errorf("%s: UpdateServer calls h.db.%s; use %sContext(c.Request.Context(), ...)",
				fset.Position(call.Pos()), sel.Sel.Name, sel.Sel.Name)
		}
		return true
	})
}
