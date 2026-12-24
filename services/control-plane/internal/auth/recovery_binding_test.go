package auth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An account reset supersedes the key binding in recoveryWork's writes, after
// the forced-clear prerequisite and before the ops list writes public_keys
// (spec § 5.5 and § 6): the binding lock follows users and the existing chain
// and precedes user_keys and public_keys, and only the reset that replaces the
// key asks for it. recoveryWork calls recoveryWritesTx after
// BeginForcedSecurityClear, and recoveryWritesTx supersedes before its ops
// loop.
func TestRecoveryWorkSupersedesBetweenClearAndOps(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "handlers.go", nil, 0)
	require.NoError(t, err)

	var work, writes *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			switch {
			case fn.Recv != nil && fn.Name.Name == "recoveryWork":
				work = fn
			case fn.Recv == nil && fn.Name.Name == "recoveryWritesTx":
				writes = fn
			}
		}
	}
	require.NotNil(t, work, "recoveryWork not found in handlers.go")
	require.NotNil(t, writes, "recoveryWritesTx not found in handlers.go")

	var clearAt, writesAt token.Pos
	ast.Inspect(work.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "BeginForcedSecurityClear" {
			clearAt = call.Pos()
		}
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "recoveryWritesTx" {
			writesAt = call.Pos()
		}
		return true
	})
	require.True(t, clearAt.IsValid(), "BeginForcedSecurityClear call not found in recoveryWork")
	require.True(t, writesAt.IsValid(), "recoveryWritesTx call not found in recoveryWork")
	assert.Less(t, clearAt, writesAt, "recoveryWritesTx must follow BeginForcedSecurityClear")

	var rangeAt token.Pos
	var supersedeCalls []token.Pos
	var guarded []*ast.IfStmt
	ast.Inspect(writes.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "keystatus" && sel.Sel.Name == "SupersedeTx" {
					supersedeCalls = append(supersedeCalls, n.Pos())
				}
			}
		case *ast.RangeStmt:
			if x, ok := n.X.(*ast.Ident); ok && x.Name == "ops" {
				rangeAt = n.Pos()
			}
		case *ast.IfStmt:
			if cond, ok := n.Cond.(*ast.Ident); ok && cond.Name == "supersede" {
				guarded = append(guarded, n)
			}
		}
		return true
	})

	// Positive control: the loop, the call and the block are found.
	require.True(t, rangeAt.IsValid(), "range over ops not found in recoveryWritesTx")
	require.Len(t, supersedeCalls, 1, "recoveryWritesTx must call keystatus.SupersedeTx exactly once")
	require.Len(t, guarded, 1, "recoveryWritesTx must have one `if supersede` block")

	call := supersedeCalls[0]
	block := guarded[0].Body
	assert.True(t, block.Pos() < call && call < block.End(), "SupersedeTx must sit inside the `if supersede` block")
	assert.Less(t, call, rangeAt, "SupersedeTx must precede the ops loop")
}
