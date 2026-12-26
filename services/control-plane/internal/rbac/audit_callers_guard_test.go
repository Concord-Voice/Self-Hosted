package rbac_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func walkNonTestGoFiles(t *testing.T, root string, fn func(relPath string, fset *token.FileSet, file *ast.File)) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		parsed, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		fn(filepath.ToSlash(rel), fset, parsed)
		return nil
	})
	require.NoError(t, err)
}

func isAuditSelector(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == "audit" || x.Name == "auditWriter"
	case *ast.SelectorExpr:
		return x.Sel.Name == "audit" || x.Sel.Name == "auditWriter"
	default:
		return false
	}
}

func TestOnlyRBACCallsAuditLog(t *testing.T) {
	internalRoot := filepath.Clean("..")
	var violations []string

	walkNonTestGoFiles(t, internalRoot, func(relPath string, fset *token.FileSet, file *ast.File) {
		if file.Name.Name == "rbac" {
			return
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// Intentional best-effort post-commit audit contract (#621, D-P21):
			// auditVoiceAnyRank writes voice_moderation_any_rank on a detached
			// context and logs failure_class=voice_any_rank_audit_write.
			if relPath == "voice/handlers.go" && fn.Name.Name == "auditVoiceAnyRank" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Log" {
					return true
				}
				if isAuditSelector(sel.X) {
					pos := fset.Position(call.Pos())
					violations = append(violations, relPath+":"+strconv.Itoa(pos.Line)+" in "+fn.Name.Name)
				}
				return true
			})
		}
	})

	assert.Empty(t, violations, "only package rbac (and exempt voice any-rank audit) may call AuditWriter.Log directly; use LogTx inside the mutation transaction")
}

func TestAuditActionAndTargetLengths(t *testing.T) {
	internalRoot := filepath.Clean("..")

	// Collect string constants across internal/ so constant-referenced actions
	// (e.g. auditActionVoiceMoved) are checked against the 50-char column limit.
	consts := map[string]string{}
	type callSite struct {
		relPath string
		line    int
		method  string
		action  ast.Expr
		target  ast.Expr
	}
	var calls []callSite

	// Also collect memberAuditAction field literals in enforcementParams.
	type structLiteralCheck struct {
		relPath string
		line    int
		expr    ast.Expr
	}
	var memberAuditActions []structLiteralCheck

	walkNonTestGoFiles(t, internalRoot, func(relPath string, fset *token.FileSet, file *ast.File) {
		pkg := file.Name.Name
		ast.Inspect(file, func(n ast.Node) bool {
			if vs, ok := n.(*ast.ValueSpec); ok {
				for i, name := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if val, err := strconv.Unquote(lit.Value); err == nil {
							consts[pkg+"."+name.Name] = val
						}
					}
				}
			}
			if comp, ok := n.(*ast.CompositeLit); ok {
				for _, elt := range comp.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					key, ok := kv.Key.(*ast.Ident)
					if ok && key.Name == "memberAuditAction" {
						pos := fset.Position(kv.Pos())
						memberAuditActions = append(memberAuditActions, structLiteralCheck{
							relPath: relPath, line: pos.Line, expr: kv.Value,
						})
					}
				}
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "LogTx":
				if len(call.Args) >= 3 && isAuditSelector(sel.X) {
					if comp, ok := call.Args[2].(*ast.CompositeLit); ok {
						var actionExpr, targetExpr ast.Expr
						for _, elt := range comp.Elts {
							kv, ok := elt.(*ast.KeyValueExpr)
							if !ok {
								continue
							}
							key, ok := kv.Key.(*ast.Ident)
							if !ok {
								continue
							}
							switch key.Name {
							case "Action":
								actionExpr = kv.Value
							case "TargetType":
								targetExpr = kv.Value
							}
						}
						pos := fset.Position(call.Pos())
						calls = append(calls, callSite{
							relPath: relPath, line: pos.Line, method: "LogTx",
							action: actionExpr, target: targetExpr,
						})
					}
				}
			case "Log":
				if len(call.Args) >= 5 && isAuditSelector(sel.X) {
					pos := fset.Position(call.Pos())
					calls = append(calls, callSite{
						relPath: relPath, line: pos.Line, method: "Log",
						action: call.Args[3], target: call.Args[4],
					})
				}
			}
			return true
		})
	})

	resolveString := func(pkg string, expr ast.Expr) (string, bool) {
		switch x := expr.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				val, err := strconv.Unquote(x.Value)
				return val, err == nil
			}
		case *ast.Ident:
			val, ok := consts[pkg+"."+x.Name]
			return val, ok
		}
		return "", false
	}

	require.NotEmpty(t, calls, "expected to find Log/LogTx calls under internal/")
	for _, c := range calls {
		pkg := filepath.Base(filepath.Dir(c.relPath))
		if action, ok := resolveString(pkg, c.action); ok {
			assert.LessOrEqualf(t, len(action), 50, "%s:%d %s action %q exceeds VARCHAR(50)", c.relPath, c.line, c.method, action)
		}
		if target, ok := resolveString(pkg, c.target); ok {
			assert.LessOrEqualf(t, len(target), 20, "%s:%d %s target_type %q exceeds VARCHAR(20)", c.relPath, c.line, c.method, target)
		}
	}
	for _, ma := range memberAuditActions {
		pkg := filepath.Base(filepath.Dir(ma.relPath))
		if action, ok := resolveString(pkg, ma.expr); ok {
			assert.LessOrEqualf(t, len(action), 50, "%s:%d memberAuditAction %q exceeds VARCHAR(50)", ma.relPath, ma.line, action)
		}
	}
}
