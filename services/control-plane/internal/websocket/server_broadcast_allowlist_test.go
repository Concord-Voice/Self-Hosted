package websocket

import (
	"fmt"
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

var forbiddenUnfilteredChannelEvents = map[string]bool{
	"channel_created":    true,
	"channel_updated":    true,
	"channel_deleted":    true,
	"channels_reordered": true,
	"key_revocation":     true,
	"key_needed":         true,
}

// Closed allow-list of non-channel, server-wide events permitted on
// BroadcastToServer, BroadcastToServerContext, and BroadcastToServerAndPrune.
var allowedUnfilteredServerEvents = map[string]bool{
	"channel_group_created":        true,
	"channel_group_updated":        true,
	"channel_group_deleted":        true,
	"channel_groups_reordered":     true,
	"member_joined":                true,
	"member_removed":               true,
	"member_timeout":               true,
	"member_updated":               true,
	"member_banned":                true,
	"member_role_added":            true,
	"member_role_removed":          true,
	"role_created":                 true,
	"role_updated":                 true,
	"role_deleted":                 true,
	"role_assigned":                true,
	"role_unassigned":              true,
	"roles_reordered":              true,
	"server_updated":               true,
	"server_deleted":               true,
	"server_purged":                true,
	"server_tier_changed":          true,
	"afterburner_pool_updated":     true,
	"ownership_transfer_cancelled": true,
	"ownership_transfer_reversed":  true,
	"ownership_transferred":        true,
}

// Named dynamic call sites audited to never emit channel-scoped events.
var allowedDynamicServerBroadcastSites = map[string]bool{
	"channels/groups.go:broadcastChannelGroup":       true,
	"emojis/mutations.go:broadcastEmojiEvent":        true,
	"members/handlers.go:RemoveMember":               true,
	"members/handlers.go:BanMember":                  true,
	"expiration/notifier.go:EmitServerPurged":        true,
	"websocket/hub.go:BroadcastToServer":             true,
	"websocket/hub.go:BroadcastToServerContext":      true,
	"websocket/hub.go:BroadcastToServerAndPrune":     true,
	"websocket/hub.go:broadcastServerVoiceStateInit": true,
}

func inspectServerBroadcastSource(filename string, src any) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, err
	}
	var violations []string
	var currentFunc string
	ast.Inspect(file, func(n ast.Node) bool {
		if fn, ok := n.(*ast.FuncDecl); ok {
			currentFunc = fn.Name.Name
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
		case "BroadcastToServer", "BroadcastToServerContext", "BroadcastToServerAndPrune":
		default:
			return true
		}

		eventType, hasLiteral := extractOutgoingMessageType(call)
		pos := fset.Position(call.Pos())
		if hasLiteral {
			if forbiddenUnfilteredChannelEvents[eventType] {
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden channel-scoped event %q on %s", filename, pos.Line, eventType, sel.Sel.Name))
				return true
			}
			if !allowedUnfilteredServerEvents[eventType] {
				violations = append(violations, fmt.Sprintf("%s:%d: event %q is not on allowedUnfilteredServerEvents (%s)", filename, pos.Line, eventType, sel.Sel.Name))
			}
			return true
		}
		siteKey := normalizeSiteKey(filename, currentFunc)
		if !allowedDynamicServerBroadcastSites[siteKey] {
			violations = append(violations, fmt.Sprintf("%s:%d: dynamic %s call in %s is not on allowedDynamicServerBroadcastSites", filename, pos.Line, sel.Sel.Name, currentFunc))
		}
		return true
	})
	return violations, nil
}

func extractOutgoingMessageType(call *ast.CallExpr) (string, bool) {
	for _, arg := range call.Args {
		lit, ok := arg.(*ast.CompositeLit)
		if !ok {
			continue
		}
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			ident, ok := kv.Key.(*ast.Ident)
			if !ok || ident.Name != "Type" {
				continue
			}
			basic, ok := kv.Value.(*ast.BasicLit)
			if !ok || basic.Kind != token.STRING {
				return "", false
			}
			val, err := strconv.Unquote(basic.Value)
			if err != nil {
				return "", false
			}
			return val, true
		}
	}
	return "", false
}

func normalizeSiteKey(filename, funcName string) string {
	slash := filepath.ToSlash(filename)
	slash = strings.TrimPrefix(slash, "../")
	if idx := strings.Index(slash, "internal/"); idx >= 0 {
		slash = strings.TrimPrefix(slash[idx:], "internal/")
	}
	return slash + ":" + funcName
}

func TestServerBroadcastAllowList(t *testing.T) {
	internalRoot := filepath.Join("..")
	var violations []string
	err := filepath.WalkDir(internalRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		found, parseErr := inspectServerBroadcastSource(path, nil)
		if parseErr != nil {
			return parseErr
		}
		violations = append(violations, found...)
		return nil
	})
	require.NoError(t, err)
	assert.Empty(t, violations, "unfiltered server broadcast violations:\n%s", strings.Join(violations, "\n"))
}

func TestServerBroadcastAllowList_DetectsViolation(t *testing.T) {
	src := `package example
func leak(hub interface{ BroadcastToServer(any, any) }, srv any) {
	hub.BroadcastToServer(srv, OutgoingMessage{Type: "channel_updated"})
}`
	violations, err := inspectServerBroadcastSource("internal/example/leak.go", src)
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0], "forbidden channel-scoped event")
}
