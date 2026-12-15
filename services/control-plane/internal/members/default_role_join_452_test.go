package members_test

// #452 D-P22: the join paths (invite join and AddMember) assign the server's
// default roles with no bit-62 strip. Two premises make that safe, and these
// tests pin both: the only default role is @all, which only server creation
// writes (TestDefaultRoleWriterCensus), so a joiner holds exactly what an
// existing @all member without a user override holds
// (TestJoinerHoldsWhatExistingAllMemberHolds); and one cleanup runner pass
// takes bit 62 from both.

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

var (
	// isDefaultInsertWriter matches an INSERT into roles whose column list
	// names is_default.
	isDefaultInsertWriter = regexp.MustCompile(`(?is)insert\s+into\s+roles\s*\([^)]*\bis_default\b`)
	// isDefaultUpdateSet captures the SET list of an UPDATE of roles, up to
	// WHERE, RETURNING or the end of the literal.
	isDefaultUpdateSet = regexp.MustCompile(`(?is)update\s+roles\s+set\s+(.*?)(?:\bwhere\b|\breturning\b|$)`)
	// isDefaultFragmentWriter matches a dynamic SET fragment that assigns it.
	isDefaultFragmentWriter = regexp.MustCompile(`(?is)^\s*,?\s*is_default\s*=`)
)

// writesIsDefault reports whether one SQL string literal writes
// roles.is_default.
func writesIsDefault(sql string) bool {
	if isDefaultInsertWriter.MatchString(sql) || isDefaultFragmentWriter.MatchString(sql) {
		return true
	}
	for _, m := range isDefaultUpdateSet.FindAllStringSubmatch(sql, -1) {
		if regexp.MustCompile(`(?i)\bis_default\b`).MatchString(m[1]) {
			return true
		}
	}
	return false
}

// The classifier is not vacuous: it flags each writer shape and passes the
// readers the join paths and role handlers use.
func TestWritesIsDefaultClassifier(t *testing.T) {
	for _, sql := range []string{
		`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed) VALUES ($1, $2, '@all', 0, $3, TRUE, TRUE)`,
		`UPDATE roles SET is_default = TRUE WHERE id = $1`,
		`update roles set name = $2, is_default = $3 where id = $1`,
		`, is_default = $4`,
	} {
		assert.True(t, writesIsDefault(sql), "writer not flagged: %s", sql)
	}
	for _, sql := range []string{
		`INSERT INTO member_roles (server_id, user_id, role_id) SELECT $1, $2, id FROM roles WHERE server_id = $1 AND is_default = TRUE ON CONFLICT DO NOTHING`,
		`SELECT is_managed, is_default, position FROM roles WHERE id = $1 AND server_id = $2`,
		`, updated_at = NOW() WHERE id = $1 AND server_id = $2 RETURNING id, server_id, name, is_default, is_managed`,
		`UPDATE roles SET name = $2 WHERE id = $1 RETURNING is_default`,
	} {
		assert.False(t, writesIsDefault(sql), "reader flagged as writer: %s", sql)
	}
}

// TestDefaultRoleWriterCensus: the only non-test Go that writes
// roles.is_default is server creation. No route sets it, so every server's one
// default role is the @all role created with it, and a joiner gets the role
// every member holds. A new writer fails this test until D-P22 is revisited:
// a default role that an actor can choose would need the AssignRole strip.
func TestDefaultRoleWriterCensus(t *testing.T) {
	root, err := testdb.ModuleDir("")
	require.NoError(t, err)
	var writers []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		if d.IsDir() {
			// testhelpers is test-only support code; vendor and testdata are
			// not the control plane's.
			switch rel {
			case filepath.Join("internal", "testhelpers"), "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			value, unquoteErr := strconv.Unquote(lit.Value)
			if unquoteErr == nil && writesIsDefault(value) {
				writers = append(writers, filepath.ToSlash(rel))
			}
			return true
		})
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"internal/servers/handlers.go"}, writers,
		"only server creation may write roles.is_default (#452 D-P22)")
}

// TestJoinerHoldsWhatExistingAllMemberHolds: a channel carries a legacy @all
// override with a bit-62 allow, which every member holds through @all. A
// member who joins by invite and one added through AddMember resolve exactly
// the channel permissions of an existing @all member, bit 62 included: the
// join confers nothing the server's members did not already hold. After one
// cleanup runner pass, all three lose bit 62, and still resolve the same.
func TestJoinerHoldsWhatExistingAllMemberHolds(t *testing.T) {
	ts := setupTS(t)
	require.NoError(t, testhelpers.TruncateAllTables(ownerPool(t)), "the runner pass is global; start from empty")
	owner := ts.CreateTestUser(t, "joinparityowner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Parity Server")
	channelID := ts.CreateTestChannel(t, serverID, "join-parity")
	existing := ts.CreateTestUser(t, "joinparityexisting")
	ts.AddMemberToServer(t, serverID, existing.ID, "member")
	var everyone string
	require.NoError(t, ts.DB.QueryRow(`SELECT id FROM roles WHERE server_id = $1 AND is_default`, serverID).Scan(&everyone))
	ts.CreateLegacyChannelOverride(t, channelID, "role", everyone,
		int64(rbac.PermAdministrator|rbac.PermSendMessages), 0)

	inviteJoiner := ts.CreateTestUser(t, "joinparityinvite")
	w := ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/invites", map[string]interface{}{"max_uses": 0},
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created struct {
		Invite struct {
			Code string `json:"code"`
		} `json:"invite"`
	}
	testhelpers.ParseJSON(t, w, &created)
	require.NotEmpty(t, created.Invite.Code)
	w = ts.DoRequest(http.MethodPost, "/api/v1/invites/join", map[string]interface{}{"code": created.Invite.Code},
		testhelpers.AuthHeaders(inviteJoiner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	added := ts.CreateTestUser(t, "joinparityadded")
	w = ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/members", map[string]interface{}{"user_id": added.ID},
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Less(t, w.Code, 300, "AddMember: %d %s", w.Code, w.Body.String())

	log := logger.NewJSON(&testhelpers.SyncBuffer{})
	cache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(ts.DB, cache, log)
	ctx := context.Background()
	resolve := func(userID string) rbac.Permission {
		t.Helper()
		perms, err := resolver.ResolveEffectivePermissionsUncached(ctx, serverID, userID, channelID)
		require.NoError(t, err)
		return perms
	}
	want := resolve(existing.ID)
	require.True(t, want.Has(rbac.PermAdministrator), "precondition: the @all bit-62 allow reaches the existing member")
	assert.Equal(t, want, resolve(inviteJoiner.ID), "an invite joiner holds what an existing @all member holds")
	assert.Equal(t, want, resolve(added.ID), "an added member holds what an existing @all member holds")

	logs := &testhelpers.SyncBuffer{}
	runnerLog := logger.NewJSON(logs)
	h := rbac.NewHandler(ts.DB, runnerLog, ts.Redis, ts.Hub, rbac.NewResolver(ts.DB, cache, runnerLog), cache, rbac.NewAuditWriter(ts.DB, runnerLog))
	runCtx, stop := context.WithCancel(ctx)
	wait := rbac.StartAdministratorOverrideCleanupAfter(runCtx, h, 0, time.Hour)
	require.Eventually(t, func() bool {
		return strings.Contains(logs.String(), `"msg":"Administrator override cleanup pass finished"`)
	}, 90*time.Second, 20*time.Millisecond, "the cleanup pass did not finish")
	stop()
	wait()
	require.Contains(t, logs.String(), `"channels_cleaned":1`)

	after := resolve(existing.ID)
	assert.False(t, after.Has(rbac.PermAdministrator), "the existing member loses bit 62")
	assert.Equal(t, after, resolve(inviteJoiner.ID), "and the invite joiner holds the same")
	assert.Equal(t, after, resolve(added.ID), "and so does the added member")
}
