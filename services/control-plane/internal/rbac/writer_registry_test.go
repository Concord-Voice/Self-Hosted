package rbac

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type writerSiteKey struct {
	file string
	fn   string
}

type writerEntry struct {
	scope         string // "server", "user", or "exempt"
	reason        string
	publisherFile string // optional post-commit publisher when the writer is a transaction helper
}

var (
	permInputDMLPattern = regexp.MustCompile(`(?is)\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+(member_roles|roles|server_members|channel_permission_overrides|category_permission_overrides)\b`)
	ownerTransferSQL    = regexp.MustCompile(`(?is)\bUPDATE\s+servers\s+SET\b[\s\S]{0,200}\bowner_id\b`)
)

// knownPermissionInputWriters registers every production SQL write touching a
// permission-input table. Adding a new write or leaving a stale entry fails
// TestPermissionInputWriters_Registry so generation bumps cannot be forgotten.
var knownPermissionInputWriters = map[writerSiteKey]writerEntry{
	// Invites (user generation bump after JoinServer commits)
	{file: "internal/invites/handlers.go", fn: "addMemberToServer"}: {
		scope:  "user",
		reason: "JoinServer calls PublishPermissionInputChange(UserPermissionChange)",
	},
	// Servers (server generation bump after CreateServer commits)
	{file: "internal/servers/handlers.go", fn: "insertOwnerMembership"}: {
		scope:  "server",
		reason: "CreateServer calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	// Ownership transfers (server generation bump via reconcileOwnershipCacheAndVoice)
	{file: "internal/ownership/handlers.go", fn: "applyReversalTx"}: {
		scope:  "server",
		reason: "reconcileOwnershipCacheAndVoice calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/ownership/handlers.go", fn: "completePendingOwnershipTransferTx"}: {
		scope:  "server",
		reason: "reconcileOwnershipCacheAndVoice calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/ownership/handlers.go", fn: "setReversalMemberRolesTx"}: {
		scope:  "server",
		reason: "reconcileOwnershipCacheAndVoice calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/ownership/handlers.go", fn: "swapOwnershipMemberRoles"}: {
		scope:  "server",
		reason: "reconcileOwnershipCacheAndVoice calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	// Members (user bump on kick/ban; legacy role label & timeout do not alter RBAC bitmask)
	{file: "internal/members/handlers.go", fn: "UpdateMember"}: {
		scope:  "exempt",
		reason: "server_members.role is a legacy display label not read by RBAC resolver",
	},
	{file: "internal/members/handlers.go", fn: "TimeoutMember"}: {
		scope:  "exempt",
		reason: "timed_out_until is checked independently of the RBAC permission cache",
	},
	{file: "internal/members/handlers.go", fn: "RemoveTimeout"}: {
		scope:  "exempt",
		reason: "timed_out_until is checked independently of the RBAC permission cache",
	},
	{file: "internal/members/kept_timeout_sweep.go", fn: "clearLapsedMemberTimeoutSQL"}: {
		scope:  "exempt",
		reason: "clears only a timeout that has already passed; timed_out_until is checked independently of the RBAC permission cache",
	},
	{file: "internal/members/handlers.go", fn: "deleteMemberRowsTx"}: {
		scope:  "user",
		reason: "RemoveMember calls PublishPermissionInputChange(UserPermissionChange)",
	},
	{file: "internal/members/handlers.go", fn: "writeBanTx"}: {
		scope:  "user",
		reason: "BanMember calls PublishPermissionInputChange(UserPermissionChange)",
	},
	// Departure support writes run only inside applyRemovalTx or writeBanTx;
	// their callers publish the departing user's generation after commit.
	{file: "internal/members/departure_overrides.go", fn: "clearDepartureOverridesTx"}: {
		scope:         "user",
		reason:        "member removal and ban callers publish UserPermissionChange after their shared transaction commits",
		publisherFile: "internal/members/handlers.go",
	},
	{file: "internal/voice/departure_grants.go", fn: "DeleteMemberTemporaryGrantsTx"}: {
		scope:         "user",
		reason:        "only called by clearDepartureOverridesTx under member removal or ban, whose callers publish UserPermissionChange",
		publisherFile: "internal/members/handlers.go",
	},
	// Channels (server bump via invalidateSyncedChannelCaches / CompleteChannelAuthorityMutationWithRotations)
	{file: "internal/channels/handlers.go", fn: "prepareSyncedChannelMoveTx"}: {
		scope:  "server",
		reason: "moveSyncedChannel commits through CompleteChannelAuthorityMutationWithRotations -> invalidateSyncedChannelCaches",
	},
	{file: "internal/channels/groups.go", fn: "deleteChannelGroupChildrenTx"}: {
		scope:  "server",
		reason: "caller invalidates synced channel caches via PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/channels/groups.go", fn: "applyReorderedSynchronizedChannelChangeTx"}: {
		scope:  "server",
		reason: "caller invalidates synced channel caches via PublishPermissionInputChange(ServerPermissionChange)",
	},
	// RBAC handlers & package-level SQL constants
	{file: "internal/rbac/admin_override_cleanup.go", fn: "stripAdministratorOverrideRowsUpdate"}: {
		scope:  "server",
		reason: "called by RBAC handlers which publish server permission generation change",
	},
	{file: "internal/rbac/linked_chat_cleanup.go", fn: "deleteLinkedChatOverridesQuery"}: {
		scope:  "server",
		reason: "called by RBAC handlers which publish server permission generation change",
	},
	{file: "internal/rbac/handlers.go", fn: "categoryOverrideUpsertQuery"}: {
		scope:  "server",
		reason: "SetCategoryPermissionOverride calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "channelOverrideInsertQuery"}: {
		scope:  "server",
		reason: "SetChannelPermissionOverride calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "shiftRolesForNewRole"}: {
		scope:  "server",
		reason: "CreateRole calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "createRoleTx"}: {
		scope:  "server",
		reason: "CreateRole calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "UpdateRole"}: {
		scope:  "server",
		reason: "UpdateRole calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "deleteRoleTx"}: {
		scope:  "server",
		reason: "DeleteRole calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "applyRolePositions"}: {
		scope:  "server",
		reason: "ReorderRoles calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "assignRoleTx"}: {
		scope:  "user",
		reason: "AssignRole calls PublishPermissionInputChange(UserPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "unassignRoleTx"}: {
		scope:  "user",
		reason: "UnassignRole calls PublishPermissionInputChange(UserPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "deleteChannelOverrideRowTx"}: {
		scope:  "server",
		reason: "DeleteChannelPermissionOverride calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "replaceChannelOverridesForSyncTx"}: {
		scope:  "server",
		reason: "SetChannelPermissionSync calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "deleteCategoryOverrideCascadeTx"}: {
		scope:  "server",
		reason: "DeleteCategoryPermissionOverride calls PublishPermissionInputChange(ServerPermissionChange)",
	},
	{file: "internal/rbac/handlers.go", fn: "replaceCategoryOverridesForChannelsTx"}: {
		scope:  "server",
		reason: "callers bump server permission generation via invalidateSyncedChannelCaches / PublishPermissionInputChange",
	},
	// Voice temp grants (user bump via PublishPermissionInputChange)
	{file: "internal/voice/temp_grants.go", fn: "grantTemporaryChannelAccessWithCredential"}: {
		scope:  "user",
		reason: "temp grant creation calls PublishPermissionInputChange(UserPermissionChange)",
	},
	{file: "internal/voice/temp_grants.go", fn: "deleteTemporaryGrantAlreadyLocked"}: {
		scope:  "user",
		reason: "temp grant revoke/expiry calls PublishPermissionInputChange(UserPermissionChange)",
	},
	{file: "internal/voice/temp_grants.go", fn: "deleteTemporaryGrantFenceAlreadyLocked"}: {
		scope:  "user",
		reason: "temp grant sweep calls PublishPermissionInputChange(UserPermissionChange)",
	},
	// Voice moderation state (not part of RBAC permission bitmask)
	{file: "internal/voice/handlers.go", fn: "ServerMute"}: {
		scope:  "exempt",
		reason: "server_muted is voice state, not part of RBAC permission cache",
	},
	{file: "internal/voice/handlers.go", fn: "ServerUnmute"}: {
		scope:  "exempt",
		reason: "server_muted is voice state, not part of RBAC permission cache",
	},
	{file: "internal/voice/handlers.go", fn: "ServerDeafen"}: {
		scope:  "exempt",
		reason: "server_deafened/server_muted is voice state, not part of RBAC permission cache",
	},
	{file: "internal/voice/handlers.go", fn: "ServerUndeafen"}: {
		scope:  "exempt",
		reason: "server_deafened/server_muted is voice state, not part of RBAC permission cache",
	},
	// Account erasure (user row and all sessions/credential epochs are revoked/deleted)
	{file: "internal/users/delete_account.go", fn: "fenceErasedServerChannelsTx"}: {
		scope:  "exempt",
		reason: "account erasure atomically deletes user and revokes all credential epochs",
	},
	{file: "internal/users/erasure_history_worker.go", fn: "leaveHistoryServer"}: {
		scope:  "user",
		reason: "AdvanceHistory publishes UserPermissionChange on commit or ambiguous outcome",
	},
	{file: "internal/users/delete_account_job.go", fn: "fenceErasureBatchServerTx"}: {
		scope:  "exempt",
		reason: "account erasure job operates on already-erased/locked account",
	},
}

func TestPermissionInputWriters_Registry(t *testing.T) {
	internalRoot := filepath.Clean(filepath.Join(".."))
	fset := token.NewFileSet()
	found := make(map[writerSiteKey][]string)

	err := filepath.WalkDir(internalRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if filepath.Base(path) == "testhelpers" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel := filepath.ToSlash(filepath.Join("internal", mustRel(t, internalRoot, path)))
		node, parseErr := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, parseErr, "parse %s", rel)
		for _, decl := range node.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				inspectSQLStrings(d.Body, rel, d.Name.Name, found)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok || len(vs.Names) == 0 {
						continue
					}
					for _, expr := range vs.Values {
						inspectSQLStrings(expr, rel, vs.Names[0].Name, found)
					}
				}
			}
		}
		return nil
	})
	require.NoError(t, err)

	// Verify no unregistered DML sites exist.
	var unregistered []string
	for key, sqls := range found {
		if _, ok := knownPermissionInputWriters[key]; !ok {
			unregistered = append(unregistered, key.file+":"+key.fn+" -> "+sqls[0])
		}
	}
	sort.Strings(unregistered)
	assert.Empty(t, unregistered, "unregistered permission-input DML writers found")

	// Verify every registered site still exists (no stale entries).
	var stale []string
	for key := range knownPermissionInputWriters {
		if _, ok := found[key]; !ok {
			stale = append(stale, key.file+":"+key.fn)
		}
	}
	sort.Strings(stale)
	assert.Empty(t, stale, "stale permission-input writer registry entries")

	// Verify every non-exempt writer has a file that actually references
	// PublishPermissionInputChange (or a known RBAC completion publisher). A
	// transaction helper may name its real post-commit publisher explicitly;
	// any other writer in that helper's file remains independently checked.
	checkedFiles := make(map[string]bool)
	for key, entry := range knownPermissionInputWriters {
		if entry.scope == "exempt" {
			continue
		}
		publisherFile := key.file
		if entry.publisherFile != "" {
			publisherFile = entry.publisherFile
		}
		if checkedFiles[publisherFile] {
			continue
		}
		checkedFiles[publisherFile] = true
		if publisherFile == "internal/rbac/admin_override_cleanup.go" || publisherFile == "internal/rbac/linked_chat_cleanup.go" {
			continue
		}
		abs := filepath.Join(internalRoot, "..", filepath.FromSlash(publisherFile))
		data, readErr := os.ReadFile(abs)
		require.NoError(t, readErr)
		src := string(data)
		hasPublisher := strings.Contains(src, "PublishPermissionInputChange") ||
			strings.Contains(src, "invalidateSyncedChannelCaches") ||
			strings.Contains(src, "CompleteChannelAuthorityMutationWithRotations")
		assert.True(t, hasPublisher, "%s must wire a permission generation publisher", publisherFile)
	}
}

func inspectSQLStrings(root ast.Node, rel, symbol string, found map[writerSiteKey][]string) {
	ast.Inspect(root, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		if permInputDMLPattern.MatchString(val) || ownerTransferSQL.MatchString(val) {
			key := writerSiteKey{file: rel, fn: symbol}
			found[key] = append(found[key], strings.Join(strings.Fields(val), " "))
		}
		return true
	})
}

func mustRel(t *testing.T, base, target string) string {
	t.Helper()
	rel, err := filepath.Rel(base, target)
	require.NoError(t, err)
	return rel
}
