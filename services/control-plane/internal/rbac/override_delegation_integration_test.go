//go:build integration

package rbac_test

// #452 PR 2, task 2.8 part A: the delegated-override attack tests, driven over
// HTTP through the real router. An actor holds Manage Permissions (bit 30) on
// one channel through a channel override, and no server-scope Manage Channels
// (bit 3). Every refusal must be the byte-identical 403 body and leave the
// channel's override rows exactly as they were.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const (
	dgBit3   = int64(rbac.PermManageChannels)
	dgBit30  = int64(rbac.PermManageChannelPermissions)
	dgBit62  = int64(rbac.PermAdministrator)
	dgHeld   = int64(rbac.PermMentionUsers)      // in BasePermissions: the actor holds it
	dgUnheld = int64(rbac.PermManageAllMessages) // not in BasePermissions: the actor lacks it

	// dgInsufficient is rbac's errMsgInsufficientPermissions. The constant is
	// unexported and export_test.go is outside this file's write grant, so the
	// text is repeated here; the body assertion below still pins it byte for byte.
	dgInsufficient = "Insufficient permissions"
)

// dgRefusedBody is the one 403 body every delegated refusal returns.
var dgRefusedBody = fmt.Sprintf(`{"error":%q}`, dgInsufficient)

type dgFixture struct {
	ts                        *testhelpers.TestServer
	owner, actor              testhelpers.TestUser
	serverID, channelID       string
	mgrRole, ownRole, lowRole string
	everyoneRole              string
}

// newDGFixture builds a server whose actor is a plain member with a position-10
// role. withBit30 gives that role Manage Permissions on the channel (an
// override row on the role, so the role's own row carries bit 30). The actor
// also holds ownRole at position 3, and lowRole (position 1) is held by no one.
func newDGFixture(t *testing.T, ts *testhelpers.TestServer, withBit30 bool) dgFixture {
	t.Helper()
	tag := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	f := dgFixture{ts: ts, owner: ts.CreateTestUser(t, "dgo"+tag), actor: ts.CreateTestUser(t, "dga"+tag)}
	f.serverID = ts.CreateTestServer(t, f.owner.ID, "Delegation "+tag)
	f.channelID = ts.CreateTestChannel(t, f.serverID, "delegated-channel")
	ts.AddMemberToServer(t, f.serverID, f.actor.ID, "member")
	f.mgrRole = grantPermToUser(t, ts, f.serverID, f.actor.ID, 10, int64(rbac.BasePermissions))
	f.ownRole = grantPermToUser(t, ts, f.serverID, f.actor.ID, 3, 0)
	f.lowRole = ts.CreateTestRole(t, f.serverID, "low-"+tag, 1, 0)
	require.NoError(t, ts.DB.QueryRow(`SELECT id FROM roles WHERE server_id = $1 AND is_default`, f.serverID).Scan(&f.everyoneRole))
	if withBit30 {
		ts.CreateChannelOverride(t, f.channelID, "role", f.mgrRole, dgBit30, 0)
	}
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	return f
}

func (f dgFixture) put(t *testing.T, targetType, targetID string, allow, deny int64) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{"target_type": targetType, "target_id": targetID, "allow": bitsJSON(allow), "deny": bitsJSON(deny)}
	return f.ts.DoRequest(http.MethodPut, channelOverridesPath(f.channelID), body, testhelpers.AuthHeaders(f.actor.AccessToken))
}

func (f dgFixture) del(t *testing.T, targetType, targetID string) *httptest.ResponseRecorder {
	t.Helper()
	var id string
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`,
		f.channelID, targetType, targetID).Scan(&id))
	return f.ts.DoRequest(http.MethodDelete, channelOverridePath(f.channelID, id), nil, testhelpers.AuthHeaders(f.actor.AccessToken))
}

// rows is every override row on the channel, in a stable order.
func (f dgFixture) rows(t *testing.T) string {
	t.Helper()
	r, err := f.ts.DB.Query(`SELECT target_type, target_id, allow, deny FROM channel_permission_overrides
		WHERE channel_id = $1 ORDER BY target_type, target_id`, f.channelID)
	require.NoError(t, err)
	defer func() { require.NoError(t, r.Close()) }()
	var sb strings.Builder
	for r.Next() {
		var tt, tid string
		var allow, deny int64
		require.NoError(t, r.Scan(&tt, &tid, &allow, &deny))
		fmt.Fprintf(&sb, "%s %s %d %d\n", tt, tid, allow, deny)
	}
	require.NoError(t, r.Err())
	return sb.String()
}

// requireRefused asserts the byte-identical 403 and that no row changed.
func (f dgFixture) requireRefused(t *testing.T, w *httptest.ResponseRecorder, before, what string) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, w.Code, "%s: %s", what, w.Body.String())
	assert.Equal(t, dgRefusedBody, w.Body.String(), "%s: the refusal body", what)
	assert.Equal(t, before, f.rows(t), "%s: the override rows changed", what)
}

func TestDelegated_GrantBeyondOwnChannelPerms_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "role", f.lowRole, dgUnheld, 0), before, "allow a bit the actor lacks")
	f.requireRefused(t, f.put(t, "role", f.lowRole, 0, dgUnheld), before, "deny a bit the actor lacks")
}

func TestDelegated_GrantOrDenyBit3Or30_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	for _, bit := range []int64{dgBit3, dgBit30, dgBit62} {
		for _, side := range []string{"allow", "deny"} {
			// One fixture (so one actor, one rate-limit bucket) per case.
			f := newDGFixture(t, ts, true)
			if bit == dgBit3 {
				// The actor holds bit 3 on this channel (not at server scope, so
				// the delegated path still decides), so R4 passes and R2 alone
				// refuses, as the bit-30 legs are isolated by the bit-30 allow.
				ts.CreateChannelOverride(t, f.channelID, "role", f.ownRole, dgBit3, 0)
				invalidatePermCache(t, ts, f.serverID, f.actor.ID)
				// Positive control: the seed took, so a refusal below is R2's and
				// not R4's, and bit 3 is still absent at server scope, so the
				// delegated path is the one deciding.
				resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
				onChannel, err := resolver.ResolveEffectivePermissionsUncached(context.Background(), f.serverID, f.actor.ID, f.channelID)
				require.NoError(t, err)
				require.NotZero(t, int64(onChannel)&dgBit3, "the actor holds bit 3 on the channel")
				onServer, err := resolver.ResolveEffectivePermissionsUncached(context.Background(), f.serverID, f.actor.ID, "")
				require.NoError(t, err)
				require.Zero(t, int64(onServer)&dgBit3, "the actor lacks bit 3 at server scope")
			}
			before := f.rows(t)
			allow, deny := bit, int64(0)
			if side == "deny" {
				allow, deny = 0, bit
			}
			for _, target := range []string{f.lowRole, f.everyoneRole} {
				what := fmt.Sprintf("%s bit %d on %s", side, bit, target)
				w := f.put(t, "role", target, allow, deny)
				if bit == dgBit62 {
					// Bit 62 is outside the channel catalog: the shape validator
					// refuses it with a 400 before the delegated path runs.
					require.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", what, w.Body.String())
					assert.Contains(t, w.Body.String(), `"invalid_override_bits":true`, what)
					assert.Equal(t, before, f.rows(t), "%s: rows changed", what)
					continue
				}
				f.requireRefused(t, w, before, what)
			}
		}
	}
}

// dgAuditMetadata is the newest audit row's metadata for action on the
// fixture's server, as text per key.
func (f dgFixture) dgAuditMetadata(t *testing.T, action string) map[string]string {
	t.Helper()
	var raw []byte
	require.NoError(t, f.ts.DB.QueryRow(`SELECT metadata FROM audit_log WHERE server_id = $1 AND action = $2
		ORDER BY created_at DESC LIMIT 1`, f.serverID, action).Scan(&raw))
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	out := map[string]string{}
	for k, v := range decoded {
		out[k] = fmt.Sprint(v)
	}
	return out
}

// Override audit rows say which path allowed the write, and a delete records
// the row it removed, read under lock (#477 Phase 8 row 7). Kills: the
// authority missing or fixed at "server"; the delete row's target or bits
// missing.
func TestDelegated_AuditRowsNameAuthorityAndDeletedRow(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	// A non-zero deny distinct from the allow, so the delete row's deny is
	// read from the row and a swapped allow and deny shows.
	const dgHeldDeny = int64(rbac.PermSendMessages)
	w := f.put(t, "role", f.lowRole, dgHeld, dgHeldDeny)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "channel_delegate", f.dgAuditMetadata(t, "channel_override_created")["authority"])

	w = f.del(t, "role", f.lowRole)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	deleted := f.dgAuditMetadata(t, "channel_override_deleted")
	assert.Equal(t, "channel_delegate", deleted["authority"])
	assert.Equal(t, "role", deleted["target_type"])
	assert.Equal(t, f.lowRole, deleted["target_id"])
	assert.Equal(t, strconv.FormatInt(dgHeld, 10), deleted["allow"])
	assert.Equal(t, strconv.FormatInt(dgHeldDeny, 10), deleted["deny"])

	// The owner takes the server-manager path.
	ownerW := f.ts.DoRequest(http.MethodPut, channelOverridesPath(f.channelID),
		map[string]any{"target_type": "role", "target_id": f.lowRole, "allow": bitsJSON(dgHeld), "deny": bitsJSON(0)},
		testhelpers.AuthHeaders(f.owner.AccessToken))
	require.Equal(t, http.StatusOK, ownerW.Code, ownerW.Body.String())
	assert.Equal(t, "server", f.dgAuditMetadata(t, "channel_override_created")["authority"])
}

func TestDelegated_EditRowCarryingBit3Or30_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	f.ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, dgBit30, dgBit3)
	before := f.rows(t)
	// The write keeps both manager bits and changes only a held bit: R2 passes,
	// so only R3 (the stored row carries them) refuses.
	f.requireRefused(t, f.put(t, "role", f.lowRole, dgBit30|dgHeld, dgBit3), before, "edit a row carrying bits 3 and 30")
	f.requireRefused(t, f.del(t, "role", f.lowRole), before, "delete a row carrying bits 3 and 30")
	// The actor's own role row carries bit 30 too.
	f.requireRefused(t, f.del(t, "role", f.mgrRole), before, "delete the row that grants the actor bit 30")
}

func TestDelegated_TargetSelf_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "user", f.actor.ID, 0, dgHeld), before, "override on the actor")
	f.requireRefused(t, f.put(t, "user", f.actor.ID, dgHeld, 0), before, "allow on the actor")
}

func TestDelegated_RemoveDenyOnOwnRole_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	f.ts.CreateChannelOverride(t, f.channelID, "role", f.ownRole, 0, dgHeld)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "role", f.ownRole, 0, 0), before, "clear the deny on the actor's own role")
	f.requireRefused(t, f.del(t, "role", f.ownRole), before, "delete the deny on the actor's own role")
}

func TestDelegated_RemoveEveryoneDenyThatFreesSelf_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	f.ts.CreateChannelOverride(t, f.channelID, "role", f.everyoneRole, 0, dgHeld)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "role", f.everyoneRole, 0, 0), before, "clear the @all deny that binds the actor")
	f.requireRefused(t, f.del(t, "role", f.everyoneRole), before, "delete the @all deny that binds the actor")
}

func TestDelegated_EditEveryoneWithoutSelfGain_Allowed(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	w := f.put(t, "role", f.everyoneRole, 0, dgHeld)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var allow, deny int64
	require.NoError(t, ts.DB.QueryRow(`SELECT allow, deny FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'role' AND target_id = $2`, f.channelID, f.everyoneRole).Scan(&allow, &deny))
	assert.Equal(t, int64(0), allow)
	assert.Equal(t, dgHeld, deny)
}

func TestDelegated_HigherUser_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	higher := ts.CreateTestUser(t, "dgh"+uuid.NewString()[:8])
	ts.AddMemberToServer(t, f.serverID, higher.ID, "member")
	grantPermToUser(t, ts, f.serverID, higher.ID, 20, int64(rbac.BasePermissions))
	peer := ts.CreateTestUser(t, "dgp"+uuid.NewString()[:8])
	ts.AddMemberToServer(t, f.serverID, peer.ID, "member")
	grantPermToUser(t, ts, f.serverID, peer.ID, 10, int64(rbac.BasePermissions))
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "user", higher.ID, 0, dgHeld), before, "user with a higher role")
	f.requireRefused(t, f.put(t, "user", f.owner.ID, 0, dgHeld), before, "the server owner")
	f.requireRefused(t, f.put(t, "user", peer.ID, 0, dgHeld), before, "user at an equal position")
	outsider := ts.CreateTestUser(t, "dgn"+uuid.NewString()[:8])
	f.requireRefused(t, f.put(t, "user", outsider.ID, 0, dgHeld), before, "a user who is not a member of the server")
}

func TestDelegated_HigherRole_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	higher := ts.CreateTestRole(t, f.serverID, "higher", 20, 0)
	equal := ts.CreateTestRole(t, f.serverID, "equal", 10, 0)
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "role", higher, 0, dgHeld), before, "role above the actor")
	f.requireRefused(t, f.put(t, "role", equal, 0, dgHeld), before, "role at the actor's own position")
	f.requireRefused(t, f.put(t, "role", f.mgrRole, 0, dgHeld), before, "the actor's own highest role")
}

// The actor holds a legacy bit-62 allow on the channel and no bit 30: a Has()
// entry check would read bit 62 as every permission and admit them. The bitwise
// check refuses, on upsert and on delete.
func TestDelegated_LegacyAdministratorAllowWithoutBit30_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, false)
	ts.CreateLegacyChannelOverride(t, f.channelID, "user", f.actor.ID, dgBit62, 0)
	ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, 0, dgHeld)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "role", f.lowRole, 0, 0), before, "upsert without bit 30")
	f.requireRefused(t, f.put(t, "role", f.lowRole, dgHeld, 0), before, "upsert without bit 30 (allow)")
	f.requireRefused(t, f.del(t, "role", f.lowRole), before, "delete without bit 30")

	// The write transaction strips bit 62 from every channel override row before
	// its own entry check, which would refuse here even under Has(). A
	// move_granted row is exempt from the strip, so the bit-62 allow survives to
	// the entry check: only the bitwise test refuses it.
	g := newDGFixture(t, ts, false)
	ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
			VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
			uuid.NewString(), g.channelID, g.actor.ID, dgBit62)
		return err
	})
	ts.CreateChannelOverride(t, g.channelID, "role", g.lowRole, 0, dgHeld)
	invalidatePermCache(t, ts, g.serverID, g.actor.ID)
	gBefore := g.rows(t)
	g.requireRefused(t, g.put(t, "role", g.lowRole, 0, 0), gBefore, "upsert, bit-62 allow that survives the strip")
	g.requireRefused(t, g.del(t, "role", g.lowRole), gBefore, "delete, bit-62 allow that survives the strip")
}

// ---- Part B ---------------------------------------------------------------

const (
	dgBit14   = int64(rbac.PermManageAllMessages) // dangerous (DangerousPermissions carries bit 14)
	dgMFACode = "123456"
	// dgPriorReadFragment is the pooled prior-row read's text, which carries
	// the move-grant flag the locked read does not: only the pool's read
	// matches it.
	dgPriorReadFragment = "= 'move_granted'\n\tFROM channel_permission_overrides\n\tWHERE channel_id = $1 AND target_type = $2 AND target_id = $3"
)

// putWithCode is f.put carrying an mfa_code, which chargeRoleGate would charge.
func (f dgFixture) putWithCode(t *testing.T, targetType, targetID string, allow, deny int64) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{"target_type": targetType, "target_id": targetID, "allow": bitsJSON(allow), "deny": bitsJSON(deny), "mfa_code": dgMFACode}
	return f.ts.DoRequest(http.MethodPut, channelOverridesPath(f.channelID), body, testhelpers.AuthHeaders(f.actor.AccessToken))
}

// storedRow is (allow, deny) of one row, and whether it exists.
func (f dgFixture) storedRow(t *testing.T, targetType, targetID string) (allow, deny int64, ok bool) {
	t.Helper()
	err := f.ts.DB.QueryRow(`SELECT allow, deny FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`, f.channelID, targetType, targetID).Scan(&allow, &deny)
	if err == sql.ErrNoRows {
		return 0, 0, false
	}
	require.NoError(t, err)
	return allow, deny, true
}

func (f dgFixture) budgetCharged(t *testing.T) bool {
	t.Helper()
	n, err := f.ts.Redis.Exists(context.Background(), stepup.DangerousActionBudget(f.ts.Redis).Key(f.actor.ID)).Result()
	require.NoError(t, err)
	return n == 1
}

// There is no seam on the router-built handler for PrepareCapture or
// chargeRoleGate, so this asserts through their observable side effects: the
// dangerous-action budget key (chargeRoleGate charges whenever mfa_code is
// present) and the transaction's first statement, the visibility advisory
// lock, which follows PrepareCapture and BeginTx. A pool refusal must touch
// neither, and its body must be byte-identical to every other refusal's.
// Kills: the pool pre-check removed or moved after chargeRoleGate (the key
// exists), or after BeginTx (the advisory lock is seen).
func TestDelegated_RefusalNeverCallsPrepareCapture_ByteIdentical(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)

	// CONTROL: an admitted write reaches the transaction and the budget.
	c := newDGFixture(t, ts, true)
	hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
	w := c.putWithCode(t, "role", c.everyoneRole, 0, dgHeld)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	seen, _ := hook.Report()
	require.Equal(t, 1, seen, "control: an admitted write takes the advisory lock")
	require.True(t, c.budgetCharged(t), "control: an admitted write with a code charges the budget")

	causes := map[string]func(f dgFixture) *httptest.ResponseRecorder{
		"R4, bit not held": func(f dgFixture) *httptest.ResponseRecorder {
			return f.putWithCode(t, "role", f.lowRole, dgUnheld, 0)
		},
		"R2, bit 30": func(f dgFixture) *httptest.ResponseRecorder {
			return f.putWithCode(t, "role", f.lowRole, dgBit30, 0)
		},
		"R7, higher role": func(f dgFixture) *httptest.ResponseRecorder {
			return f.putWithCode(t, "role", ts.CreateTestRole(t, f.serverID, "up", 20, 0), 0, dgHeld)
		},
		"R6, self": func(f dgFixture) *httptest.ResponseRecorder {
			return f.putWithCode(t, "user", f.actor.ID, 0, dgHeld)
		},
	}
	for name, do := range causes {
		f := newDGFixture(t, ts, true)
		before := f.rows(t)
		hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
		w := do(f)
		seen, _ := hook.Report()
		f.requireRefused(t, w, before, name)
		assert.Zero(t, seen, "%s: a pool refusal opens no transaction", name)
		assert.False(t, f.budgetCharged(t), "%s: a pool refusal charges no gate", name)
	}
	// An actor with no bit 30 at all is refused the same way.
	n := newDGFixture(t, ts, false)
	before := n.rows(t)
	hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
	w = n.putWithCode(t, "role", n.lowRole, 0, dgHeld)
	seen, _ = hook.Report()
	n.requireRefused(t, w, before, "no bit 30")
	assert.Zero(t, seen)
	assert.False(t, n.budgetCharged(t))
}

// A pool-side read failure refuses nothing: the transaction decides. The fault
// lands on the pooled prior-row read (hook.Report proves it fired). A valid
// edit is then written, and an invalid one is still refused, by the transaction.
// Kills: a pool read error mapped to a refusal or a 500.
func TestDelegated_PoolErrorFallsThrough(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)

	f := newDGFixture(t, ts, true)
	hook.Arm([]string{dgPriorReadFragment}, nil, stmthook.ErrInjected)
	w := f.put(t, "role", f.everyoneRole, 0, dgHeld)
	seen, _ := hook.Report()
	require.Equal(t, 1, seen, "the pooled prior read faulted")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_, deny, ok := f.storedRow(t, "role", f.everyoneRole)
	require.True(t, ok)
	assert.Equal(t, dgHeld, deny, "the transaction wrote the edit")

	g := newDGFixture(t, ts, true)
	before := g.rows(t)
	hook.Arm([]string{dgPriorReadFragment}, nil, stmthook.ErrInjected)
	w = g.put(t, "role", g.lowRole, dgUnheld, 0)
	seen, _ = hook.Report()
	require.Equal(t, 1, seen)
	g.requireRefused(t, w, before, "pool fault, then a write the transaction refuses (R4)")
}

// Bit 30 on channel A gives nothing on channel B of the same server.
// Kills: the entry check reading the server's or another channel's permissions.
func TestDelegated_OtherChannel_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	other := f
	other.channelID = ts.CreateTestChannel(t, f.serverID, "other-channel")
	ts.CreateChannelOverride(t, other.channelID, "role", f.lowRole, 0, dgHeld)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	before := other.rows(t)
	other.requireRefused(t, other.put(t, "role", f.everyoneRole, 0, dgHeld), before, "upsert on the other channel")
	other.requireRefused(t, other.del(t, "role", f.lowRole), before, "delete on the other channel")

	w := f.put(t, "role", f.everyoneRole, 0, dgHeld)
	assert.Equal(t, http.StatusOK, w.Code, "CONTROL: channel A still admits: %s", w.Body.String())
}

const dgSyncedBody = `{"error":"Channel permissions are synced with its category","permissions_synced":true}`

// A synced channel answers 409 on upsert and delete, and writes nothing.
// Kills: the synced check removed from the pool or the transaction path (the
// write lands); the 409 downgraded to the 403.
func TestDelegated_SyncedChannel_409(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, 0, dgHeld)
	category := rgCategory(t, ts.DB, f.serverID)
	_, err := ts.DB.Exec(`UPDATE channels SET group_id = $2, sync_permissions = TRUE WHERE id = $1`, f.channelID, category)
	require.NoError(t, err)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	before := f.rows(t)

	w := f.put(t, "role", f.everyoneRole, 0, dgHeld)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.JSONEq(t, dgSyncedBody, w.Body.String())
	w = f.del(t, "role", f.lowRole)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.JSONEq(t, dgSyncedBody, w.Body.String())
	assert.Equal(t, before, f.rows(t))
}

// Delete order: the delegated rules (403) first, then the temporary-grant 409,
// then the 404 for a missing row. RS5 and a foreign-server role are covered too.
// Kills: R1-R7 skipped on delete; the 409 before the 403; the temporary-grant
// 409 removed from the delegated delete; RS5 removed from the delete denial.
func TestDelegated_DeleteSameRules(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	tempRow := func(f dgFixture, userID string) {
		t.Helper()
		ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO channel_permission_overrides
				(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
				VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
				uuid.NewString(), f.channelID, userID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak))
			return err
		})
	}
	member := func(f dgFixture, position int) testhelpers.TestUser {
		u := ts.CreateTestUser(t, "dgm"+uuid.NewString()[:8])
		ts.AddMemberToServer(t, f.serverID, u.ID, "member")
		grantPermToUser(t, ts, f.serverID, u.ID, position, int64(rbac.BasePermissions))
		return u
	}

	t.Run("403 before 409: a temporary grant on a higher user", func(t *testing.T) {
		f := newDGFixture(t, ts, true)
		higher := member(f, 20)
		tempRow(f, higher.ID)
		before := f.rows(t)
		f.requireRefused(t, f.del(t, "user", higher.ID), before, "delete a temporary grant of a higher user")
	})
	t.Run("409 for a temporary grant on a lower user", func(t *testing.T) {
		f := newDGFixture(t, ts, true)
		low := member(f, 1)
		tempRow(f, low.ID)
		before := f.rows(t)
		w := f.del(t, "user", low.ID)
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		assert.Equal(t, before, f.rows(t))
	})
	t.Run("404 for a missing row, after the entry check", func(t *testing.T) {
		f := newDGFixture(t, ts, true)
		w := f.ts.DoRequest(http.MethodDelete, channelOverridePath(f.channelID, uuid.NewString()), nil, testhelpers.AuthHeaders(f.actor.AccessToken))
		assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		n := newDGFixture(t, ts, false) // no bit 30: 403 even for a missing row
		w = n.ts.DoRequest(http.MethodDelete, channelOverridePath(n.channelID, uuid.NewString()), nil, testhelpers.AuthHeaders(n.actor.AccessToken))
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Equal(t, dgRefusedBody, w.Body.String())
	})
	t.Run("RS5 on the delegated delete", func(t *testing.T) {
		f := newDGFixture(t, ts, true)
		ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, 0, dgHeld)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
		invalidatePermCache(t, ts, f.serverID, f.actor.ID)
		before := f.rows(t)
		w := f.del(t, "role", f.lowRole)
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.JSONEq(t, dgEnrollmentBody(), w.Body.String())
		assert.Equal(t, before, f.rows(t))
	})
	t.Run("a foreign-server role answers 403", func(t *testing.T) {
		f := newDGFixture(t, ts, true)
		otherOwner := ts.CreateTestUser(t, "dgf"+uuid.NewString()[:8])
		otherServer := ts.CreateTestServer(t, otherOwner.ID, "Foreign "+uuid.NewString()[:6])
		foreign := ts.CreateTestRole(t, otherServer, "foreign", 1, 0)
		ts.CreateChannelOverride(t, f.channelID, "role", foreign, 0, dgHeld)
		before := f.rows(t)
		f.requireRefused(t, f.del(t, "role", foreign), before, "delete a foreign role's row")
	})
}

func dgEnrollmentBody() string {
	return fmt.Sprintf(`{"error":%q,"mfa_enrollment_required":true}`, stepup.ErrMsgMFAEnrollmentRequired)
}

// RS5 at channel scope: an unenrolled actor on an enforcing server holds bit 30
// raw, but the mask withholds it, so the denial is the enrollment answer and not
// the generic 403. An enrolled actor is admitted.
// Kills: EnrollmentDenial(…, channelID, …, bit30) removed from the delegated
// entry denial (the body becomes the plain 403).
func TestDelegated_MFAEnrollmentRequiredAtChannelScope_Bit30(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	before := f.rows(t)
	w := f.put(t, "role", f.everyoneRole, 0, dgHeld)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.JSONEq(t, dgEnrollmentBody(), w.Body.String())
	assert.Equal(t, before, f.rows(t))

	e := newDGFixture(t, ts, true)
	testhelpers.SetServerMFAEnforcement(t, ts.DB, e.serverID, true)
	testhelpers.EnrollInlineTOTP(t, ts.DB, e.actor.ID)
	invalidatePermCache(t, ts, e.serverID, e.actor.ID)
	w = e.put(t, "role", e.everyoneRole, 0, dgHeld)
	assert.Equal(t, http.StatusOK, w.Code, "CONTROL: an enrolled actor is admitted: %s", w.Body.String())
}

// An unenrolled actor on an enforcing server never reaches R4 or R5 over HTTP.
// The actor holds the dangerous bit 14 raw (through a role), and bit 30 is
// itself in DangerousPermissions, so the masked entry check fails first and the
// answer is mfa_enrollment_required (RS5). The raw-vs-masked D-P16 cases are
// pinned by TestDelegatedOverrideDecision_Table. The enrolled control holds the
// same raw bit and the same override: its write passes, so the mask alone is
// what stopped the unenrolled actor.
// Kills: the mask removed from the entry check (the write lands for the
// unenrolled actor, or the plain 403 replaces the enrollment body).
func TestDelegated_UnenrolledActorStoppedAtMaskedEntry_RS5(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	setup := func(enrolled bool) dgFixture {
		f := newDGFixture(t, ts, true)
		_, err := ts.DB.Exec(`UPDATE roles SET permissions = permissions | $2 WHERE id = $1`, f.mgrRole, dgBit14)
		require.NoError(t, err)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
		if enrolled {
			testhelpers.EnrollInlineTOTP(t, ts.DB, f.actor.ID)
		}
		invalidatePermCache(t, ts, f.serverID, f.actor.ID)
		return f
	}

	f := setup(false)
	before := f.rows(t)
	w := f.put(t, "role", f.everyoneRole, 0, dgBit14)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.JSONEq(t, dgEnrollmentBody(), w.Body.String())
	assert.Equal(t, before, f.rows(t), "nothing written")

	e := setup(true)
	w = e.put(t, "role", e.everyoneRole, 0, dgBit14)
	require.Equal(t, http.StatusOK, w.Code, "CONTROL: enrolled, same raw bit, same write: %s", w.Body.String())
	_, deny, ok := e.storedRow(t, "role", e.everyoneRole)
	require.True(t, ok)
	assert.Equal(t, dgBit14, deny)
}

// A holder of server-scope bit 3 takes the pre-PR-2 path, with its old results.
// Kills: the server-manager path routed through R1-R7 (bit 3 allow refused by
// R2) or a foreign role's 400 turned into the delegated 403.
func TestServerManagerOverridePathUnchanged(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "dgso"+uuid.NewString()[:8])
	mgr := ts.CreateTestUser(t, "dgsm"+uuid.NewString()[:8])
	serverID := ts.CreateTestServer(t, owner.ID, "Manager "+uuid.NewString()[:6])
	channelID := ts.CreateTestChannel(t, serverID, "managed")
	ts.AddMemberToServer(t, serverID, mgr.ID, "member")
	grantPermToUser(t, ts, serverID, mgr.ID, 10, int64(rbac.BasePermissions|rbac.PermManageChannels))
	low := ts.CreateTestRole(t, serverID, "low", 1, 0)
	invalidatePermCache(t, ts, serverID, mgr.ID)
	put := func(targetID string, allow, deny int64) *httptest.ResponseRecorder {
		body := map[string]any{"target_type": "role", "target_id": targetID, "allow": bitsJSON(allow), "deny": bitsJSON(deny)}
		return ts.DoRequest(http.MethodPut, channelOverridesPath(channelID), body, testhelpers.AuthHeaders(mgr.AccessToken))
	}
	stored := func() [2]int64 {
		var a, d int64
		require.NoError(t, ts.DB.QueryRow(`SELECT allow, deny FROM channel_permission_overrides
			WHERE channel_id = $1 AND target_type = 'role' AND target_id = $2`, channelID, low).Scan(&a, &d))
		return [2]int64{a, d}
	}
	w := put(low, dgHeld, dgBit3)
	assert.Equal(t, http.StatusOK, w.Code, "a manager writes a bit-3 deny, which R2 would refuse a delegate: %s", w.Body.String())
	assert.Equal(t, [2]int64{dgHeld, dgBit3}, stored())
	w = put(low, dgBit3, 0)
	assert.Equal(t, http.StatusOK, w.Code, "a manager grants bit 3: %s", w.Body.String())
	assert.Equal(t, [2]int64{dgBit3, 0}, stored())

	foreignOwner := ts.CreateTestUser(t, "dgfo"+uuid.NewString()[:8])
	foreignServer := ts.CreateTestServer(t, foreignOwner.ID, "Foreign "+uuid.NewString()[:6])
	foreign := ts.CreateTestRole(t, foreignServer, "foreign", 1, 0)
	w = put(foreign, 0, dgHeld)
	assert.Equal(t, http.StatusBadRequest, w.Code, "the old 400 for a foreign role, not the delegated 403: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), "does not belong")

	w = put(low, dgUnheld, 0)
	assert.Equal(t, http.StatusForbidden, w.Code, "the old escalation check still refuses an unheld allow: %s", w.Body.String())
	assert.JSONEq(t, `{"error":"Cannot grant permissions you do not have"}`, w.Body.String(),
		"the server-manager path's own escalation body, not the delegated one")
	assert.Equal(t, [2]int64{dgBit3, 0}, stored(), "the refused write changed nothing")
}

// A delegated write that removes a member's VIEW purges their channel key state
// and records key_revocations, in the same transaction (I3).
// Kills: the delegated upsert bypassing withAuthorityCapture / FencePostStateLossTx.
func TestOverrideWriteStillRevokesKeys_DelegatedPath(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	victim := ts.CreateTestUser(t, "dgv"+uuid.NewString()[:8])
	ts.AddMemberToServer(t, f.serverID, victim.ID, "member")
	victimRole := grantPermToUser(t, ts, f.serverID, victim.ID, 1, int64(rbac.BasePermissions))
	_, err := ts.DB.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`, f.channelID, victim.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, f.channelID, victim.ID)
	require.NoError(t, err)
	count := func(query string) (n int) {
		require.NoError(t, ts.DB.QueryRow(query, f.channelID, victim.ID).Scan(&n))
		return n
	}
	require.Equal(t, 1, count(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`))

	w := f.put(t, "role", victimRole, 0, int64(rbac.PermViewTextChannels))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Zero(t, count(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`), "wrapped key purged")
	assert.Zero(t, count(`SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`), "pending request purged")
	var revocations int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, f.channelID).Scan(&revocations))
	assert.Equal(t, 1, revocations, "a revocation is recorded")
}

// Route parity (2.3 review). ChannelPermissionsWithCandidate cannot be given a
// candidate from this package (candidateOverride is unexported and export_test.go
// is outside the write grant), so the prediction is checked two ways: the
// expected post-write value is computed independently of the resolver (pre-write
// value with the denied held bit removed, restored by the delete), and the
// simulator's no-candidate fold over the route-written rows must equal the
// uncached resolve of the same state.
// Kills: the route writing a row other than the request's; the delegated write
// not changing the actor's resolved value.
func TestChannelOverrideRouteParity_StoredRowAndNilCandidateFold(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newDGFixture(t, ts, true)
	ctx := context.Background()
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	resolve := func() rbac.Permission {
		t.Helper()
		got, err := resolver.ResolveEffectivePermissionsUncached(ctx, f.serverID, f.actor.ID, f.channelID)
		require.NoError(t, err)
		sim, _, _, err := resolver.ChannelPermissionsWithCandidate(ctx, ts.DB, f.serverID, f.actor.ID, f.channelID, nil)
		require.NoError(t, err)
		assert.Equal(t, got, sim, "the simulator's fold agrees with the resolver on the stored rows")
		return got
	}
	// A second held role carries an ALLOW the actor holds only through it, so a
	// delete of that row is a loss and passes R5.
	heldB := grantPermToUser(t, ts, f.serverID, f.actor.ID, 4, 0)
	ts.CreateChannelOverride(t, f.channelID, "role", heldB, dgUnheld, 0)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	pre := resolve()
	require.True(t, pre&rbac.Permission(dgHeld) != 0 && pre&rbac.Permission(dgUnheld) != 0, "precondition: the actor holds both bits")

	w := f.put(t, "role", f.ownRole, 0, dgHeld)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	allow, deny, ok := f.storedRow(t, "role", f.ownRole)
	require.True(t, ok)
	assert.Equal(t, [2]int64{0, dgHeld}, [2]int64{allow, deny}, "the stored row is the request")
	afterUpsert := resolve()
	assert.Equal(t, pre&^rbac.Permission(dgHeld), afterUpsert, "post-write value is the prediction")

	w = f.del(t, "role", heldB)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_, _, ok = f.storedRow(t, "role", heldB)
	assert.False(t, ok, "the row is gone")
	assert.Equal(t, afterUpsert&^rbac.Permission(dgUnheld), resolve(), "post-delete value is the prediction")
}

// A delegated upsert that supersedes a move_granted temporary grant on a lower
// user: the code map (2.6) sends it through the superseded branch, which runs
// the same entry and R1-R7 on the unstripped state and then converts the row to
// a permanent one. Expected: 200, the row permanent, is_temporary cleared.
// Kills: the superseded branch skipping the delegated rules (a higher user's
// grant is then rewritten) or refusing every supersession.
func TestDelegated_SupersededTemporaryGrantUpsert(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	grant := int64(rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermSpeak)
	setup := func(position int) (dgFixture, testhelpers.TestUser) {
		f := newDGFixture(t, ts, false)
		f.channelID = ts.CreateVoiceChannel(t, f.serverID, "voice-"+uuid.NewString()[:6])
		ts.CreateChannelOverride(t, f.channelID, "role", f.mgrRole, dgBit30, 0)
		u := ts.CreateTestUser(t, "dgt"+uuid.NewString()[:8])
		ts.AddMemberToServer(t, f.serverID, u.ID, "member")
		grantPermToUser(t, ts, f.serverID, u.ID, position, int64(rbac.BasePermissions))
		ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO channel_permission_overrides
				(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
				VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`, uuid.NewString(), f.channelID, u.ID, grant)
			return err
		})
		invalidatePermCache(t, ts, f.serverID, f.actor.ID)
		return f, u
	}

	f, low := setup(1)
	w := f.put(t, "user", low.ID, 0, dgHeld)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var temp bool
	require.NoError(t, ts.DB.QueryRow(`SELECT is_temporary FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, f.channelID, low.ID).Scan(&temp))
	assert.False(t, temp, "the grant is now permanent")
	allow, deny, _ := f.storedRow(t, "user", low.ID)
	assert.Equal(t, [2]int64{0, dgHeld}, [2]int64{allow, deny})

	h, higher := setup(20)
	before := h.rows(t)
	h.requireRefused(t, h.put(t, "user", higher.ID, 0, dgHeld), before, "supersede a higher user's grant")
}

// A delegate who holds bit 30 on a voice channel but not Speak re-PUTs a live
// move grant's own bits (View Voice, Join, Speak) for an outranked user. The
// bits equal the stored row, so changed is empty, but the upsert would make
// the grant permanent: a supersession is a new grant, and R4 counts every bit
// of it. The control shows R4 refusing the same Speak to a user with no move
// grant. The pool refuses before any transaction; with the pool's prior read
// faulted, the transaction refuses on its own flag.
// Kills: R4 on changed alone for a supersession, on the pool (the advisory
// lock is seen) or in the transaction (the row turns permanent).
func TestDelegated_SupersedeTemporaryGrant_RequiresHoldingEveryBit(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	grant := int64(rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermSpeak)
	speak := int64(rbac.PermSpeak)
	member := func(f dgFixture, prefix string) testhelpers.TestUser {
		u := ts.CreateTestUser(t, prefix+uuid.NewString()[:8])
		ts.AddMemberToServer(t, f.serverID, u.ID, "member")
		grantPermToUser(t, ts, f.serverID, u.ID, 1, int64(rbac.BasePermissions))
		return u
	}
	setup := func() (dgFixture, testhelpers.TestUser, testhelpers.TestUser) {
		f := newDGFixture(t, ts, false)
		f.channelID = ts.CreateVoiceChannel(t, f.serverID, "voice-"+uuid.NewString()[:6])
		ts.CreateChannelOverride(t, f.channelID, "role", f.mgrRole, dgBit30, speak) // bit 30, Speak denied
		moved, other := member(f, "dgs"), member(f, "dgu")
		ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO channel_permission_overrides
				(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
				VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`, uuid.NewString(), f.channelID, moved.ID, grant)
			return err
		})
		invalidatePermCache(t, ts, f.serverID, f.actor.ID)
		return f, moved, other
	}
	temporary := func(f dgFixture, userID string) bool {
		var temp bool
		require.NoError(t, ts.DB.QueryRow(`SELECT is_temporary FROM channel_permission_overrides
			WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, f.channelID, userID).Scan(&temp))
		return temp
	}

	f, moved, other := setup()
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "user", other.ID, speak, 0), before, "CONTROL: Speak to a user with no move grant")
	hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
	w := f.put(t, "user", moved.ID, grant, 0)
	seen, _ := hook.Report()
	f.requireRefused(t, w, before, "re-PUT a move grant's bits without holding Speak")
	assert.Zero(t, seen, "the pool refused: no transaction opened")
	assert.True(t, temporary(f, moved.ID), "the move grant stays temporary")

	g, gMoved, _ := setup()
	gBefore := g.rows(t)
	hook.Arm([]string{dgPriorReadFragment}, nil, stmthook.ErrInjected)
	w = g.put(t, "user", gMoved.ID, grant, 0)
	seen, _ = hook.Report()
	require.Equal(t, 1, seen, "the pooled prior read faulted, so the transaction decided")
	g.requireRefused(t, w, gBefore, "the transaction: re-PUT a move grant's bits without holding Speak")
	assert.True(t, temporary(g, gMoved.ID), "the move grant stays temporary")
}

// A legacy channel-override allow of bit 62, with no bit 30, on an enforcing
// server, for an unenrolled actor. EnrollmentDenial reads raw bit 62 as every
// permission, but lacksBit30 does not, so enrolling would not admit the actor:
// the answer is the generic 403, never mfa_enrollment_required. The control is
// a real bit-30 allow, which still gets the enrollment answer on both routes.
// The transaction legs use a move_granted bit-62 row, which the inline strip
// leaves in place, and a stale cached bit 30 that lets the pool through, so
// authorizeDelegatedEntryTx answers (the advisory lock is seen).
// Kills: the enrollment answer offered on raw.Has(bit30) alone, on the pool
// or in the transaction, for the upsert or the delete.
func TestDelegated_LegacyBit62NoEnrollmentPrompt(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	enforcing := func(f dgFixture) dgFixture {
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
		ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, 0, dgHeld)
		invalidatePermCache(t, ts, f.serverID, f.actor.ID)
		return f
	}

	// CONTROL: a real bit-30 allow, unenrolled, enforcing.
	c := enforcing(newDGFixture(t, ts, true))
	cBefore := c.rows(t)
	w := c.put(t, "role", c.lowRole, 0, 0)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.JSONEq(t, dgEnrollmentBody(), w.Body.String(), "CONTROL: a real bit 30 earns the enrollment answer (upsert)")
	w = c.del(t, "role", c.lowRole)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.JSONEq(t, dgEnrollmentBody(), w.Body.String(), "CONTROL: a real bit 30 earns the enrollment answer (delete)")
	assert.Equal(t, cBefore, c.rows(t))

	// The pool: a stored legacy bit-62 allow on the actor's user row.
	f := newDGFixture(t, ts, false)
	ts.CreateLegacyChannelOverride(t, f.channelID, "user", f.actor.ID, dgBit62, 0)
	f = enforcing(f)
	before := f.rows(t)
	f.requireRefused(t, f.put(t, "role", f.lowRole, 0, 0), before, "pool upsert, legacy bit 62")
	f.requireRefused(t, f.del(t, "role", f.lowRole), before, "pool delete, legacy bit 62")
	testhelpers.EnrollInlineTOTP(t, ts.DB, f.actor.ID)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	f.requireRefused(t, f.put(t, "role", f.lowRole, 0, 0), before, "enrolled: the prompt would have been false")

	// The transaction: a move_granted bit-62 allow survives the strip.
	g := newDGFixture(t, ts, false)
	ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
			VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
			uuid.NewString(), g.channelID, g.actor.ID, dgBit62)
		return err
	})
	g = enforcing(g)
	gBefore := g.rows(t)
	staleBit30 := func() {
		invalidatePermCache(t, ts, g.serverID, g.actor.ID)
		testhelpers.PublishPermissionCache(t, ts.Redis, g.serverID, g.actor.ID, g.channelID,
			rbac.BasePermissions|rbac.PermManageChannelPermissions)
	}
	for name, do := range map[string]func() *httptest.ResponseRecorder{
		"transaction upsert, bit-62 row that survives the strip": func() *httptest.ResponseRecorder { return g.put(t, "role", g.lowRole, 0, 0) },
		"transaction delete, bit-62 row that survives the strip": func() *httptest.ResponseRecorder { return g.del(t, "role", g.lowRole) },
	} {
		staleBit30()
		hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
		w := do()
		seen, _ := hook.Report()
		require.Equal(t, 1, seen, "%s: the stale cache let the pool through", name)
		g.requireRefused(t, w, gBefore, name)
	}
}

// ---- AssignRole: a role's channel override allows (#477, #2723) -------------
//
// authorizeRoleMutationTx's subset check reads only roles.permissions, so a
// role with permissions = 0 passes it while its channel override allows hand
// the assignee bits inside channels. AssignRole now also requires the actor to
// hold, on each channel, every bit the role's override allows there.

// dgMentionEveryone is a text-channel bit outside BasePermissions that the MFA
// mask never withholds: an unenrolled actor on an enforcing server still lacks
// it only because no role grants it.
const dgMentionEveryone = int64(rbac.PermMentionEveryone)

// dgEscalationBody is the server-level escalation refusal, byte for byte.
var dgEscalationBody = `{"error":"Cannot grant permissions you do not have"}`

// newDGAssignFixture is newDGFixture whose actor also holds server-scope Manage
// Roles Assign (a position-5 role), plus a member with no roles of their own
// to receive assignments. lowRole (position 1) is below the actor.
func newDGAssignFixture(t *testing.T, ts *testhelpers.TestServer) (dgFixture, testhelpers.TestUser) {
	t.Helper()
	f := newDGFixture(t, ts, true)
	grantPermToUser(t, ts, f.serverID, f.actor.ID, 5, int64(rbac.PermManageRolesAssign))
	other := ts.CreateTestUser(t, "dgm"+strings.ReplaceAll(uuid.NewString(), "-", "")[:10])
	ts.AddMemberToServer(t, f.serverID, other.ID, "member")
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	return f, other
}

func (f dgFixture) assign(t *testing.T, token, userID, roleID string) *httptest.ResponseRecorder {
	t.Helper()
	return f.ts.DoRequest(http.MethodPost, assignRolePath(f.serverID, userID),
		map[string]string{"role_id": roleID}, testhelpers.AuthHeaders(token))
}

func (f dgFixture) holdsRole(t *testing.T, userID, roleID string) bool {
	t.Helper()
	var held bool
	require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM member_roles
		WHERE server_id = $1 AND user_id = $2 AND role_id = $3)`, f.serverID, userID, roleID).Scan(&held))
	return held
}

// requireAssignRefused asserts the escalation 403 and that no member_roles row
// was written.
func (f dgFixture) requireAssignRefused(t *testing.T, w *httptest.ResponseRecorder, userID, roleID, what string) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, w.Code, "%s: %s", what, w.Body.String())
	assert.Equal(t, dgEscalationBody, w.Body.String(), "%s: the refusal body", what)
	assert.False(t, f.holdsRole(t, userID, roleID), "%s: a member_roles row was written", what)
}

func (f dgFixture) requireAssigned(t *testing.T, w *httptest.ResponseRecorder, userID, roleID, what string) {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, "%s: %s", what, w.Body.String())
	assert.True(t, f.holdsRole(t, userID, roleID), "%s: no member_roles row", what)
}

// The Codex finding, end to end: the delegate plants an allow of a bit they
// hold on an unassigned lower role, loses the bit, then assigns the role to
// themself to get it back through the override.
func TestAssignRole_SelfAssignPlantedChannelAllowAfterLosingIt_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f, _ := newDGAssignFixture(t, ts)
	pRole := grantPermToUser(t, ts, f.serverID, f.actor.ID, 4, dgMentionEveryone)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)

	w := f.put(t, "role", f.lowRole, dgMentionEveryone, 0)
	require.Equal(t, http.StatusOK, w.Code, "plant the allow: %s", w.Body.String())

	_, err := ts.DB.Exec(`UPDATE roles SET permissions = 0 WHERE id = $1`, pRole)
	require.NoError(t, err)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)

	f.requireAssignRefused(t, f.assign(t, f.actor.AccessToken, f.actor.ID, f.lowRole), f.actor.ID, f.lowRole,
		"self-assign the role carrying the planted allow")
}

// The pre-existing gap (#2723): the actor assigns another member a role whose
// channel override allows a bit the actor does not hold.
func TestAssignRole_ChannelAllowActorLacks_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f, other := newDGAssignFixture(t, ts)
	ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, dgUnheld, 0)
	f.requireAssignRefused(t, f.assign(t, f.actor.AccessToken, other.ID, f.lowRole), other.ID, f.lowRole,
		"assign a role whose channel allow the actor lacks")
}

// A role's row on a linked chat confers nothing (#467 I1), so AssignRole's
// channel half must not count it. The control plants the same row on an
// ordinary text channel and is refused. PR 569 review, Codex.
func TestAssignRole_DeadLinkedChatRoleRowConfersNothing_Allowed(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f, other := newDGAssignFixture(t, ts)
	chat := rgLinkedChat(t, ts, f.serverID)
	ts.CreateLegacyChannelOverride(t, chat, "role", f.lowRole, dgBit62|dgUnheld, 0)
	f.requireAssigned(t, f.assign(t, f.actor.AccessToken, other.ID, f.lowRole), other.ID, f.lowRole,
		"a dead linked-chat row confers nothing")

	g, otherG := newDGAssignFixture(t, ts)
	ts.CreateLegacyChannelOverride(t, g.channelID, "role", g.lowRole, dgBit62|dgUnheld, 0)
	g.requireAssignRefused(t, g.assign(t, g.actor.AccessToken, otherG.ID, g.lowRole), otherG.ID, g.lowRole,
		"the same row on a text channel still confers ManageAllMessages")
}

func TestAssignRole_ChannelAllowsActorHolds_Allowed(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f, other := newDGAssignFixture(t, ts)
	second := ts.CreateTestChannel(t, f.serverID, "second-channel")
	ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, dgHeld, 0)
	ts.CreateChannelOverride(t, second, "role", f.lowRole, dgHeld|int64(rbac.PermSendMessages), 0)
	f.requireAssigned(t, f.assign(t, f.actor.AccessToken, other.ID, f.lowRole), other.ID, f.lowRole,
		"assign a role whose channel allows the actor holds")
}

func TestAssignRole_OwnerAssignsChannelAllow_Allowed(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f, other := newDGAssignFixture(t, ts)
	ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, dgUnheld|dgMentionEveryone, 0)
	f.requireAssigned(t, f.assign(t, f.owner.AccessToken, other.ID, f.lowRole), other.ID, f.lowRole,
		"the owner assigns a role with channel allows")
}

func TestAssignRole_DenyOnlyChannelOverride_Allowed(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f, other := newDGAssignFixture(t, ts)
	ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, 0, dgUnheld)
	f.requireAssigned(t, f.assign(t, f.actor.AccessToken, other.ID, f.lowRole), other.ID, f.lowRole,
		"assign a role whose channel override only denies")
}

// A legacy channel-override bit-62 allow on the actor covers no other bit: not
// through Has, and not through the MFA mask, which would expand a bit 62 into
// every non-dangerous concrete bit for an unenrolled actor on an enforcing
// server.
func TestAssignRole_LegacyChannelBit62DoesNotCoverAllow_Refused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f, other := newDGAssignFixture(t, ts)
	ts.CreateLegacyChannelOverride(t, f.channelID, "user", f.actor.ID, dgBit62, 0)
	ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, dgUnheld, 0)
	invalidatePermCache(t, ts, f.serverID, f.actor.ID)
	f.requireAssignRefused(t, f.assign(t, f.actor.AccessToken, other.ID, f.lowRole), other.ID, f.lowRole,
		"legacy bit 62 held, the role allows an unheld bit")

	g, gOther := newDGAssignFixture(t, ts)
	testhelpers.SetServerMFAEnforcement(t, ts.DB, g.serverID, true)
	ts.CreateLegacyChannelOverride(t, g.channelID, "user", g.actor.ID, dgBit62, 0)
	ts.CreateChannelOverride(t, g.channelID, "role", g.lowRole, dgMentionEveryone, 0)
	invalidatePermCache(t, ts, g.serverID, g.actor.ID)
	g.requireAssignRefused(t, g.assign(t, g.actor.AccessToken, gOther.ID, g.lowRole), gOther.ID, g.lowRole,
		"enforcing server, unenrolled actor, legacy bit 62 held, the role allows a non-dangerous unheld bit")
}

// The channel half is refused on the pool, before the transaction opens
// (#2721 F2): an assigner who passes the server-level pre-check but lacks one
// of the role's channel allows never takes the server's advisory lock. The
// control is an assignment whose channel allow the actor holds, which reaches
// the transaction.
// Kills: preCheckRoleChannelConferrals removed from AssignRole (the 403 still
// comes, from the in-transaction check, but only after the advisory lock).
func TestAssignRole_ChannelConferralRefusal_TakesNoAdvisoryLock(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)

	c, cOther := newDGAssignFixture(t, ts)
	ts.CreateChannelOverride(t, c.channelID, "role", c.lowRole, dgHeld, 0)
	hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
	w := c.assign(t, c.actor.AccessToken, cOther.ID, c.lowRole)
	seen, _ := hook.Report()
	c.requireAssigned(t, w, cOther.ID, c.lowRole, "control: the actor holds the role's channel allow")
	require.Equal(t, 1, seen, "control: an admitted assignment takes the advisory lock")

	f, other := newDGAssignFixture(t, ts)
	ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, dgUnheld, 0)
	hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
	w = f.assign(t, f.actor.AccessToken, other.ID, f.lowRole)
	seen, _ = hook.Report()
	f.requireAssignRefused(t, w, other.ID, f.lowRole, "the actor lacks the role's channel allow")
	assert.Zero(t, seen, "a refused channel conferral takes no advisory lock")
}

// The same refusal on a server past the presence capture bound
// (presenceCaptureMaxChannels, 64 occupied voice channels) and on a quiet one:
// both 403 with the identical body and nothing written. The owner's admitted
// assignment shows the bound is really crossed on the busy server (500,
// capture_channel_limit), so the equal refusals are not two requests that
// simply never reached PrepareCapture.
// Kills: preCheckRoleChannelConferrals removed (the busy server's refusal
// becomes PrepareCapture's 500, disclosing voice occupancy, #2721 F3).
func TestAssignRole_ChannelConferralRefusal_StatusDoesNotDiscloseVoiceOccupancy(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	quiet, quietOther := newDGAssignFixture(t, ts)
	busy, busyOther := newDGAssignFixture(t, ts)
	(&denialFixture{ts: ts, serverID: quiet.serverID}).seedOccupiedVoiceChannels(t, 1)
	(&denialFixture{ts: ts, serverID: busy.serverID}).seedOccupiedVoiceChannels(t, presenceCaptureFanOutBound+1)
	for _, f := range []dgFixture{quiet, busy} {
		ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, dgUnheld, 0)
	}

	logs := ts.CaptureLogs(t)
	ownerAssign := func(f dgFixture, target testhelpers.TestUser) *httptest.ResponseRecorder {
		plain := ts.CreateTestRole(t, f.serverID, "plain-"+uuid.NewString()[:8], 1, 0)
		return f.assign(t, f.owner.AccessToken, target.ID, plain)
	}
	quietOwner := ownerAssign(quiet, quietOther)
	require.Equal(t, http.StatusOK, quietOwner.Code, "control: quiet server: %s", quietOwner.Body.String())
	busyOwner := ownerAssign(busy, busyOther)
	require.Equal(t, http.StatusInternalServerError, busyOwner.Code,
		"control: the busy server must cross the capture bound: %s", busyOwner.Body.String())
	require.Contains(t, logs.String(), "capture_channel_limit", "control: the capture bound refused it")

	quietRec := quiet.assign(t, quiet.actor.AccessToken, quietOther.ID, quiet.lowRole)
	busyRec := busy.assign(t, busy.actor.AccessToken, busyOther.ID, busy.lowRole)
	quiet.requireAssignRefused(t, quietRec, quietOther.ID, quiet.lowRole, "below the capture bound")
	busy.requireAssignRefused(t, busyRec, busyOther.ID, busy.lowRole, "above the capture bound")
	assert.Equal(t, quietRec.Body.String(), busyRec.Body.String(), "byte-identical refusals")
}

// Security#71 F3: UpdateRole's any-rank 403 comes from the pooled pre-check,
// before presence capture, so it is the same below and above the capture
// bound. A non-admin Manage Roles holder clears 35 on a role storing 20|35, on
// a quiet server and on one past presenceCaptureMaxChannels: both get the
// identical any-rank body and the role keeps its bits. The owner's permissions
// PATCH, the same write path, shows the bound is really crossed on the busy
// server (500, capture_channel_limit).
// Kills: the any-rank branch dropped from preCheckRoleMutation (the busy
// server's refusal becomes PrepareCapture's 500, disclosing voice occupancy).
func TestAnyRankVerdict_UpdateRoleRefusalDoesNotDiscloseVoiceOccupancy(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	quiet := newARFixture(t, ts, false)
	busy := newARFixture(t, ts, false)
	(&denialFixture{ts: ts, serverID: quiet.serverID}).seedOccupiedVoiceChannels(t, 1)
	(&denialFixture{ts: ts, serverID: busy.serverID}).seedOccupiedVoiceChannels(t, presenceCaptureFanOutBound+1)

	logs := ts.CaptureLogs(t)
	quietOwner := quiet.patchRole(quiet.owner.AccessToken, quiet.role(t, 0, 0), arBit18)
	require.Equal(t, http.StatusOK, quietOwner.Code, "control: quiet server: %s", quietOwner.Body.String())
	busyOwner := busy.patchRole(busy.owner.AccessToken, busy.role(t, 0, 0), arBit18)
	require.Equal(t, http.StatusInternalServerError, busyOwner.Code,
		"control: the busy server must cross the capture bound: %s", busyOwner.Body.String())
	require.Contains(t, logs.String(), "capture_channel_limit", "control: the capture bound refused it")

	logs = ts.CaptureLogs(t)
	quietRole, busyRole := quiet.role(t, arMovePair, 0), busy.role(t, arMovePair, 0)
	quietRec := quiet.patchRole(quiet.mgr.AccessToken, quietRole, arBit20)
	busyRec := busy.patchRole(busy.mgr.AccessToken, busyRole, arBit20)
	arRequireBody(t, quietRec, http.StatusForbidden, arAnyRankBody(arBit35))
	arRequireBody(t, busyRec, http.StatusForbidden, arAnyRankBody(arBit35))
	assert.Equal(t, quietRec.Body.String(), busyRec.Body.String(), "byte-identical refusals")
	assert.Equal(t, [2]int64{arMovePair, 0}, quiet.roleBits(t, quietRole), "nothing written")
	assert.Equal(t, [2]int64{arMovePair, 0}, busy.roleBits(t, busyRole), "nothing written")
	assert.NotContains(t, logs.String(), "capture_channel_limit", "no request crossed the capture bound")
}

// dgRoleChannelAllowsFragment is in roleChannelOverrideAllowsQuery alone, the
// role-override read of the channel-conferral pre-check and of the
// transaction's check.
const dgRoleChannelAllowsFragment = "SELECT o.channel_id, o.allow"

// The pooled pre-check fails open: a fault on its role-override read sends the
// assignment to the transaction, where requireRoleChannelConferralsHeldTx
// decides. An armed stmthook fires once, at the first matching statement, and
// the pre-check's read precedes the transaction's, so only the pooled read is
// faulted. Lacking the role's channel allow is still the escalation 403 with
// nothing written; holding it is a 200.
// Kills: requireRoleChannelConferralsHeldTx removed from AssignRole's write
// (the refused assignment lands); the pre-check's read error returned instead
// of falling through (both assignments answer 500).
func TestAssignRole_ChannelConferralPreCheckFaultFallsThroughToTransaction(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)

	for _, tc := range []struct {
		name  string
		allow int64
		held  bool
	}{
		{name: "the actor lacks the role's channel allow", allow: dgUnheld},
		{name: "the actor holds the role's channel allow", allow: dgHeld, held: true},
	} {
		f, other := newDGAssignFixture(t, ts)
		ts.CreateChannelOverride(t, f.channelID, "role", f.lowRole, tc.allow, 0)
		hook.Arm([]string{dgRoleChannelAllowsFragment}, nil, stmthook.ErrInjected)
		w := f.assign(t, f.actor.AccessToken, other.ID, f.lowRole)
		seen, _ := hook.Report()
		require.Equal(t, 1, seen, "%s: the pre-check's read faulted", tc.name)
		if tc.held {
			f.requireAssigned(t, w, other.ID, f.lowRole, tc.name)
			continue
		}
		f.requireAssignRefused(t, w, other.ID, f.lowRole, tc.name)
	}
}

// A role-granted Administrator holds every bit (Mark, 2026-12-02), so it may
// assign a lower role with permissions = 0 whose channel override allows bit
// 30, which it does not hold literally. Unenrolled on an MFA-enforcing server
// the mask clears bit 62 and withholds bit 30, so the same assignment is the
// escalation 403 and nothing is written.
// Kills: the Administrator skip removed from roleChannelConferralsHeld (the
// first assignment is refused); the skip reading an unmasked value (the
// second is admitted).
func TestAssignRole_AdministratorCoversChannelAllow(t *testing.T) {
	for _, enforcing := range []bool{false, true} {
		t.Run(fmt.Sprintf("enforcing=%v", enforcing), func(t *testing.T) {
			ts, admin, target, serverID := setupAdministratorAndTarget(t)
			channelID := ts.CreateTestChannel(t, serverID, "admin-conferral")
			roleID := ts.CreateTestRole(t, serverID, "low-"+uuid.NewString()[:8], 1, 0)
			ts.CreateChannelOverride(t, channelID, "role", roleID, dgBit30, 0)
			if enforcing {
				testhelpers.SetServerMFAEnforcement(t, ts.DB, serverID, true)
			}
			invalidatePermCache(t, ts, serverID, admin.ID)
			f := dgFixture{ts: ts, serverID: serverID}
			w := f.assign(t, admin.AccessToken, target.ID, roleID)
			if enforcing {
				f.requireAssignRefused(t, w, target.ID, roleID, "an unenrolled Administrator, enforcing server")
				return
			}
			f.requireAssigned(t, w, target.ID, roleID, "a role-granted Administrator")
		})
	}
}

// dgMFAReadFragment is in every policy-P1 enrollment read (stepup's
// inlineMFAMethodsSQL), the statement MaskFor issues on every resolve and
// EnrollmentDenial issues on every denial.
const dgMFAReadFragment = "FROM user_mfa_webauthn WHERE user_id = $1"

// countMFAReads arms hook to count, up to three, the P1 enrollment reads
// issued for userID by the next request.
func countMFAReads(hook *stmthook.Hook, userID string) {
	hook.ArmArg([]string{dgMFAReadFragment, dgMFAReadFragment, dgMFAReadFragment}, userID, nil, nil)
}

// dgMembershipFragment is the resolver's membership check, the first
// statement of the bit-30 probe on a delegated refusal.
const dgMembershipFragment = "FROM server_members WHERE server_id = $1 AND user_id = $2"

// The bit-30 entry probe (enrollmentCouldGrantManagePermissions) resolves raw
// permissions without the MFA mask, so a member who lacks bit 30 on the
// channel is refused the same way, with the probe reading no enrollment,
// whether or not the server enforces MFA. On this refusal the statements run:
// the server-scope bit-3 check (whose masked resolve reads enrollment on every
// server, MaskFor's equal work), EnrollmentDenial's server-scope check (one
// enrollment read, every time, A.7), then the probe, which starts with the
// membership check. The hook counts an enrollment read, that membership check,
// and an enrollment read after it: 3 means the probe read enrollment.
//
// Why 2 is the expected count with enforcement off as well as on: the first
// fragment always has a match before the probe, because EnrollmentDenial's
// server-scope check (readEnrollmentDenialState) reads enrollment on every
// denial whatever the server's setting (A.7), and the masked bit-3 resolve
// may match it earlier. The second fragment is the probe's
// own membership check, the first one after either read. Nothing on this
// refusal reads enrollment after the probe starts, so the third never matches
// unless the probe reads it. The probe is unexported and this package's tests
// have no seam to call it, so the resolver it calls is measured directly in
// TestRawChannelPermissions_MatchesCandidateBeforeRaw (zero enrollment reads);
// this test pins that the probe is wired to that resolver on the real route.
// Kills: the probe resolving through ChannelPermissionsWithCandidate, whose
// MaskFor reads enrollment after the membership check on an enforcing server.
func TestDelegated_RawBit30Probe_SameReadsWithAndWithoutMFAEnforcement(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)

	bodies := map[bool]string{}
	for _, enforcing := range []bool{false, true} {
		f := newDGFixture(t, ts, false)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, enforcing)
		invalidatePermCache(t, ts, f.serverID, f.actor.ID)
		before := f.rows(t)
		f.requireRefused(t, f.put(t, "role", f.lowRole, 0, dgHeld), before, "warm the permission cache")

		hook.ArmArg([]string{dgMFAReadFragment, dgMembershipFragment, dgMFAReadFragment}, f.actor.ID, nil, nil)
		w := f.put(t, "role", f.lowRole, 0, dgHeld)
		seen, _ := hook.Report()
		f.requireRefused(t, w, before, fmt.Sprintf("enforcing=%v", enforcing))
		assert.Equal(t, 2, seen,
			"enforcing=%v: an enrollment read, then the probe, and no enrollment read in the probe", enforcing)
		bodies[enforcing] = w.Body.String()
	}
	assert.Equal(t, bodies[false], bodies[true], "the refusal is identical with and without enforcement")
}

// RawChannelPermissions is ChannelPermissionsWithCandidate's beforeRaw for a
// nil candidate, for every persona the probes ask about: the owner, a
// role-granted Administrator, a member with a channel allow, a member with a
// legacy channel bit-62 allow, and a non-member. It reads no enrollment, even
// on an enforcing server.
// Kills: the raw resolver drifting from the masked one's raw half (the owner
// or Administrator bypass, the override fold), or reading the mask.
func TestRawChannelPermissions_MatchesCandidateBeforeRaw(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newDGFixture(t, ts, true)
	testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	ctx := context.Background()

	admin := ts.CreateTestUser(t, "dgad"+uuid.NewString()[:8])
	ts.AddMemberToServer(t, f.serverID, admin.ID, "member")
	grantPermToUser(t, ts, f.serverID, admin.ID, 4, dgBit62)
	legacy := ts.CreateTestUser(t, "dgle"+uuid.NewString()[:8])
	ts.AddMemberToServer(t, f.serverID, legacy.ID, "member")
	ts.CreateLegacyChannelOverride(t, f.channelID, "user", legacy.ID, dgBit62, 0)
	outsider := ts.CreateTestUser(t, "dgou"+uuid.NewString()[:8])

	for name, userID := range map[string]string{
		"owner": f.owner.ID, "administrator": admin.ID, "channel allow": f.actor.ID, "legacy bit 62": legacy.ID,
	} {
		want, _, _, err := resolver.ChannelPermissionsWithCandidate(ctx, ts.DB, f.serverID, userID, f.channelID, nil)
		require.NoError(t, err, name)
		countMFAReads(hook, userID)
		got, err := resolver.RawChannelPermissions(ctx, hookedDB, f.serverID, userID, f.channelID)
		reads, _ := hook.Report()
		require.NoError(t, err, name)
		assert.Equal(t, want, got, "%s: the raw value", name)
		assert.Zero(t, reads, "%s: no enrollment read", name)
	}
	_, err := resolver.RawChannelPermissions(ctx, ts.DB, f.serverID, outsider.ID, f.channelID)
	assert.ErrorIs(t, err, rbac.ErrNotMember, "a non-member")
}
