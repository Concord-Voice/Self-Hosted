//go:build integration

package rbac_test

// #452 PR 2, task 2.8 part A: the delegated-override attack tests, driven over
// HTTP through the real router. An actor holds Manage Permissions (bit 30) on
// one channel through a channel override, and no server-scope Manage Channels
// (bit 3). Every refusal must be the byte-identical 403 body and leave the
// channel's override rows exactly as they were.

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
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
