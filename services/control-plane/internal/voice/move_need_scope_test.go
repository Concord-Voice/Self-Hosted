//go:build integration

package voice_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// Move Members and Revoke Temporary Access test the rank need on the channel
// the request names, not only somewhere. These cases
// give the delegate "Move any rank" on one channel and Move Members alone on
// another, and aim at a senior target, so the need is the any-rank bit.

const moveAnyRank = int64(rbac.PermMoveMembers | rbac.PermMoveMembersAnyRank)

// seniorTarget adds a member whose role sits above the delegate's.
func (f delegateFixture) seniorTarget(t *testing.T, tag string) testhelpers.TestUser {
	t.Helper()
	senior := f.ts.CreateTestUser(t, tag+"_senior")
	f.ts.AddMemberToServer(t, f.serverID, senior.ID, roleMember)
	f.ts.AssignRoleToUser(t, f.serverID, senior.ID, f.ts.CreateTestRole(t, f.serverID, "Senior", 10, 0))
	return senior
}

// The refuse-only preflights test the need on the named channel, so a senior
// target on a channel where the delegate holds Move alone is the hierarchy 403
// before any transaction begins. The delegate holds the need on another
// channel, so the pool rank step passes and only the preflight can refuse. The
// transaction would give the same 403, so only the BeginTx count tells the two
// apart. The controls name the channel that holds the need and reach the
// transaction.
func TestMove_NeedPreflightRefusesBeforeBeginTx(t *testing.T) {
	f := newDelegateFixture(t, "mnpf")
	anyRank := f.voiceChannel(t, "mnpf-any")
	moveOnly := f.voiceChannel(t, "mnpf-move")
	f.ts.CreateChannelOverride(t, anyRank, "user", f.delegate.ID, moveAnyRank, 0)
	f.allowMove(t, moveOnly)
	senior := f.seniorTarget(t, "mnpf")
	seedTempGrant(t, f.ts, f.serverID, moveOnly, senior.ID)
	seedTempGrant(t, f.ts, f.serverID, anyRank, senior.ID)
	router, counter, _ := countingHandler(t, f.ts)

	for _, call := range []moderationCall{
		{"move", http.MethodPost, pathMove, map[string]string{"target_channel_id": moveOnly}},
		{"revoke", http.MethodDelete, pathTempAccess, map[string]string{"channel_id": moveOnly}},
	} {
		t.Run(call.name, func(t *testing.T) {
			counter.n.Store(0)
			code, body := doModeration(t, router, f.delegate.ID, f.serverID, senior.ID, call)
			assert.Equal(t, http.StatusForbidden, code, body)
			assert.JSONEq(t, hierarchyBody, body)
			assert.Zero(t, counter.n.Load(), "the preflight refuses before BeginTx")
		})
	}
	assert.True(t, tempOverrideExists(t, f.ts.DB, moveOnly, senior.ID), "a refused revoke leaves the grant")

	for _, call := range []moderationCall{
		{"control: move", http.MethodPost, pathMove, map[string]string{"target_channel_id": anyRank}},
		{"control: revoke", http.MethodDelete, pathTempAccess, map[string]string{"channel_id": anyRank}},
	} {
		t.Run(call.name, func(t *testing.T) {
			counter.n.Store(0)
			code, body := doModeration(t, router, f.delegate.ID, f.serverID, senior.ID, call)
			assert.Positive(t, counter.n.Load(), "the channel that holds the need reaches the transaction: %d %s", code, body)
		})
	}
}

// The transactions decide from fresh permissions and require the need on the
// named channel: a stale cached "Move any rank" passes the refuse-only
// preflight, and the transaction still refuses the senior target with the
// hierarchy 403 on the move's destination and on the revoked channel. The
// destination is visible to the target, so the move writes no temporary grant
// and the grant transaction cannot refuse in its place. The control holds the
// need in the database and both requests succeed.
func TestMove_NeedTransactionRequiresNeedOnChannel(t *testing.T) {
	for _, stale := range []bool{false, true} {
		name := "control: need held on the channel"
		if stale {
			name = "stale cached need"
		}
		t.Run(name, func(t *testing.T) {
			f := newDelegateFixture(t, "mntx")
			src := f.voiceChannel(t, "mntx-src")
			dest := f.voiceChannel(t, "mntx-dest")
			revoked := f.voiceChannel(t, "mntx-revoked")
			f.ts.CreateChannelOverride(t, src, "user", f.delegate.ID, moveAnyRank, 0)
			senior := f.seniorTarget(t, "mntx")
			joinVoice(t, f.ts, src, senior.ID)
			seedOutboxVoiceSession(t, f.ts, src, senior.ID)
			seedTempGrant(t, f.ts, f.serverID, revoked, senior.ID)

			named := []string{dest, revoked}
			if !stale {
				for _, ch := range named {
					f.ts.CreateChannelOverride(t, ch, "user", f.delegate.ID, moveAnyRank, 0)
				}
			} else {
				ctx := context.Background()
				log := logger.New("test")
				cache := rbac.NewPermissionCache(f.ts.Redis)
				resolver := rbac.NewResolver(f.ts.DB, cache, log)
				tags := testhelpers.SeedPermissionGenerations(t, f.ts.Redis, f.serverID, f.delegate.ID)
				for _, ch := range named {
					f.allowMove(t, ch)
					fresh, err := resolver.ResolveEffectivePermissionsUncached(ctx, f.serverID, f.delegate.ID, ch)
					require.NoError(t, err)
					require.False(t, fresh.Has(rbac.PermMoveMembersAnyRank), "the database holds Move alone")
					require.NoError(t, cache.Set(ctx, f.serverID, f.delegate.ID, ch, fresh|rbac.PermMoveMembersAnyRank, tags))
					cached, err := resolver.GetEffectivePermissions(ctx, f.serverID, f.delegate.ID, ch)
					require.NoError(t, err)
					require.True(t, cached.Has(rbac.PermMoveMembersAnyRank), "the preflight reads the stale need")
				}
			}

			code, body := f.move(t, f.delegate, senior.ID, dest)
			if stale {
				assert.Equal(t, http.StatusForbidden, code, body)
				assert.JSONEq(t, hierarchyBody, body)
			} else {
				assert.Equal(t, http.StatusOK, code, body)
			}
			assert.False(t, moveTempOverrideExists(t, f.ts, dest, senior.ID), "the destination needs no grant")

			w := f.revoke(t, f.delegate, senior.ID, revoked)
			if stale {
				assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
				assert.JSONEq(t, hierarchyBody, w.Body.String())
				assert.True(t, tempOverrideExists(t, f.ts.DB, revoked, senior.ID), "a refused revoke leaves the grant")
				return
			}
			assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.False(t, tempOverrideExists(t, f.ts.DB, revoked, senior.ID))
		})
	}
}
