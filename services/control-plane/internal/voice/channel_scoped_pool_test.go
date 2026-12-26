//go:build integration

package voice_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// #477 re-review round 3: the pooled bit-62 strip (poolHasVoiceModPerms,
// row 8) and the hierarchy read failures (row 12), on a pool that counts
// transactions and can fail one chosen statement.

var errInjectedVoiceRead = errors.New("injected voice read fault")

// queryFault fails the nth statement whose text contains fragment, once.
type queryFault struct {
	mu       sync.Mutex
	fragment string
	n, seen  int
	// atBegin is seen when the first transaction began: the matches on the pool.
	atBegin int
	begun   bool
}

func (f *queryFault) arm(fragment string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fragment, f.n, f.seen, f.atBegin, f.begun = fragment, n, 0, 0, false
}

func (f *queryFault) hit(query string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fragment == "" || !strings.Contains(query, f.fragment) {
		return false
	}
	f.seen++
	return f.seen == f.n
}

func (f *queryFault) fired() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fragment != "" && f.seen >= f.n
}

func (f *queryFault) markBegin() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.begun {
		f.atBegin, f.begun = f.seen, true
	}
}

// poolMatches is how many statements matched before the first transaction
// began, or all of them when none began.
func (f *queryFault) poolMatches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.begun {
		return f.atBegin
	}
	return f.seen
}

type faultConn struct {
	*countingConn
	fault *queryFault
}

func (c *faultConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.fault.hit(query) {
		return nil, errInjectedVoiceRead
	}
	return c.countingConn.QueryContext(ctx, query, args)
}

func (c *faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.fault.markBegin()
	return c.countingConn.BeginTx(ctx, opts)
}

type faultConnector struct {
	countingConnector
	fault *queryFault
}

func (c faultConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.countingConnector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &faultConn{countingConn: conn.(*countingConn), fault: c.fault}, nil
}

// faultyHandler is countingHandler whose pool can also fail one statement and
// whose log is captured.
func faultyHandler(t *testing.T, ts *testhelpers.TestServer) (*gin.Engine, *beginCounter, *queryFault, *testhelpers.SyncBuffer) {
	t.Helper()
	inner, err := pq.NewConnector(os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	counter, fault, logs := &beginCounter{}, &queryFault{}, &testhelpers.SyncBuffer{}
	db := sql.OpenDB(faultConnector{countingConnector: countingConnector{inner: inner, counter: counter}, fault: fault})
	t.Cleanup(func() { _ = db.Close() })

	log := logger.NewWithWriter(logs)
	h := voice.NewHandler(voice.HandlerDeps{
		DB:       db,
		Log:      log,
		Cfg:      &config.Config{},
		Resolver: rbac.NewResolver(db, rbac.NewPermissionCache(ts.Redis), log),
		Redis:    ts.Redis,
		// An admitted Move signals its target through the hub.
		Hub: ts.Hub,
	})
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		actorID := c.GetHeader("X-Test-Actor")
		c.Set("user_id", actorID)
		c.Request = c.Request.WithContext(dbtest.ActorContext(c.Request.Context(), t, ts.DB, actorID))
		c.Next()
	})
	router.POST("/servers/:id/voice/:userId/move", h.ServerMove)
	router.DELETE("/servers/:id/voice/:userId/temp-access", h.RevokeTempAccess)
	return router, counter, fault, logs
}

// rawRoleReadFragment is RawRolePermissions' statement. Its first use in
// poolHasVoiceModPerms is inside RawChannelPermissions, so the fault fails the
// raw channel read.
const rawRoleReadFragment = "AS total_permissions"

// voiceRankReadFragment is voiceRankQuery's statement. The pool's VoiceRank is
// its first match on a request and the transaction's VoiceRankTx the second.
const voiceRankReadFragment = "AS at_or_above"

// The pooled Move and Revoke checks drop a bit 62 that a channel override
// gives (row 8): a delegate whose only Administrator is a legacy channel allow
// is refused before BeginTx, on a non-enforcing server and on an enforcing one
// where the MFA mask has expanded that bit 62. A real Move allow and a role's
// bit 62 (on both servers), a failed raw channel or role read, and a role with
// every non-dangerous bit but no bit 62 (after the raw channel read) are
// admitted to the transaction. Kills: the strip removed, either read-error
// branch made a refusal, the role bypass dropped, the raw reads gated on bit 62
// alone, the no-read early admit made a refusal, and a raw value without bit 62
// refused.
func TestPoolHasVoiceModPerms_ChannelBit62StrippedOnThePool(t *testing.T) {
	routes := []struct {
		name string
		// rawRoleReadNth is which RawRolePermissions read is the raw one for
		// the legacy delegate: the pool rank read reads it first on both routes.
		rawRoleReadNth int
		// fullSetPoolReads is how many role reads the pool issues for the
		// full-set role when the raw channel read runs (2 for both Move and
		// Revoke: revoking a target's user-only temp grant bumps only the
		// target's user generation, leaving the delegate's cached masked read
		// warm so only VoiceRank and RawChannelPermissions hit PG; one fewer
		// if the raw channel read is skipped).
		fullSetPoolReads int
		setup            func(t *testing.T, f delegateFixture, ch string) moderationCall
	}{
		{"move", 2, 2, func(t *testing.T, f delegateFixture, ch string) moderationCall {
			from := f.voiceChannel(t, "pool-from")
			f.allowMove(t, from)
			joinVoice(t, f.ts, from, f.target.ID)
			return moderationCall{"move", http.MethodPost, "/move", map[string]string{"target_channel_id": ch}}
		}},
		{"revoke", 2, 2, func(t *testing.T, f delegateFixture, ch string) moderationCall {
			f.allowMove(t, f.voiceChannel(t, "pool-other"))
			seedTempGrant(t, f.ts, f.serverID, ch, f.target.ID)
			return moderationCall{"revoke", http.MethodDelete, "/temp-access", map[string]string{"channel_id": ch}}
		}},
	}
	allowMoveGrant := func(t *testing.T, f delegateFixture, ch string) { f.allowMove(t, ch) }
	roleGrant := func(name string, perms rbac.Permission) func(t *testing.T, f delegateFixture, ch string) {
		return func(t *testing.T, f delegateFixture, _ string) {
			f.ts.AssignRoleToUser(t, f.serverID, f.delegate.ID, f.ts.CreateTestRole(t, f.serverID, name, 6, int64(perms)))
		}
	}
	cases := []struct {
		name      string
		grant     func(t *testing.T, f delegateFixture, ch string)
		enforcing bool
		// faultRead fails one raw read: 1 the channel read, 2 the role read.
		faultRead int
		// countRawReads requires the raw channel read to run on the pool.
		countRawReads bool
		admitted      bool
	}{
		{name: "legacy channel bit 62 is refused before BeginTx", grant: legacyGrant},
		{name: "legacy channel bit 62 is refused before BeginTx, enforcing server", grant: legacyGrant, enforcing: true},
		{name: "control: a real Move allow is admitted", grant: allowMoveGrant, admitted: true},
		{name: "a real Move allow is admitted, enforcing server", grant: allowMoveGrant, enforcing: true, admitted: true},
		{name: "a failed raw channel read admits", grant: legacyGrant, faultRead: 1, admitted: true},
		{name: "a failed raw role read admits", grant: legacyGrant, faultRead: 2, admitted: true},
		{name: "bit 62 from a role admits", grant: roleGrant("PoolAdmin", rbac.PermAdministrator), admitted: true},
		{name: "bit 62 from a role admits, enforcing server", grant: roleGrant("PoolAdmin", rbac.PermAdministrator),
			enforcing: true, admitted: true},
		{name: "every non-dangerous bit without bit 62 is admitted after the raw read",
			grant: roleGrant("PoolFull", rbac.ConcretePermissions&^rbac.DangerousPermissions), countRawReads: true, admitted: true},
	}
	for _, route := range routes {
		for _, tc := range cases {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				f := newDelegateFixture(t, "pool"+route.name)
				ch := f.voiceChannel(t, "pool-ch")
				call := route.setup(t, f, ch)
				tc.grant(t, f, ch)
				testhelpers.SetServerMFAEnforcement(t, f.ts.DB, f.serverID, tc.enforcing)
				router, counter, fault, _ := faultyHandler(t, f.ts)
				if tc.faultRead > 0 || tc.countRawReads {
					// Warm the cached permissions so the masked read is
					// served from Redis and only the raw reads match.
					testhelpers.SeedPermissionGenerations(t, f.ts.Redis, f.serverID, f.delegate.ID)
					_, _ = doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID, call)
					counter.n.Store(0)
					nth := route.rawRoleReadNth + tc.faultRead - 1
					if tc.countRawReads {
						nth = 1000 // count, never fire
					}
					fault.arm(rawRoleReadFragment, nth)
				}
				code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID, call)
				if tc.faultRead > 0 {
					require.True(t, fault.fired(), "the raw read faulted")
				}
				if tc.countRawReads {
					require.GreaterOrEqual(t, fault.poolMatches(), route.fullSetPoolReads, "the raw channel read ran on the pool")
				}
				if tc.admitted {
					assert.Positive(t, counter.n.Load(), "admitted to the transaction: %d %s", code, body)
					return
				}
				assert.Equal(t, http.StatusForbidden, code, body)
				assert.JSONEq(t, insufficientBody, body)
				assert.Zero(t, counter.n.Load(), "refused before BeginTx")
			})
		}
	}
}

func legacyGrant(t *testing.T, f delegateFixture, ch string) { f.legacyAdminAllow(t, ch) }

// The revoke's rank read (L14, VoiceRank). A failed pool read is logged with
// voice_mod_pool_rank_read and skipped, so the transaction decides and the
// revoke goes through. A failed transaction read is a 500 logged with
// voice_mod_rank_read and the call site's ids, and the grant is untouched. A
// real Below target without "Move any rank" is still the hierarchy 403. Kills:
// a pool read error made a refusal or a 500, the transaction read error mapped
// to a 403 or logged without its class.
func TestRevokeTempAccess_RankReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nth   int
		inTx  bool
		class string
	}{{"pool read", 1, false, "voice_mod_pool_rank_read"}, {"transaction read", 2, true, "voice_mod_rank_read"}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDelegateFixture(t, "rank")
			ch := f.voiceChannel(t, "rank-ch")
			f.allowMove(t, ch)
			seedTempGrant(t, f.ts, f.serverID, ch, f.target.ID)
			router, counter, fault, logs := faultyHandler(t, f.ts)

			fault.arm(voiceRankReadFragment, tc.nth)
			code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID,
				moderationCall{"revoke", http.MethodDelete, "/temp-access", map[string]string{"channel_id": ch}})
			require.True(t, fault.fired(), "the rank read faulted")
			assert.Contains(t, logs.String(), "failure_class="+tc.class)
			assert.Positive(t, counter.n.Load(), "the transaction ran")
			if !tc.inTx {
				assert.Equal(t, http.StatusOK, code, "the transaction decides: %s", body)
				assert.False(t, tempOverrideExists(t, f.ts.DB, ch, f.target.ID), "the transaction revoked the grant")
				return
			}
			assert.Equal(t, http.StatusInternalServerError, code, body)
			for _, field := range []string{"server_id=" + f.serverID, "channel_id=" + ch, "target_id=" + f.target.ID} {
				assert.Contains(t, logs.String(), field, "the 500 keeps the call site's ids")
			}
			assert.True(t, tempOverrideExists(t, f.ts.DB, ch, f.target.ID), "the grant is untouched")
		})
	}
	t.Run("control: a real violation is the hierarchy 403", func(t *testing.T) {
		f := newDelegateFixture(t, "hierctl")
		ch := f.voiceChannel(t, "hierctl-ch")
		f.allowMove(t, ch)
		senior := f.ts.CreateTestUser(t, "hierctl_senior")
		f.ts.AddMemberToServer(t, f.serverID, senior.ID, roleMember)
		f.ts.AssignRoleToUser(t, f.serverID, senior.ID, f.ts.CreateTestRole(t, f.serverID, "Senior", 10, 0))
		seedTempGrant(t, f.ts, f.serverID, ch, senior.ID)
		router, _, _, logs := faultyHandler(t, f.ts)

		code, body := doModeration(t, router, f.delegate.ID, f.serverID, senior.ID,
			moderationCall{"revoke", http.MethodDelete, "/temp-access", map[string]string{"channel_id": ch}})
		assert.Equal(t, http.StatusForbidden, code, body)
		assert.Contains(t, body, "equal or higher role position")
		assert.NotContains(t, logs.String(), "rank_read")
		assert.True(t, tempOverrideExists(t, f.ts.DB, ch, senior.ID), "a refused revoke leaves the grant")
	})
}

// The pool rank read fails, so the pool's need falls back to Move Members and
// the revoke preflight passes on a channel where the delegate holds Move alone.
// The target ranks above the delegate. The transaction ranks the target again,
// needs "Move any rank" on the named channel and refuses with the hierarchy
// 403, and the grant stays. Kills: the revoke closure tests the pool's need
// (ctx.poolNeed) in place of the need it computed (ctx.need).
func TestRevokeTempAccess_PoolRankReadFailure_TransactionNeedDecides(t *testing.T) {
	f := newDelegateFixture(t, "rvpool")
	ch := f.voiceChannel(t, "rvpool-ch")
	f.allowMove(t, ch)
	senior := f.seniorTarget(t, "rvpool")
	seedTempGrant(t, f.ts, f.serverID, ch, senior.ID)
	router, counter, fault, logs := faultyHandler(t, f.ts)

	fault.arm(voiceRankReadFragment, 1)
	code, body := doModeration(t, router, f.delegate.ID, f.serverID, senior.ID,
		moderationCall{"revoke", http.MethodDelete, pathTempAccess, map[string]string{"channel_id": ch}})
	require.True(t, fault.fired(), "the pool rank read faulted")
	assert.Contains(t, logs.String(), "failure_class=voice_mod_pool_rank_read")
	assert.Positive(t, counter.n.Load(), "the pool's need passed the preflight, so the transaction ran")
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, hierarchyBody, body)
	assert.True(t, tempOverrideExists(t, f.ts.DB, ch, senior.ID), "a refused revoke leaves the grant")
}

// The Move twin of the revoke case above. The pool rank read fails, so the
// pool's need falls back to Move Members and the destination preflight
// passes. The decision transaction ranks the senior target again and needs
// "Move any rank" on the destination and on every visible source. Each case
// holds that bit on one of the two channels and Move alone on the other, so
// only the check on the other channel can refuse. The answer is the hierarchy
// 403 after BeginTx, the target gets no move signal and stays at its source,
// and no audit row is written. The target can join the destination, so no
// grant transaction runs. Kills: the destination check or the source check
// tests the pool's need (mod.poolNeed) in place of the transaction's
// (mod.need).
func TestServerMove_PoolRankReadFailure_TransactionNeedDecides(t *testing.T) {
	for _, tc := range []struct {
		name string
		// anyRankAtDest gives the delegate "Move any rank" on the destination
		// and Move alone on the source. false is the reverse.
		anyRankAtDest bool
	}{{"destination lacks the need", false}, {"source lacks the need", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDelegateFixture(t, "mvpool")
			src := f.voiceChannel(t, "mvpool-src")
			dest := f.voiceChannel(t, "mvpool-dest")
			anyRank, moveOnly := src, dest
			if tc.anyRankAtDest {
				anyRank, moveOnly = dest, src
			}
			f.ts.CreateChannelOverride(t, anyRank, "user", f.delegate.ID, moveAnyRank, 0)
			f.allowMove(t, moveOnly)
			senior := f.seniorTarget(t, "mvpool")
			joinVoice(t, f.ts, src, senior.ID)
			router, counter, fault, logs := faultyHandler(t, f.ts)

			fault.arm(voiceRankReadFragment, 1)
			code, body := observeMove(t, f.ts, senior, src, dest, func() (int, string) {
				return doModeration(t, router, f.delegate.ID, f.serverID, senior.ID,
					moderationCall{"move", http.MethodPost, pathMove, map[string]string{"target_channel_id": dest}})
			})
			require.True(t, fault.fired(), "the pool rank read faulted")
			assert.Contains(t, logs.String(), "failure_class=voice_mod_pool_rank_read")
			assert.Positive(t, counter.n.Load(), "the pool's need passed the preflight, so the transaction ran")
			assert.Equal(t, http.StatusForbidden, code, body)
			assert.JSONEq(t, hierarchyBody, body)
			assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, senior.ID), "a refused move writes no audit row")
		})
	}
}

// A self-move is decided by resolveActorVoiceChannelTx, which keeps the general
// resolver's bit-62 meaning (#452 I8), so the pool must not drop a legacy channel
// bit 62 for it: a member whose access to the destination comes only from such a
// row is admitted to the transaction and moved, as a plain join would admit them.
// The control without the row is still refused before BeginTx. The moderated-move
// strip is pinned by TestPoolHasVoiceModPerms_ChannelBit62StrippedOnThePool.
// PR 569 review, Codex.
func TestPreflightMoveDestination_SelfMoveLegacyBit62MatchesTransaction(t *testing.T) {
	for _, enforcing := range []bool{false, true} {
		for _, legacy := range []bool{true, false} {
			t.Run("enforcing="+strconv.FormatBool(enforcing)+"/legacy="+strconv.FormatBool(legacy), func(t *testing.T) {
				f := newDelegateFixture(t, "poolself")
				from := f.voiceChannel(t, "poolself-from")
				to := f.voiceChannel(t, "poolself-to")
				hideVoiceChannel(t, f.ts, f.serverID, to)
				if legacy {
					f.legacyAdminAllow(t, to)
				}
				joinVoice(t, f.ts, from, f.delegate.ID)
				testhelpers.SetServerMFAEnforcement(t, f.ts.DB, f.serverID, enforcing)
				router, counter, _, _ := faultyHandler(t, f.ts)
				call := moderationCall{"move", http.MethodPost, "/move", map[string]string{"target_channel_id": to}}
				code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.delegate.ID, call)
				if !legacy {
					assert.Equal(t, http.StatusForbidden, code, body)
					assert.JSONEq(t, insufficientBody, body)
					assert.Zero(t, counter.n.Load(), "refused before BeginTx")
					return
				}
				assert.Equal(t, http.StatusOK, code, body)
				assert.Positive(t, counter.n.Load(), "admitted to the transaction")
				assert.False(t, moveTempOverrideExists(t, f.ts, to, f.delegate.ID), "a self-move inserts no temp grant")
				assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, f.delegate.ID), "a self-move is never audited")
			})
		}
	}
}
