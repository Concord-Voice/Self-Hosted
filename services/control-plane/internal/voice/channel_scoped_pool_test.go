//go:build integration

package voice_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"os"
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
}

func (f *queryFault) arm(fragment string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fragment, f.n, f.seen = fragment, n, 0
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

// The pooled Move and Revoke checks drop a bit 62 that a channel override
// gives (row 8): a delegate whose only Administrator is a legacy channel allow
// is refused before BeginTx, on a non-enforcing server and on an enforcing one
// where the MFA mask has expanded that bit 62. A real Move allow, a failed raw
// read, and a bit 62 from a role are admitted to the transaction. Kills: the
// strip removed (the legacy cases reach the transaction), the read-error
// branch made a refusal, the role bypass dropped, and the raw reads gated on
// bit 62 alone (the enforcing case reaches the transaction).
func TestPoolHasVoiceModPerms_ChannelBit62StrippedOnThePool(t *testing.T) {
	routes := []struct {
		name string
		// rawRoleReadNth is which RawRolePermissions read is the raw one:
		// Revoke's pool hierarchy check reads it first.
		rawRoleReadNth int
		setup          func(t *testing.T, f delegateFixture, ch string) moderationCall
	}{
		{"move", 1, func(t *testing.T, f delegateFixture, ch string) moderationCall {
			from := f.voiceChannel(t, "pool-from")
			f.allowMove(t, from)
			joinVoice(t, f.ts, from, f.target.ID)
			return moderationCall{"move", http.MethodPost, "/move", map[string]string{"target_channel_id": ch}}
		}},
		{"revoke", 2, func(t *testing.T, f delegateFixture, ch string) moderationCall {
			f.allowMove(t, f.voiceChannel(t, "pool-other"))
			seedTempGrant(t, f.ts, f.serverID, ch, f.target.ID)
			return moderationCall{"revoke", http.MethodDelete, "/temp-access", map[string]string{"channel_id": ch}}
		}},
	}
	cases := []struct {
		name      string
		grant     func(t *testing.T, f delegateFixture, ch string)
		enforcing bool
		faultRaw  bool
		admitted  bool
	}{
		{name: "legacy channel bit 62 is refused before BeginTx", grant: legacyGrant, admitted: false},
		{name: "legacy channel bit 62 is refused before BeginTx, enforcing server", grant: legacyGrant, enforcing: true, admitted: false},
		{name: "control: a real Move allow is admitted", grant: func(t *testing.T, f delegateFixture, ch string) { f.allowMove(t, ch) }, admitted: true},
		{name: "a failed raw read admits", grant: legacyGrant, faultRaw: true, admitted: true},
		{name: "bit 62 from a role admits", grant: func(t *testing.T, f delegateFixture, _ string) {
			f.ts.AssignRoleToUser(t, f.serverID, f.delegate.ID,
				f.ts.CreateTestRole(t, f.serverID, "PoolAdmin", 6, int64(rbac.PermAdministrator)))
		}, admitted: true},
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
				if tc.faultRaw {
					// Warm the cached permissions so the masked read is
					// served from Redis and the fault lands on the raw read.
					testhelpers.SeedPermissionGenerations(t, f.ts.Redis, f.serverID, f.delegate.ID)
					_, _ = doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID, call)
					counter.n.Store(0)
					fault.arm(rawRoleReadFragment, route.rawRoleReadNth)
				}
				code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID, call)
				if tc.faultRaw {
					require.True(t, fault.fired(), "the raw read faulted")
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

// A hierarchy read that fails is a 500 logged with voice_mod_hierarchy_read,
// on the pool and inside the transaction (row 12); a real violation is still
// the hierarchy 403. Kills: the read error mapped to the 403, or logged
// without its class.
func TestRevokeTempAccess_HierarchyReadFailureIs500WithClass(t *testing.T) {
	const hierarchyRead = "WITH actor_max AS"
	for _, tc := range []struct {
		name string
		nth  int
		inTx bool
	}{{"pool read", 1, false}, {"transaction read", 2, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDelegateFixture(t, "hier")
			ch := f.voiceChannel(t, "hier-ch")
			f.allowMove(t, ch)
			seedTempGrant(t, f.ts, f.serverID, ch, f.target.ID)
			router, counter, fault, logs := faultyHandler(t, f.ts)

			fault.arm(hierarchyRead, tc.nth)
			code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID,
				moderationCall{"revoke", http.MethodDelete, "/temp-access", map[string]string{"channel_id": ch}})
			require.True(t, fault.fired(), "the hierarchy read faulted")
			assert.Equal(t, http.StatusInternalServerError, code, body)
			assert.Contains(t, logs.String(), "failure_class=voice_mod_hierarchy_read")
			assert.Equal(t, tc.inTx, counter.n.Load() > 0, "which read faulted")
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
		assert.NotContains(t, logs.String(), "voice_mod_hierarchy_read")
	})
}
