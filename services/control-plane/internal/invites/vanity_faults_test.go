package invites_test

import (
	"database/sql"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/invites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// TestVanityInvite_StatementFaultsFailClosed fails each statement a vanity
// request sends, one at a time. A failed write must leave the row unchanged and
// never answer 2xx; a success must have persisted. A failed read must answer
// 5xx, never a 4xx that would misreport a database fault as a client error.
func TestVanityInvite_StatementFaultsFailClosed(t *testing.T) {
	ts, _, tiers := newVanityTestEnv(t)
	hook, hookDB := stmthook.Open(t)
	log := logger.New("test")
	h := invites.NewHandler(hookDB, log, ts.Hub, rbac.NewResolver(hookDB, rbac.NewPermissionCache(ts.Redis), log))
	h.SetServerTierResolver(tiers)
	h.SetMFAVerifier(&stubMFAVerifier{accept: map[stepup.Purpose]string{
		stepup.PurposeServerVanityInviteSet:    "123456",
		stepup.PurposeServerVanityInviteDelete: "654321",
	}})
	h.SetRedis(ts.Redis)

	n := 0
	seed := func() (owner, joiner uuid.UUID, serverID, slug string) {
		n++
		owner, joiner = testhelpers.CreateUser(t, ts.DB), testhelpers.CreateUser(t, ts.DB)
		testdb.RememberActor(t, ts.DB, owner.String())
		testdb.RememberActor(t, ts.DB, joiner.String())
		srv := testhelpers.CreateServer(t, ts.DB, owner)
		testhelpers.AddServerMember(t, ts.DB, srv, owner)
		tiers.setTier(srv.String(), entitlements.TierMach2)
		seedServerTierSub(t, srv, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))
		slug = fmt.Sprintf("fault-base-%d", n)
		_, err := ts.DB.Exec(`INSERT INTO server_vanity_invites (server_id, slug, created_by) VALUES ($1, $2, $3)`, srv, slug, owner)
		require.NoError(t, err)
		return owner, joiner, srv.String(), slug
	}
	storedSlug := func(serverID string) sql.NullString {
		var s sql.NullString
		require.NoError(t, ts.DB.QueryRow(`SELECT slug FROM server_vanity_invites WHERE server_id = $1`, serverID).Scan(&s))
		return s
	}
	countAll := make([]string, 1000) // empty fragments match every statement and never complete

	type request struct {
		name string
		run  func(owner, joiner uuid.UUID, serverID, slug string) (int, func(code int))
	}
	path := func(serverID string) string { return "/api/v1/servers/" + serverID + "/vanity-invite" }
	readOnly := func(code int) {
		require.True(t, code < 300 || code >= 500, "read fault answered %d", code)
	}
	requests := []request{
		{"get", func(owner, _ uuid.UUID, serverID, _ string) (int, func(int)) {
			return doVanityRequest(t, h, http.MethodGet, path(serverID), owner.String(), nil).Code, readOnly
		}},
		{"put", func(owner, _ uuid.UUID, serverID, slug string) (int, func(int)) {
			next := slug + "-next"
			code := doVanityRequest(t, h, http.MethodPut, path(serverID), owner.String(), map[string]any{"slug": next, "mfa_code": "123456"}).Code
			return code, func(code int) {
				want := slug
				if code < 300 {
					want = next
				} else {
					require.GreaterOrEqual(t, code, 500, "write fault answered %d", code)
				}
				require.Equal(t, want, storedSlug(serverID).String)
			}
		}},
		{"delete", func(owner, _ uuid.UUID, serverID, slug string) (int, func(int)) {
			code := doVanityRequest(t, h, http.MethodDelete, path(serverID), owner.String(), map[string]any{"mfa_code": "654321"}).Code
			return code, func(code int) {
				if code < 300 {
					require.False(t, storedSlug(serverID).Valid)
					return
				}
				require.GreaterOrEqual(t, code, 500, "write fault answered %d", code)
				require.Equal(t, slug, storedSlug(serverID).String)
			}
		}},
		{"info", func(_, joiner uuid.UUID, _, slug string) (int, func(int)) {
			return doVanityRequest(t, h, http.MethodGet, "/api/v1/invites/"+slug, joiner.String(), nil).Code, readOnly
		}},
		{"preview", func(_, _ uuid.UUID, _, slug string) (int, func(int)) {
			return doVanityRequest(t, h, http.MethodGet, "/api/v1/invites/"+slug+"/preview", "", nil).Code, readOnly
		}},
		{"join", func(_, joiner uuid.UUID, serverID, slug string) (int, func(int)) {
			code := doVanityRequest(t, h, http.MethodPost, "/api/v1/invites/join", joiner.String(), map[string]any{"code": slug}).Code
			return code, func(code int) {
				var members int
				require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, joiner).Scan(&members))
				if code < 300 {
					require.Equal(t, 1, members)
					return
				}
				require.GreaterOrEqual(t, code, 500, "join fault answered %d", code)
				require.Zero(t, members)
			}
		}},
	}

	for _, rq := range requests {
		t.Run(rq.name, func(t *testing.T) {
			hook.Arm(countAll, nil, nil)
			code, _ := rq.run(seed())
			require.Less(t, code, 300, "unfaulted %s must succeed", rq.name)
			statements, _ := hook.Report()
			require.Positive(t, statements)
			for i := 1; i <= statements; i++ {
				owner, joiner, serverID, slug := seed()
				hook.Arm(make([]string, i), nil, stmthook.ErrInjected)
				code, check := rq.run(owner, joiner, serverID, slug)
				hook.Arm(nil, nil, nil)
				t.Logf("%s fault at statement %d/%d -> %d", rq.name, i, statements, code)
				check(code)
			}
		})
	}
}
