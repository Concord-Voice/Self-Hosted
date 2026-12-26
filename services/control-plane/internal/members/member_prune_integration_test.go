package members_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/members"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type readyPrunePresence struct{}

func (readyPrunePresence) MemberPruningReady() bool { return true }
func (readyPrunePresence) GuardMemberPrune(uuid.UUID) (func() bool, func(), bool) {
	return func() bool { return true }, func() {}, true
}
func (readyPrunePresence) IsUserVisiblyOnline(uuid.UUID) bool { return false }

// Regression for member prune. A preview may be confirmed once, removes only
// its frozen target and exposes the durable receipt on repeated confirmation
// and status reads. The fixture uses the real PostgreSQL, Redis and removal
// transaction; only public presence is represented by the narrow test seam.
func TestMemberPrune_PreviewConfirmReplayAndStatus(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, basis := range []string{"visible_online", "server_activity"} {
		t.Run(basis, func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			owner := ts.CreateTestUser(t, "pruneowner"+uuid.NewString()[:6])
			target := ts.CreateTestUser(t, "prunetarget"+uuid.NewString()[:6])
			serverID := ts.CreateTestServer(t, owner.ID, "Member prune")
			ts.AddMemberToServer(t, serverID, target.ID, "member")

			joined := time.Now().UTC().Add(-70 * 24 * time.Hour).Truncate(time.Microsecond)
			observed := joined.Add(5 * 24 * time.Hour)
			_, err := ts.DB.Exec(`UPDATE server_members SET joined_at=$3 WHERE server_id=$1 AND user_id=$2`, serverID, target.ID, joined)
			require.NoError(t, err)
			_, err = ts.DB.Exec(`INSERT INTO server_member_activity (server_id,user_id,joined_at,last_visible_online_at,last_server_activity_at) VALUES ($1,$2,$3,$4,$4)`, serverID, target.ID, joined, observed)
			require.NoError(t, err)
			_, err = ts.DB.Exec(`INSERT INTO member_activity_coverage (basis,observed_since,fresh_until,generation) VALUES ($1,$2,$3,1) ON CONFLICT (basis) DO UPDATE SET observed_since=EXCLUDED.observed_since,fresh_until=EXCLUDED.fresh_until,generation=EXCLUDED.generation`, basis, joined, time.Now().UTC().Add(time.Hour))
			require.NoError(t, err)

			log := logger.New("member-prune-test")
			resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), log)
			h := members.NewHandler(ts.DB, log, ts.Redis, ts.Hub, resolver, rbac.NewAuditWriter(ts.DB, log))
			h.SetAuthorityHandler(rbac.NewHandler(ts.DB, log, nil, nil, resolver, nil, nil))
			h.SetPrunePresenceForTest(readyPrunePresence{})
			sid := uuid.NewString()
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set("user_id", owner.ID)
				c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"sid": sid})
				ts.AttachActorIdentity(t, c, owner.ID)
				c.Next()
			})
			router.POST("/servers/:id/member-prune/preview", h.PreviewMemberPrune)
			router.POST("/servers/:id/member-prune/confirm", h.ConfirmMemberPrune)
			router.GET("/servers/:id/member-prune/:preview_id", h.MemberPruneStatus)
			do := func(method, path, body string) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
				req.Header.Set("Content-Type", "application/json")
				router.ServeHTTP(w, req)
				return w
			}

			previewResponse := do(http.MethodPost, "/servers/"+serverID+"/member-prune/preview", `{"basis":"`+basis+`","period":"30d"}`)
			require.Equal(t, http.StatusOK, previewResponse.Code, previewResponse.Body.String())
			var preview struct {
				ID         string `json:"preview_id"`
				Candidates []struct {
					UserID string `json:"user_id"`
				} `json:"candidates"`
			}
			testhelpers.ParseJSON(t, previewResponse, &preview)
			require.Equal(t, []struct {
				UserID string `json:"user_id"`
			}{{UserID: target.ID}}, preview.Candidates)

			confirmBody := `{"preview_id":"` + preview.ID + `","user_ids":["` + target.ID + `"]}`
			confirmed := do(http.MethodPost, "/servers/"+serverID+"/member-prune/confirm", confirmBody)
			require.Equal(t, http.StatusOK, confirmed.Code, confirmed.Body.String())
			var remains bool
			require.NoError(t, ts.DB.QueryRowContext(context.Background(), `SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id=$1 AND user_id=$2)`, serverID, target.ID).Scan(&remains))
			assert.False(t, remains, "confirmed prune must remove the selected frozen membership")

			replay := do(http.MethodPost, "/servers/"+serverID+"/member-prune/confirm", confirmBody)
			require.Equal(t, http.StatusOK, replay.Code, replay.Body.String())

			changedSelection := do(http.MethodPost, "/servers/"+serverID+"/member-prune/confirm", `{"preview_id":"`+preview.ID+`","user_ids":["`+uuid.NewString()+`"]}`)
			assert.Equal(t, http.StatusConflict, changedSelection.Code, "a replay cannot replace the frozen selection")
			status := do(http.MethodGet, "/servers/"+serverID+"/member-prune/"+preview.ID, "")
			require.Equal(t, http.StatusOK, status.Code, status.Body.String())
			assert.Contains(t, status.Body.String(), `"outcome":"removed"`)
		})
	}
}

func TestMemberPrunePreviewExcludesUnknownAndRejoinedMemberships(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "pruneexcludeowner"+uuid.NewString()[:6])
	unknown := ts.CreateTestUser(t, "pruneunknown"+uuid.NewString()[:6])
	rejoined := ts.CreateTestUser(t, "prunerejoined"+uuid.NewString()[:6])
	serverID := ts.CreateTestServer(t, owner.ID, "Member prune exclusions")
	ts.AddMemberToServer(t, serverID, unknown.ID, "member")
	ts.AddMemberToServer(t, serverID, rejoined.ID, "member")
	oldJoined := time.Now().UTC().Add(-70 * 24 * time.Hour).Truncate(time.Microsecond)
	currentJoined := time.Now().UTC().Add(-5 * 24 * time.Hour).Truncate(time.Microsecond)
	_, err := ts.DB.Exec(`UPDATE server_members SET joined_at=$3 WHERE server_id=$1 AND user_id=$2`, serverID, unknown.ID, oldJoined)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE server_members SET joined_at=$3 WHERE server_id=$1 AND user_id=$2`, serverID, rejoined.ID, currentJoined)
	require.NoError(t, err)
	// This row models an observation from a previous membership incarnation.
	_, err = ts.DB.Exec(`INSERT INTO server_member_activity (server_id,user_id,joined_at,last_server_activity_at) VALUES ($1,$2,$3,$4)`, serverID, rejoined.ID, oldJoined, oldJoined.Add(time.Hour))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO member_activity_coverage (basis,observed_since,fresh_until,generation) VALUES ($1,$2,$3,1) ON CONFLICT (basis) DO UPDATE SET observed_since=EXCLUDED.observed_since,fresh_until=EXCLUDED.fresh_until,generation=EXCLUDED.generation`, "server_activity", oldJoined, time.Now().UTC().Add(time.Hour))
	require.NoError(t, err)

	log := logger.New("member-prune-exclusions")
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), log)
	h := members.NewHandler(ts.DB, log, ts.Redis, ts.Hub, resolver, rbac.NewAuditWriter(ts.DB, log))
	h.SetPrunePresenceForTest(readyPrunePresence{})
	sid := uuid.NewString()
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", owner.ID)
		c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"sid": sid})
		c.Next()
	})
	router.POST("/servers/:id/member-prune/preview", h.PreviewMemberPrune)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/servers/"+serverID+"/member-prune/preview", bytes.NewBufferString(`{"basis":"server_activity","period":"30d"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var preview struct {
		Eligible   int            `json:"eligible_total"`
		Excluded   map[string]int `json:"excluded"`
		Candidates []struct {
			UserID string `json:"user_id"`
		} `json:"candidates"`
	}
	testhelpers.ParseJSON(t, w, &preview)
	assert.Zero(t, preview.Eligible)
	assert.Empty(t, preview.Candidates)
	assert.Equal(t, 1, preview.Excluded["protected"], "the acting owner is never a prune candidate")
	assert.Equal(t, 2, preview.Excluded["unknown"], "no observation and stale prior-membership evidence are unknown, never inactive")
}

func newManagementHandler(t *testing.T, ts *testhelpers.TestServer) *members.Handler {
	t.Helper()
	log := logger.New("member-management-test")
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), log)
	h := members.NewHandler(ts.DB, log, ts.Redis, ts.Hub, resolver, rbac.NewAuditWriter(ts.DB, log))
	h.SetAuthorityHandler(rbac.NewHandler(ts.DB, log, nil, nil, resolver, nil, nil))
	h.SetPrunePresenceForTest(readyPrunePresence{})
	return h
}

func managementRouter(t *testing.T, ts *testhelpers.TestServer, h *members.Handler, actor string) (*gin.Engine, func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	sid := uuid.NewString()
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", actor)
		c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"sid": sid})
		ts.AttachActorIdentity(t, c, actor)
		c.Next()
	})
	router.GET("/servers/:id/member-management", h.MemberManagement)
	router.POST("/servers/:id/member-prune/preview", h.PreviewMemberPrune)
	router.POST("/servers/:id/member-prune/confirm", h.ConfirmMemberPrune)
	router.GET("/servers/:id/member-prune/:preview_id", h.MemberPruneStatus)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}
	return router, do
}

func TestMemberManagementProjectionAndPrunePermissionPairs(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "projection-owner"+uuid.NewString()[:6])
	assignOnly := ts.CreateTestUser(t, "projection-assign"+uuid.NewString()[:6])
	viewOnly := ts.CreateTestUser(t, "projection-view"+uuid.NewString()[:6])
	kickOnly := ts.CreateTestUser(t, "projection-kick"+uuid.NewString()[:6])
	target := ts.CreateTestUser(t, "projection-target"+uuid.NewString()[:6])
	serverID := ts.CreateTestServer(t, owner.ID, "Management projection")
	for _, user := range []string{assignOnly.ID, viewOnly.ID, kickOnly.ID, target.ID} {
		ts.AddMemberToServer(t, serverID, user, "member")
	}
	grant := func(user string, perms rbac.Permission) {
		role := ts.CreateTestRole(t, serverID, "grant-"+uuid.NewString()[:6], 1, int64(perms))
		ts.AssignRoleToUser(t, serverID, user, role)
	}
	grant(assignOnly.ID, rbac.PermManageRolesAssign)
	grant(viewOnly.ID, rbac.PermViewMemberActivity)
	grant(kickOnly.ID, rbac.PermKick)
	joined := time.Now().UTC().Add(-70 * 24 * time.Hour).Truncate(time.Microsecond)
	observed := joined.Add(time.Hour)
	_, err := ts.DB.Exec(`UPDATE server_members SET joined_at=$3 WHERE server_id=$1 AND user_id=$2`, serverID, target.ID, joined)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO server_member_activity (server_id,user_id,joined_at,last_visible_online_at,last_server_activity_at) VALUES ($1,$2,$3,$4,$4)`, serverID, target.ID, joined, observed)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO member_activity_coverage (basis,observed_since,fresh_until,generation) VALUES ($1,$2,$3,1) ON CONFLICT (basis) DO UPDATE SET observed_since=EXCLUDED.observed_since,fresh_until=EXCLUDED.fresh_until,generation=EXCLUDED.generation`, "server_activity", joined, time.Now().UTC().Add(time.Hour))
	require.NoError(t, err)

	h := newManagementHandler(t, ts)
	_, ownerDo := managementRouter(t, ts, h, owner.ID)
	ownerRead := ownerDo(http.MethodGet, "/servers/"+serverID+"/member-management", "")
	require.Equal(t, http.StatusOK, ownerRead.Code, ownerRead.Body.String())
	assert.Contains(t, ownerRead.Body.String(), `"last_server_activity_at"`, "owners with View Member Activity receive the aggregate date")

	_, assignDo := managementRouter(t, ts, h, assignOnly.ID)
	assignRead := assignDo(http.MethodGet, "/servers/"+serverID+"/member-management", "")
	require.Equal(t, http.StatusOK, assignRead.Code, assignRead.Body.String())
	assert.Contains(t, assignRead.Body.String(), `"account_created_at"`)
	assert.NotContains(t, assignRead.Body.String(), `"last_visible_online_at"`)
	assert.NotContains(t, assignRead.Body.String(), `"last_server_activity_at"`, "Assign Roles alone must not disclose aggregate activity")

	for _, actor := range []struct {
		name string
		id   string
	}{
		{"view without kick", viewOnly.ID},
		{"kick without activity view", kickOnly.ID},
	} {
		t.Run(actor.name, func(t *testing.T) {
			_, do := managementRouter(t, ts, h, actor.id)
			w := do(http.MethodPost, "/servers/"+serverID+"/member-prune/preview", `{"basis":"server_activity","period":"30d"}`)
			assert.Equal(t, http.StatusForbidden, w.Code, "each half of the prune permission pair must be insufficient")
		})
	}
}

type eligiblePruneFixture struct {
	ts       *testhelpers.TestServer
	h        *members.Handler
	ownerID  string
	serverID string
	targetID string
	do       func(string, string, string) *httptest.ResponseRecorder
	preview  string
}

func addInactivePruneMember(t *testing.T, ts *testhelpers.TestServer, serverID string, joined time.Time) string {
	t.Helper()
	target := ts.CreateTestUser(t, "changed-target"+uuid.NewString()[:6])
	ts.AddMemberToServer(t, serverID, target.ID, "member")
	observed := joined.Add(time.Hour)
	_, err := ts.DB.Exec(`UPDATE server_members SET joined_at=$3 WHERE server_id=$1 AND user_id=$2`, serverID, target.ID, joined)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO server_member_activity (server_id,user_id,joined_at,last_server_activity_at) VALUES ($1,$2,$3,$4)`, serverID, target.ID, joined, observed)
	require.NoError(t, err)
	return target.ID
}

func newEligibleServerActivityPreview(t *testing.T) eligiblePruneFixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "changed-owner"+uuid.NewString()[:6])
	serverID := ts.CreateTestServer(t, owner.ID, "Changed prune target")
	joined := time.Now().UTC().Add(-70 * 24 * time.Hour).Truncate(time.Microsecond)
	targetID := addInactivePruneMember(t, ts, serverID, joined)
	_, err := ts.DB.Exec(`INSERT INTO member_activity_coverage (basis,observed_since,fresh_until,generation) VALUES ('server_activity',$1,$2,1) ON CONFLICT (basis) DO UPDATE SET observed_since=EXCLUDED.observed_since,fresh_until=EXCLUDED.fresh_until,generation=EXCLUDED.generation`, joined, time.Now().UTC().Add(time.Hour))
	require.NoError(t, err)
	h := newManagementHandler(t, ts)
	_, do := managementRouter(t, ts, h, owner.ID)
	response := do(http.MethodPost, "/servers/"+serverID+"/member-prune/preview", `{"basis":"server_activity","period":"30d"}`)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var preview struct {
		ID string `json:"preview_id"`
	}
	testhelpers.ParseJSON(t, response, &preview)
	return eligiblePruneFixture{ts: ts, h: h, ownerID: owner.ID, serverID: serverID, targetID: targetID, do: do, preview: preview.ID}
}

type busyPrunePresence struct{ readyPrunePresence }

func (busyPrunePresence) GuardMemberPrune(uuid.UUID) (func() bool, func(), bool) {
	return nil, nil, false
}

type onlinePrunePresence struct{ readyPrunePresence }

func (onlinePrunePresence) IsUserVisiblyOnline(uuid.UUID) bool { return true }

func TestMemberPruneConfirmSkipsChangedEvidenceAndRejoin(t *testing.T) {
	for _, mutate := range []struct {
		name  string
		apply func(t *testing.T, f eligiblePruneFixture)
	}{
		{"coverage restarted", func(t *testing.T, f eligiblePruneFixture) {
			_, err := f.ts.DB.Exec(`UPDATE member_activity_coverage SET generation=generation+1 WHERE basis='server_activity'`)
			require.NoError(t, err)
		}},
		{"presence guard unavailable", func(_ *testing.T, f eligiblePruneFixture) {
			f.h.SetPrunePresenceForTest(busyPrunePresence{})
		}},
		{"visible before removal", func(_ *testing.T, f eligiblePruneFixture) {
			f.h.SetPrunePresenceForTest(onlinePrunePresence{})
		}},
		{"readiness lost after claim", func(_ *testing.T, f eligiblePruneFixture) {
			f.h.SetGraphPresenceCapture(&pruneCapture{db: f.ts.DB, beforeRemoval: func() { f.h.SetPrunePresenceForTest(nil) }})
		}},
		{"new activity", func(t *testing.T, f eligiblePruneFixture) {
			_, err := f.ts.DB.Exec(`UPDATE server_member_activity SET last_server_activity_at=clock_timestamp() WHERE server_id=$1 AND user_id=$2`, f.serverID, f.targetID)
			require.NoError(t, err)
		}},
		{"rejoin incarnation", func(t *testing.T, f eligiblePruneFixture) {
			_, err := f.ts.DB.Exec(`UPDATE server_members SET joined_at=clock_timestamp() WHERE server_id=$1 AND user_id=$2`, f.serverID, f.targetID)
			require.NoError(t, err)
		}},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			f := newEligibleServerActivityPreview(t)
			mutate.apply(t, f)
			body := `{"preview_id":"` + f.preview + `","user_ids":["` + f.targetID + `"]}`
			confirmed := f.do(http.MethodPost, "/servers/"+f.serverID+"/member-prune/confirm", body)
			require.Equal(t, http.StatusOK, confirmed.Code, confirmed.Body.String())
			var remains bool
			require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id=$1 AND user_id=$2)`, f.serverID, f.targetID).Scan(&remains))
			assert.True(t, remains, "a change after preview must prevent deletion")
			status := f.do(http.MethodGet, "/servers/"+f.serverID+"/member-prune/"+f.preview, "")
			assert.Contains(t, status.Body.String(), `"outcome":"skipped"`)
		})
	}
}

func TestMemberPruneExpiredPreviewCannotConfirmOrReadReceipt(t *testing.T) {
	f := newEligibleServerActivityPreview(t)
	_, err := f.ts.DB.Exec(`UPDATE member_prune_previews SET created_at=clock_timestamp()-INTERVAL '6 minutes', expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1`, f.preview)
	require.NoError(t, err)
	body := `{"preview_id":"` + f.preview + `","user_ids":["` + f.targetID + `"]}`
	confirm := f.do(http.MethodPost, "/servers/"+f.serverID+"/member-prune/confirm", body)
	assert.Equal(t, http.StatusConflict, confirm.Code, "expired previews require a fresh server-side preview")
	status := f.do(http.MethodGet, "/servers/"+f.serverID+"/member-prune/"+f.preview, "")
	assert.Equal(t, http.StatusNotFound, status.Code, "expired unconfirmed previews must not expose a receipt")
}

type sealRejectingPresence struct{ readyPrunePresence }

func (sealRejectingPresence) GuardMemberPrune(uuid.UUID) (func() bool, func(), bool) {
	return func() bool { return false }, func() {}, true
}

func TestMemberPruneSealFailureRollsBackRemoval(t *testing.T) {
	f := newEligibleServerActivityPreview(t)
	f.h.SetPrunePresenceForTest(sealRejectingPresence{})
	body := `{"preview_id":"` + f.preview + `","user_ids":["` + f.targetID + `"]}`
	confirmed := f.do(http.MethodPost, "/servers/"+f.serverID+"/member-prune/confirm", body)
	require.Equal(t, http.StatusOK, confirmed.Code, confirmed.Body.String())
	var remains bool
	require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id=$1 AND user_id=$2)`, f.serverID, f.targetID).Scan(&remains))
	assert.True(t, remains, "a failed final presence seal must roll back the real removal transaction")
	status := f.do(http.MethodGet, "/servers/"+f.serverID+"/member-prune/"+f.preview, "")
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	assert.Contains(t, status.Body.String(), `"outcome":"skipped"`)
}

func TestMemberPruneDeliveryPendingReceiptIsCompleted(t *testing.T) {
	f := newEligibleServerActivityPreview(t)
	_, err := f.ts.DB.Exec(`UPDATE member_prune_previews SET selection=jsonb_build_array($2::text), confirmed_at=clock_timestamp() WHERE id=$1`, f.preview, f.targetID)
	require.NoError(t, err)
	_, err = f.ts.DB.Exec(`UPDATE member_prune_targets SET outcome='delivery_pending' WHERE preview_id=$1 AND user_id=$2`, f.preview, f.targetID)
	require.NoError(t, err)
	_, err = f.ts.DB.Exec("DE"+"LETE FROM server_members WHERE server_id=$1 AND user_id=$2", f.serverID, f.targetID)
	require.NoError(t, err)
	status := f.do(http.MethodGet, "/servers/"+f.serverID+"/member-prune/"+f.preview, "")
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	assert.Contains(t, status.Body.String(), `"status":"completed"`, "delivery trouble after a committed removal is not an in-progress result")
	assert.Contains(t, status.Body.String(), `"outcome":"delivery_pending"`)
}

func TestMemberPrunePreviewRequiresReadyPresenceAndSufficientHistory(t *testing.T) {
	f := newEligibleServerActivityPreview(t)
	preview := func(body string) *httptest.ResponseRecorder {
		return f.do(http.MethodPost, "/servers/"+f.serverID+"/member-prune/preview", body)
	}
	const body = `{"basis":"server_activity","period":"30d"}`
	require.Equal(t, http.StatusConflict, preview(`{"basis":"server_activity","period":"90d"}`).Code, "only 70 days are covered")
	f.h.SetPrunePresenceForTest(nil)
	require.Equal(t, http.StatusNotFound, preview(body).Code)
	f.h.SetPrunePresenceForTest(readyPrunePresence{})

	_, err := f.ts.DB.Exec(`UPDATE server_member_activity SET last_server_activity_at=clock_timestamp() WHERE server_id=$1 AND user_id=$2`, f.serverID, f.targetID)
	require.NoError(t, err)
	w := preview(body)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var result struct {
		Excluded   map[string]int `json:"excluded"`
		Candidates []struct{}     `json:"candidates"`
	}
	testhelpers.ParseJSON(t, w, &result)
	assert.Equal(t, 1, result.Excluded["recent"])
	assert.Empty(t, result.Candidates)
}

func TestMemberPruneRefusedConfirmationLeavesPreviewUnclaimed(t *testing.T) {
	f := newEligibleServerActivityPreview(t)
	path := "/servers/" + f.serverID + "/member-prune/"
	confirm := func(preview, user string) *httptest.ResponseRecorder {
		return f.do(http.MethodPost, path+"confirm", `{"preview_id":"`+preview+`","user_ids":["`+user+`"]}`)
	}
	require.Equal(t, http.StatusNotFound, confirm(uuid.NewString(), f.targetID).Code)
	require.Equal(t, http.StatusBadRequest, confirm(f.preview, f.ownerID).Code, "the owner was excluded from the preview")
	// Seed the same per-actor budget as a completed batch, without relying on a timer.
	key := "ratelimit:user:" + f.ownerID + ":member-prune"
	ctx := context.Background()
	require.NoError(t, f.ts.Redis.Set(ctx, key, 25, time.Minute).Err())
	require.Equal(t, http.StatusTooManyRequests, confirm(f.preview, f.targetID).Code)
	require.NoError(t, f.ts.Redis.Set(ctx, key, "invalid-counter", time.Minute).Err())
	require.Equal(t, http.StatusServiceUnavailable, confirm(f.preview, f.targetID).Code)

	status := f.do(http.MethodGet, path+f.preview, "")
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	assert.JSONEq(t, `{"preview_id":"`+f.preview+`","status":"preview","counts":{},"results":[]}`, status.Body.String())
	require.NoError(t, f.ts.Redis.Del(ctx, key).Err())
	retry := confirm(f.preview, f.targetID)
	require.Equal(t, http.StatusOK, retry.Code, retry.Body.String())
	assert.Contains(t, retry.Body.String(), `"outcome":"removed"`)
}
