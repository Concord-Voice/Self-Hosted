package serviceinvites

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func insertTestUser(t *testing.T, db *sql.DB, suffix string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := db.Exec(
		`INSERT INTO users (id, email, username, password_hash, email_verified)
		 VALUES ($1, $2, $3, 'test-hash', TRUE)`,
		id, "svc-invite-"+suffix+"-"+id.String()[:8]+"@example.test", "si_"+id.String()[:8],
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM service_roles WHERE user_id = $1`, id)
		_, _ = db.Exec(`DELETE FROM users WHERE id = $1`, id)
	})
	return id
}

func setupInviteTestDB(t *testing.T) (*sql.DB, *Service, uuid.UUID) {
	t.Helper()
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	id, err := database.EnsureServerIdentity(context.Background(), db, "")
	require.NoError(t, err)
	serviceID := id.PublicServiceID

	svc := NewService(db, serviceID)
	return db, svc, serviceID
}

func TestService_IssueListRevokeLifecycle(t *testing.T) {
	db, svc, _ := setupInviteTestDB(t)
	ctx := context.Background()

	// owner_bootstrap is CLI-only.
	_, err := svc.Issue(ctx, IssueRequest{
		Kind:  KindOwnerBootstrap,
		TTL:   time.Hour,
		Actor: Actor{Via: ViaServiceRole},
	})
	require.ErrorIs(t, err, ErrForbidden)

	// Invalid TTL rejected.
	_, err = svc.Issue(ctx, IssueRequest{
		Kind:  KindMember,
		TTL:   time.Second,
		Actor: Actor{Via: ViaCLI},
	})
	require.ErrorIs(t, err, ErrInvalidRequest)

	issued, err := svc.Issue(ctx, IssueRequest{
		Kind:  KindMember,
		TTL:   2 * time.Hour,
		Note:  "integration test invite",
		Actor: Actor{Via: ViaCLI},
	})
	require.NoError(t, err)
	require.NotEmpty(t, issued.Code)
	assert.Equal(t, KindMember, issued.Summary.InviteKind)
	assert.Equal(t, string(StatusActive), issued.Summary.Status)

	// Cleanup via admin owner handle isn't strictly required because TestDB isolates DB.
	_ = db

	items, err := svc.List(ctx, 50)
	require.NoError(t, err)
	var found bool
	for _, it := range items {
		if it.ID == issued.Summary.ID {
			found = true
			assert.Equal(t, issued.Summary.CodeHint, it.CodeHint)
		}
	}
	require.True(t, found)

	// Revoke transitions active -> revoked and is terminal.
	revoked, err := svc.Revoke(ctx, issued.Summary.ID, Actor{Via: ViaCLI})
	require.NoError(t, err)
	assert.Equal(t, string(StatusRevoked), revoked.Status)

	_, err = svc.Revoke(ctx, issued.Summary.ID, Actor{Via: ViaCLI})
	require.ErrorIs(t, err, ErrAlreadyTerminal)

	_, err = svc.Revoke(ctx, uuid.New(), Actor{Via: ViaCLI})
	require.ErrorIs(t, err, ErrNotFound)
}

func TestService_ReserveConcurrentRaceAndRelease(t *testing.T) {
	_, svc, _ := setupInviteTestDB(t)
	ctx := context.Background()

	issued, err := svc.Issue(ctx, IssueRequest{
		Kind:  KindMember,
		TTL:   time.Hour,
		Actor: Actor{Via: ViaCLI},
	})
	require.NoError(t, err)

	// Two concurrent reservations on the same code: exactly 1 succeeds.
	var wg sync.WaitGroup
	results := make(chan error, 2)
	owners := [][]byte{
		OwnerDigest("sso-ceremony-v1", "state-a"),
		OwnerDigest("sso-ceremony-v1", "state-b"),
	}
	resIDs := []uuid.UUID{uuid.New(), uuid.New()}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := svc.Reserve(ctx, ReserveInput{
				Code:            issued.Code,
				ReservationID:   resIDs[idx],
				ReservationKind: ReservationSSOCeremony,
				OwnerDigest:     owners[idx],
				ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
			})
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)

	var successes, failures int
	for err := range results {
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, ErrInvalidInvite)
			failures++
		}
	}
	require.Equal(t, 1, successes)
	require.Equal(t, 1, failures)

	// Release winner and re-reserve to confirm release returns invite to active.
	for i := 0; i < 2; i++ {
		require.NoError(t, svc.ReleaseReservation(ctx, resIDs[i], owners[i]))
	}
	newOwner := OwnerDigest("local-pending-v1", uuid.New().String())
	_, err = svc.Reserve(ctx, ReserveInput{
		Code:            issued.Code,
		ReservationID:   uuid.New(),
		ReservationKind: ReservationLocalPending,
		OwnerDigest:     newOwner,
		ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
	})
	require.NoError(t, err)
	require.NoError(t, svc.ReleaseByOwnerDigest(ctx, newOwner))
}

func TestService_RebindSweepConsumeAndOwnerBootstrap(t *testing.T) {
	db, svc, _ := setupInviteTestDB(t)
	ctx := context.Background()

	userID := insertTestUser(t, db, "bootstrap")
	issued, err := svc.Issue(ctx, IssueRequest{
		Kind:  KindOwnerBootstrap,
		TTL:   time.Hour,
		Actor: Actor{Via: ViaCLI},
	})
	require.NoError(t, err)

	owner1 := OwnerDigest("sso-ceremony-v1", "s1")
	owner2 := OwnerDigest("sso-token-v1", "t1")
	_, err = svc.Reserve(ctx, ReserveInput{
		Code:            issued.Code,
		ReservationID:   uuid.New(),
		ReservationKind: ReservationSSOCeremony,
		OwnerDigest:     owner1,
		ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
	})
	require.NoError(t, err)

	// Rebind reservation owner1 -> owner2.
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	ok, err := svc.RebindReservationTx(ctx, tx, owner1, owner2, time.Now().UTC().Add(15*time.Minute))
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, tx.Commit())

	// owner_bootstrap MUST be refused on existing-account SSO fallback.
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = svc.ConsumeReservationTx(ctx, tx, ConsumeInput{
		OwnerDigest: owner2,
		UserID:      userID,
		Via:         ConsumedSSOExistingFallback,
	})
	require.ErrorIs(t, err, ErrInvalidInvite)
	require.NoError(t, tx.Rollback())

	// Consuming inside a rolled-back transaction leaves invite reserved (atomic).
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	kind, err := svc.ConsumeReservationTx(ctx, tx, ConsumeInput{
		OwnerDigest: owner2,
		UserID:      userID,
		Via:         ConsumedSSONewAccount,
	})
	require.NoError(t, err)
	require.Equal(t, KindOwnerBootstrap, kind)
	require.NoError(t, tx.Rollback())

	// Commit consumption: grants owner role atomically.
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	kind, err = svc.ConsumeReservationTx(ctx, tx, ConsumeInput{
		OwnerDigest: owner2,
		UserID:      userID,
		Via:         ConsumedSSONewAccount,
	})
	require.NoError(t, err)
	require.Equal(t, KindOwnerBootstrap, kind)
	require.NoError(t, tx.Commit())

	allowed, role, err := svc.HasInviteAuthority(ctx, userID)
	require.NoError(t, err)
	require.True(t, allowed)
	require.Equal(t, RoleOwner, role)

	// Issuing another owner_bootstrap now fails with ErrOwnerExists.
	_, err = svc.Issue(ctx, IssueRequest{
		Kind:  KindOwnerBootstrap,
		TTL:   time.Hour,
		Actor: Actor{Via: ViaCLI},
	})
	require.ErrorIs(t, err, ErrOwnerExists)

	// Grant/revoke admin role for a second user.
	adminUser := insertTestUser(t, db, "admin")
	require.NoError(t, svc.GrantRole(ctx, GrantRoleRequest{
		UserID:     adminUser,
		Role:       RoleAdmin,
		GrantedVia: "cli",
	}))
	allowed, role, err = svc.HasInviteAuthority(ctx, adminUser)
	require.NoError(t, err)
	require.True(t, allowed)
	require.Equal(t, RoleAdmin, role)

	revoked, err := svc.RevokeRole(ctx, adminUser)
	require.NoError(t, err)
	require.True(t, revoked)

	// Sweep expired reservations returns expired reserved invite back to active.
	expInvite, err := svc.Issue(ctx, IssueRequest{
		Kind:  KindMember,
		TTL:   time.Hour,
		Note:  strings.Repeat("n", MaxNoteLength+20),
		Actor: Actor{Via: ViaCLI},
	})
	require.NoError(t, err)
	expOwner := OwnerDigest("local-pending-v1", uuid.New().String())
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = svc.ReserveTx(ctx, tx, ReserveInput{
		Code:            expInvite.Code,
		ReservationID:   uuid.New(),
		ReservationKind: ReservationLocalPending,
		OwnerDigest:     expOwner,
		ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
	})
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	_, err = db.Exec(`UPDATE service_invites SET reserved_at = NOW() - INTERVAL '2 minutes', reservation_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1`, expInvite.Summary.ID)
	require.NoError(t, err)
	swept, err := svc.SweepExpiredReservations(ctx)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, swept, int64(1))

	// ReleaseByOwnerDigestTx + RevokeRole(false) + GrantRole ErrOwnerExists.
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = svc.ReserveTx(ctx, tx, ReserveInput{
		Code:            expInvite.Code,
		ReservationID:   uuid.New(),
		ReservationKind: ReservationLocalPending,
		OwnerDigest:     expOwner,
		ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
	})
	require.NoError(t, err)
	require.NoError(t, svc.ReleaseByOwnerDigestTx(ctx, tx, expOwner))
	require.NoError(t, tx.Commit())

	revoked, err = svc.RevokeRole(ctx, uuid.New())
	require.NoError(t, err)
	assert.False(t, revoked)

	err = svc.GrantRole(ctx, GrantRoleRequest{
		UserID:     adminUser,
		Role:       RoleOwner,
		GrantedVia: "cli",
	})
	require.ErrorIs(t, err, ErrOwnerExists)
}

func TestServiceHandler_IntegrationLifecycle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, svc, _ := setupInviteTestDB(t)
	ctx := context.Background()

	plainUser := insertTestUser(t, db, "plain")
	ownerUser := insertTestUser(t, db, "httpowner")
	require.NoError(t, svc.GrantRole(ctx, GrantRoleRequest{
		UserID:     ownerUser,
		Role:       RoleAdmin,
		GrantedVia: "cli",
	}))

	h := NewHandler(svc)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if uid := c.GetHeader("X-Test-User"); uid != "" {
			c.Set("user_id", uid)
		}
		c.Next()
	})
	g := r.Group("/api/v1/service/invites")
	g.Use(RequireServiceInviteIssuer(svc, true))
	g.POST("", h.Issue)
	g.GET("", h.List)
	g.DELETE("/:id", h.Revoke)

	// Non-service-role user gets 403.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/service/invites", nil)
	req.Header.Set("X-Test-User", plainUser.String())
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)

	// Admin user issues invite -> 201.
	body, _ := json.Marshal(map[string]any{"ttl_seconds": 3600, "note": "via http"})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/service/invites", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", ownerUser.String())
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	var issuedResp struct {
		Invite InviteSummary `json:"invite"`
		Code   string        `json:"code"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &issuedResp))
	require.NotEmpty(t, issuedResp.Code)

	// List -> 200.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/service/invites?limit=10", nil)
	req.Header.Set("X-Test-User", ownerUser.String())
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	// Revoke -> 200, second revoke -> 409.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/service/invites/"+issuedResp.Invite.ID.String(), nil)
	req.Header.Set("X-Test-User", ownerUser.String())
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/service/invites/"+issuedResp.Invite.ID.String(), nil)
	req.Header.Set("X-Test-User", ownerUser.String())
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusConflict, w.Code)
}
