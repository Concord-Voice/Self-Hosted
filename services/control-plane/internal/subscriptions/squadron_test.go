package subscriptions_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/subscriptions"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func getMe(t *testing.T, h *subscriptions.Handler, userID uuid.UUID) subscriptions.StatusDTO {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/subscriptions/me", nil)
	c.Set("user_id", userID.String())
	h.GetMe(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var dto subscriptions.StatusDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dto))
	return dto
}

func TestGetMe_SquadronRosterAndGrace(t *testing.T) {
	h, _, db := newTestHandler(t)
	payer := testdb.CreateUser(t, db)
	m1 := testdb.CreateUser(t, db)
	m2 := testdb.CreateUser(t, db)
	graceUser := testdb.CreateUser(t, db)

	periodEnd := time.Now().UTC().Add(30 * 24 * time.Hour)
	var subID uuid.UUID
	require.NoError(t, db.QueryRow(`INSERT INTO subscriptions
		(user_id, tier, status, source, current_period_end, stripe_customer_id, stripe_subscription_id, plan, billing_interval)
		VALUES ($1, 'premium', 'active', 'stripe', $2, $3, $4, 'squadron4_mach1', 'month') RETURNING id`,
		payer, periodEnd, "cus_"+uuid.NewString()[:8], "sub_"+uuid.NewString()[:8]).Scan(&subID))

	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO subscription_seats
		(subscription_id, payer_user_id, holder_user_id, state, invite_expires_at, activated_at)
		VALUES ($1, $2, $3, 'active', $4, $5)`,
		subID, payer, m1, now.Add(7*24*time.Hour), now)
	require.NoError(t, err)

	_, err = db.Exec(`INSERT INTO subscription_seats
		(subscription_id, payer_user_id, holder_user_id, state, invite_expires_at, activated_at, leaving_at)
		VALUES ($1, $2, $3, 'leaving', $4, $5, $6)`,
		subID, payer, m2, now.Add(7*24*time.Hour), now, now)
	require.NoError(t, err)

	graceUntil := now.Add(6 * 24 * time.Hour)
	_, err = db.Exec(`INSERT INTO user_conversion_graces (user_id, source_plan, grace_until) VALUES ($1, 'squadron4_mach1', $2)`,
		graceUser, graceUntil)
	require.NoError(t, err)

	payerDTO := getMe(t, h, payer)
	assert.Len(t, payerDTO.Seats, 2)
	assert.Equal(t, "active", payerDTO.Seats[0].State)
	assert.Equal(t, "leaving", payerDTO.Seats[1].State)
	require.NotNil(t, payerDTO.Seats[1].LeavingAt)

	m2DTO := getMe(t, h, m2)
	assert.Equal(t, "premium", m2DTO.Tier)
	require.NotNil(t, m2DTO.Seat)
	assert.Equal(t, "leaving", m2DTO.Seat.State)
	require.NotNil(t, m2DTO.Seat.LeavingAt)

	graceDTO := getMe(t, h, graceUser)
	assert.Equal(t, "premium", graceDTO.Tier)
	assert.Equal(t, "grace", graceDTO.Status)
	assert.Equal(t, "grace", graceDTO.Source)
	require.NotNil(t, graceDTO.Grace)
	assert.Equal(t, "squadron4_mach1", graceDTO.Grace.SourcePlan)
}
