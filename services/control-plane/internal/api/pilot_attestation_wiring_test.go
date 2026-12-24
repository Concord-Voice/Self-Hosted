package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/updates"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestPilotTicketHandlers_AttestationWiring(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	l := logger.New("error")
	h := updates.NewPilotHandler(&config.Config{InstanceType: config.InstanceTypeSaaS}, nil, rdb, nil, nil, nil, l)

	withAtt := pilotTicketHandlers(&config.Config{RequireClientAttestation: true, JWTSecret: "secret"}, rdb, nil, nil, l, h)
	withoutAtt := pilotTicketHandlers(&config.Config{RequireClientAttestation: false, JWTSecret: "secret"}, rdb, nil, nil, l, h)
	assert.Len(t, withAtt, 7)
	assert.Len(t, withoutAtt, 6)

	// Verify the attestation gate rejects missing X-Attestation-Token with 403.
	r := gin.New()
	r.POST("/updates/pilot/ticket", func(c *gin.Context) {
		c.Set("user_id", uuid.New())
		c.Set("session_id", uuid.New().String())
		c.Next()
	}, middleware.RequireSessionHeaderMatchesToken(), middleware.RequireAttestation(true, rdb, l), h.IssueTicket)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/updates/pilot/ticket", nil)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusForbidden, w.Code)
}
