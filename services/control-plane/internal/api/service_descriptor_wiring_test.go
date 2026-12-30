package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestBuildServiceDescriptorHandler_WiredServiceID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	serviceID := uuid.New()
	cfg := &config.Config{
		InstanceType:       "self-hosted",
		ServerVersion:      "0.6.0",
		ServiceDisplayName: "Home Voice",
	}

	h := buildServiceDescriptorHandler(cfg, nil, serviceID, true, false, logger.New("test"))
	require.NotNil(t, h)

	r := gin.New()
	r.GET("/api/v1/service/descriptor", h.GetDescriptor)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/service/descriptor", nil)
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Cache-Control"), "no-store")
	assert.Equal(t, "no-cache", w.Header().Get("Pragma"))

	var body struct {
		SchemaVersion   int `json:"schemaVersion"`
		ProtocolVersion int `json:"protocolVersion"`
		Service         struct {
			ID           string `json:"id"`
			DisplayName  string `json:"displayName"`
			InstanceType string `json:"instanceType"`
		} `json:"service"`
		Capabilities struct {
			Media bool `json:"media"`
		} `json:"capabilities"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Equal(t, 1, body.SchemaVersion)
	assert.Equal(t, 1, body.ProtocolVersion)
	assert.Equal(t, serviceID.String(), body.Service.ID)
	assert.Equal(t, "Home Voice", body.Service.DisplayName)
	assert.Equal(t, "self-hosted", body.Service.InstanceType)
}

func TestBuildServiceDescriptorHandler_NilServiceIDWithoutDB(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{InstanceType: "self-hosted"}

	h := buildServiceDescriptorHandler(cfg, nil, uuid.Nil, false, false, logger.New("test"))
	require.NotNil(t, h)

	r := gin.New()
	r.GET("/api/v1/service/descriptor", h.GetDescriptor)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/service/descriptor", nil)
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Contains(t, w.Header().Get("Cache-Control"), "no-store")
}

func TestServiceDescriptorRoute_RateLimited(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cfg := &config.Config{InstanceType: "self-hosted", ServerVersion: "0.6.0"}
	h := buildServiceDescriptorHandler(cfg, nil, uuid.New(), false, false, logger.New("test"))

	r := gin.New()
	r.GET("/api/v1/service/descriptor", middleware.RateLimitByIP(rdb, 30, time.Minute), h.GetDescriptor)

	for i := 0; i < 30; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/service/descriptor", nil)
		req.RemoteAddr = "198.51.100.10:12345"
		r.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, "request %d should succeed", i+1)
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/service/descriptor", nil)
	req.RemoteAddr = "198.51.100.10:12345"
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
}
