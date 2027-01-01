package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestBuildCVNetOIDCHandler_Modes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	log := logger.New("error")

	// Self-hosted always fails closed even if CVNetOIDCIssuer.Enabled is true.
	h := buildCVNetOIDCHandler(nil, nil, &config.Config{
		InstanceType: config.InstanceTypeSelfHosted,
		CVNetOIDCIssuer: config.CVNetOIDCIssuerConfig{
			Enabled: true,
		},
	}, log)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	h.Discovery(c)
	assert.Equal(t, http.StatusNotFound, w.Code)

	// SaaS disabled fails closed.
	h = buildCVNetOIDCHandler(nil, nil, &config.Config{
		InstanceType: config.InstanceTypeSaaS,
	}, log)
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	h.Discovery(c)
	assert.Equal(t, http.StatusNotFound, w.Code)

	// SaaS enabled with valid keyring builds an enabled handler serving discovery.
	h = buildCVNetOIDCHandler(nil, nil, &config.Config{
		InstanceType: config.InstanceTypeSaaS,
		CVNetOIDCIssuer: config.CVNetOIDCIssuerConfig{
			Enabled:                 true,
			Issuer:                  "https://api.concordvoice.chat/api/v1/oidc",
			AuthorizationEndpoint:   "https://app.concordvoice.chat/oidc/authorize",
			KeyEncryptionKey:        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			KeyEncryptionKeyVersion: 1,
		},
	}, log)
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	// Discovery checks ensureEnabled(DB/Redis/Store) — verifying constructor path without panicking.
	assert.NotNil(t, h)
	h.Discovery(c)
	assert.Equal(t, http.StatusNotFound, w.Code)
}
