//nolint:revive // "api" is the established package name shared with router.go.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/reportcontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
)

type fakeReportHandler struct {
	enabled         bool
	submitCalls     int
	screenshotCalls int
}

func (f *fakeReportHandler) Submit(c *gin.Context) {
	f.submitCalls++
	c.Status(http.StatusAccepted)
}

func (f *fakeReportHandler) UploadScreenshot(c *gin.Context) {
	f.screenshotCalls++
	c.Status(http.StatusAccepted)
}

func (f *fakeReportHandler) Enabled() bool {
	return f.enabled
}

func TestBuildReportHandler(t *testing.T) {
	t.Run("nil ReportHandler returns disabled handler on saas", func(t *testing.T) {
		got := buildReportHandler(&config.Config{InstanceType: config.InstanceTypeSaaS}, RouterDependencies{})
		require.NotNil(t, got)
		assert.False(t, got.Enabled())
		assert.IsType(t, &reportcontract.DisabledHandler{}, got)
	})

	t.Run("disabled fake handler returns disabled handler on saas", func(t *testing.T) {
		fake := &fakeReportHandler{enabled: false}
		got := buildReportHandler(&config.Config{InstanceType: config.InstanceTypeSaaS}, RouterDependencies{
			ReportHandler: fake,
		})
		require.NotNil(t, got)
		assert.False(t, got.Enabled())
		assert.IsType(t, &reportcontract.DisabledHandler{}, got)
		assert.NotSame(t, fake, got)
	})

	for _, raw := range []string{"self-hosted", "SELF-HOSTED", " Self-Hosted "} {
		t.Run("self-hosted/"+raw+" clamps injected enabled handler to disabled", func(t *testing.T) {
			fake := &fakeReportHandler{enabled: true}
			got := buildReportHandler(&config.Config{InstanceType: raw}, RouterDependencies{
				ReportHandler: fake,
			})
			require.NotNil(t, got)
			assert.False(t, got.Enabled())
			assert.IsType(t, &reportcontract.DisabledHandler{}, got)
			assert.NotSame(t, fake, got)
		})
	}

	t.Run("saas with enabled fake handler returns injected handler", func(t *testing.T) {
		fake := &fakeReportHandler{enabled: true}
		got := buildReportHandler(&config.Config{InstanceType: config.InstanceTypeSaaS}, RouterDependencies{
			ReportHandler: fake,
		})
		assert.Same(t, fake, got)
		assert.True(t, got.Enabled())
	})
}

func newReportWiringRouter(t *testing.T, instance string, reportHandler reportcontract.Handler) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { require.NoError(t, rdb.Close()) })
	db, _ := testdb.SetupTestDB(t)
	natsURL, busKeys := natstest.DisconnectedBus(t)
	cfg := &config.Config{
		BusMAC:                      busKeys,
		WSEventBudget:               config.WSEventBudgetConfig{Enabled: false, ScalePercent: 100},
		Environment:                 "test",
		InstanceType:                instance,
		JWTSecret:                   "owned-report-wiring-signing-input", // #nosec G101 -- synthetic fixture signing input
		NATSUrl:                     natsURL,
		AllowedOrigins:              adminRoutesUserOrigins(),
		MFAEncryptionKey:            strings.Repeat("0", 64),
		MFAEncryptionKeyVersion:     1,
		WebAuthnRPID:                "localhost",
		WebAuthnRPOrigins:           []string{"http://localhost:3001"},
		AdminConsoleEnabled:         true,
		AdminWebAuthnRPID:           "admin.example.org",
		AdminWebAuthnRPOrigins:      []string{adminRoutesConsoleOrigin},
		AdminWebAuthnAllowedAAGUIDs: []string{"ee882879-721c-4913-9775-3dfcce97072a"},
		CFAccessAUD:                 "test-access-aud",
		CFAccessTeamDomain:          "https://team.cloudflareaccess.com",
	}
	router, hub, natsClient, opsRuntime, enforcer, _, closePresence, _, _, _, err := NewRouter(
		t.Context(), db, rdb, cfg, nil, logger.NewWithWriter(io.Discard),
		RouterDependencies{
			DisableAdministratorOverrideCleanup: true,
			SecurityEvents:                      &eventRecorder{},
			ReportHandler:                       reportHandler,
			Store:                               &feedbackScreenshotStore{objects: map[string][]byte{}},
			MediaDiskWatermark:                  media.NewDiskWatermark(true, logger.NewWithWriter(io.Discard)),
			PresenceHistory: presencehistory.NewService(db,
				presencehistory.BuildDisclosure(presencehistory.DisclosureOptions{InstanceType: instance}), true),
		},
	)
	require.NoError(t, err)
	require.NotNil(t, natsClient)
	require.False(t, natsClient.IsConnected())
	t.Cleanup(func() {
		closePresence()
		hub.Shutdown()
		enforcer.Close()
		if closeErr := natsClient.Close(); closeErr != nil &&
			!errors.Is(closeErr, natsclient.ErrDrainSkippedReconnecting) &&
			!errors.Is(closeErr, natsclient.ErrDrainNothingToDo) {
			require.NoError(t, closeErr)
		}
		require.NoError(t, opsRuntime.Stop(context.Background()))
	})
	return router
}

func assertCapabilitiesContentReporting(t *testing.T, router http.Handler, want bool) {
	t.Helper()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/capabilities", nil))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var body struct {
		Features map[string]json.RawMessage `json:"features"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	raw, present := body.Features["contentReportingSupported"]
	require.True(t, present, "contentReportingSupported must be explicitly present in capabilities")

	var got bool
	require.NoError(t, json.Unmarshal(raw, &got))
	assert.Equal(t, want, got)
}

func TestReportWiring_SelfHostedRouter(t *testing.T) {
	t.Run("newAdminRoutesRouter defaults to disabled capabilities and 401 unauthenticated", func(t *testing.T) {
		router := newAdminRoutesRouter(t, &eventRecorder{})
		assertCapabilitiesContentReporting(t, router, false)

		for _, path := range []string{"/api/v1/reports", "/api/v1/reports/screenshots"} {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
			assert.Equal(t, http.StatusUnauthorized, w.Code, "path=%s body=%s", path, w.Body.String())
		}
	})

	t.Run("self-hosted with injected enabled ReportHandler still reports false and 401 unauthenticated", func(t *testing.T) {
		fake := &fakeReportHandler{enabled: true}
		router := newReportWiringRouter(t, config.InstanceTypeSelfHosted, fake)
		assertCapabilitiesContentReporting(t, router, false)

		for _, path := range []string{"/api/v1/reports", "/api/v1/reports/screenshots"} {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
			assert.Equal(t, http.StatusUnauthorized, w.Code, "path=%s body=%s", path, w.Body.String())
		}
		assert.Zero(t, fake.submitCalls)
		assert.Zero(t, fake.screenshotCalls)
	})
}

func TestReportWiring_SaaSRouterWithInjectedHandler(t *testing.T) {
	fake := &fakeReportHandler{enabled: true}
	router := newReportWiringRouter(t, config.InstanceTypeSaaS, fake)
	assertCapabilitiesContentReporting(t, router, true)

	for _, path := range []string{"/api/v1/reports", "/api/v1/reports/screenshots"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
		assert.Equal(t, http.StatusUnauthorized, w.Code, "path=%s body=%s", path, w.Body.String())
	}
	assert.Zero(t, fake.submitCalls)
	assert.Zero(t, fake.screenshotCalls)
}
