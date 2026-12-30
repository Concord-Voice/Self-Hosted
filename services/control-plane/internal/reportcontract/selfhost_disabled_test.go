package reportcontract

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	selfhostDisabledReportBody     = `{"canonical_version":1,"context_type":"channel","context_id":"22222222-2222-4222-8222-222222222222","category":"harassment","description":"owned-disabled-report-canary"}`
	selfhostDisabledScreenshotBody = "owned-disabled-screenshot-bytes-canary"
)

type selfhostDisabledRequestBody struct {
	reader *strings.Reader
	reads  int
}

func (body *selfhostDisabledRequestBody) Read(buffer []byte) (int, error) {
	body.reads++
	return body.reader.Read(buffer)
}

func (body *selfhostDisabledRequestBody) Close() error { return nil }

func newDisabledTestEngine(handler Handler, userID string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		if userID != "" {
			c.Set("user_id", userID)
		}
		c.Next()
	})
	engine.POST("/api/v1/reports", handler.Submit)
	engine.POST("/api/v1/reports/screenshots", handler.UploadScreenshot)
	return engine
}

func sendDisabledReportRequest(t *testing.T, handler Handler, path, payload, userID string) (*httptest.ResponseRecorder, *selfhostDisabledRequestBody) {
	t.Helper()
	body := &selfhostDisabledRequestBody{reader: strings.NewReader(payload)}
	request := httptest.NewRequest(http.MethodPost, path, body)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	newDisabledTestEngine(handler, userID).ServeHTTP(response, request)
	require.NoError(t, request.Body.Close())
	return response, body
}

func TestNewDisabledHandler_EnabledIsFalse(t *testing.T) {
	var handler Handler = NewDisabledHandler()
	require.NotNil(t, handler)
	assert.False(t, handler.Enabled())
}

func TestNewDisabledHandler_RefusesBeforeBodyRead(t *testing.T) {
	endpoints := []struct {
		name string
		path string
		body string
	}{
		{name: "Submit", path: "/api/v1/reports", body: selfhostDisabledReportBody},
		{name: "UploadScreenshot", path: "/api/v1/reports/screenshots", body: selfhostDisabledScreenshotBody},
	}

	cases := []struct {
		name, payload, userID, errorCode string
		status                           int
		wantNoStore                      bool
	}{
		{
			name:        "unauthenticated returns 401 before body read",
			userID:      "",
			status:      http.StatusUnauthorized,
			errorCode:   "unauthorized",
			wantNoStore: false,
		},
		{
			name:        "authenticated valid payload returns 503 reporting_disabled",
			userID:      "owned-disabled-reporter-canary",
			status:      http.StatusServiceUnavailable,
			errorCode:   "reporting_disabled",
			wantNoStore: true,
		},
		{
			name:        "authenticated malformed payload returns 503 reporting_disabled",
			payload:     "owned-disabled-malformed-canary",
			userID:      "owned-disabled-reporter-canary",
			status:      http.StatusServiceUnavailable,
			errorCode:   "reporting_disabled",
			wantNoStore: true,
		},
		{
			name:        "authenticated oversize payload returns 503 reporting_disabled",
			payload:     "owned-disabled-oversize-canary-" + strings.Repeat("x", 1<<20),
			userID:      "owned-disabled-reporter-canary",
			status:      http.StatusServiceUnavailable,
			errorCode:   "reporting_disabled",
			wantNoStore: true,
		},
	}

	for _, ep := range endpoints {
		for _, tc := range cases {
			t.Run(ep.name+"/"+tc.name, func(t *testing.T) {
				handler := NewDisabledHandler()
				payload := tc.payload
				if payload == "" {
					payload = ep.body
				}
				response, body := sendDisabledReportRequest(t, handler, ep.path, payload, tc.userID)
				assert.Equal(t, tc.status, response.Code)
				assert.JSONEq(t, `{"error":"`+tc.errorCode+`"}`, response.Body.String())
				if tc.wantNoStore {
					assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
				}
				assert.Zero(t, body.reads, "disabled reporting must refuse before any body read")
				for _, canary := range []string{
					"owned-disabled-report-canary",
					"owned-disabled-screenshot-bytes-canary",
					"owned-disabled-malformed-canary",
					"owned-disabled-oversize-canary",
					"owned-disabled-reporter-canary",
				} {
					assert.NotContains(t, response.Body.String(), canary)
				}
			})
		}
	}
}
