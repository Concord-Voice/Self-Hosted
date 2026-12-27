package middleware_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoggerLogsRoutePatternNotBearerCode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	router := gin.New()
	router.Use(middleware.RequestID(), middleware.Logger(logger.NewJSON(&buf)))
	router.GET("/invites/:code/preview", func(c *gin.Context) { c.Status(http.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/invites/BEARERCODE123/preview", nil)
	req.Header.Set(middleware.RequestIDHeader, "req-abc")
	router.ServeHTTP(httptest.NewRecorder(), req)

	records := requestLogRecords(t, &buf)
	require.Len(t, records, 1)
	assertRequestLogRecord(t, records[0], "/invites/:code/preview", "2xx")
	assert.NotContains(t, buf.String(), "BEARERCODE123", "the concrete path carries the bearer code (CWE-532)")
	assert.NotContains(t, buf.String(), "req-abc", "request IDs must stay on the wire, not in routine output")
}

// An unmatched request is not a refused one: CORS answers every preflight 204
// before any route matches, and the desktop client preflights each invite and
// friend-code call, so the raw path there carries a code in use.
func TestLoggerNeverLogsAnUnmatchedPath(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	router := gin.New()
	router.Use(
		middleware.RequestID(),
		middleware.Logger(logger.NewJSON(&buf)),
		middleware.CORS([]string{"https://app.example"}),
	)
	router.GET("/invites/:code/preview", func(c *gin.Context) { c.Status(http.StatusOK) })

	preflight := httptest.NewRequest(http.MethodOptions, "/invites/PREFLIGHTCODE/preview", nil)
	preflight.Header.Set("Origin", "https://app.example")
	router.ServeHTTP(httptest.NewRecorder(), preflight)
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodHead, "/invites/HEADCODE/icon", nil))
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/nope/MISSCODE", nil))

	records := requestLogRecords(t, &buf)
	require.Len(t, records, 3)
	assertRequestLogRecord(t, records[0], "<unmatched>", "2xx")
	assertRequestLogRecord(t, records[1], "<unmatched>", "4xx")
	assertRequestLogRecord(t, records[2], "<unmatched>", "4xx")
	for _, code := range []string{"PREFLIGHTCODE", "HEADCODE", "MISSCODE"} {
		assert.NotContains(t, buf.String(), code)
	}
}

func requestLogRecords(t *testing.T, out *bytes.Buffer) []map[string]string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	records := make([]map[string]string, 0, len(lines))
	for _, line := range lines {
		var record map[string]string
		require.NoError(t, json.Unmarshal([]byte(line), &record))
		records = append(records, record)
	}
	return records
}

func assertRequestLogRecord(t *testing.T, record map[string]string, path, statusClass string) {
	t.Helper()
	require.Len(t, record, 6, "routine request records must have an exhaustive schema")
	assert.Equal(t, "INFO", record["level"])
	assert.Equal(t, "HTTP Request", record["msg"])
	assert.Equal(t, path, record["path"])
	assert.Equal(t, statusClass, record["status_class"])
	assert.Contains(t, []string{"lt_100ms", "100ms_to_1s", "1s_to_5s", "ge_5s"}, record["latency_bucket"])
	timestamp, err := time.Parse(time.RFC3339, record["time"])
	require.NoError(t, err)
	assert.Equal(t, 0, timestamp.Second())
	assert.Equal(t, 0, timestamp.Nanosecond())
}
