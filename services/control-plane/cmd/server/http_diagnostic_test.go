package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPServerDiagnosticLoggerDiscardsInputAndRateLimitsByMinute(t *testing.T) {
	var out bytes.Buffer
	now := time.Date(2026, time.December, 26, 15, 42, 55, 0, time.UTC)
	diagnostic := newHTTPServerDiagnosticLoggerWithClock(logger.NewJSON(&out), func() time.Time { return now })
	diagnostic.Print("client-marker@example.test")
	diagnostic.Print("second-marker")
	now = now.Add(-time.Minute)
	diagnostic.Print("backward-clock-marker")
	now = now.Add(time.Minute)
	now = now.Add(time.Minute)
	diagnostic.Print("third-marker")

	assert.NotContains(t, out.String(), "marker")
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	require.Len(t, lines, 2)
	for _, line := range lines {
		var record map[string]string
		require.NoError(t, json.Unmarshal([]byte(line), &record))
		assert.Equal(t, map[string]string{
			"time":  record["time"],
			"level": "WARN",
			"msg":   "HTTP server diagnostic",
		}, record)
	}
	assert.Equal(t, "2026-12-26T15:42:00Z", mustDiagnosticTime(t, lines[0]))
	assert.Equal(t, "2026-12-26T15:43:00Z", mustDiagnosticTime(t, lines[1]))
}

func mustDiagnosticTime(t *testing.T, line string) string {
	t.Helper()
	var record map[string]string
	require.NoError(t, json.Unmarshal([]byte(line), &record))
	return record["time"]
}
