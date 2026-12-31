package logger

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLogHTTPRequestUsesOnlyTheApprovedRecord(t *testing.T) {
	at := time.Date(2026, time.December, 26, 15, 42, 59, 999999999, time.FixedZone("test", -5*60*60))
	want := map[string]string{
		"time":           "2026-12-26T20:42:00Z",
		"level":          "INFO",
		"msg":            "HTTP Request",
		"path":           "/api/v1/invites/:code/preview",
		"status_class":   "2xx",
		"latency_bucket": "lt_100ms",
	}

	t.Run("JSON", func(t *testing.T) {
		var out bytes.Buffer
		log := NewJSON(&out)
		log.Logger = log.With("forbidden", "identity")
		log.LogHTTPRequest(at, want["path"], want["status_class"], want["latency_bucket"])

		line := strings.TrimSuffix(out.String(), "\n")
		require.NotEmpty(t, line)
		assert.NotContains(t, line, "identity")
		var got map[string]string
		require.NoError(t, json.Unmarshal([]byte(line), &got))
		assert.Equal(t, want, got)
		assert.Equal(t, 1, strings.Count(out.String(), "\n"))
	})

	t.Run("text", func(t *testing.T) {
		var out bytes.Buffer
		log := NewWithWriter(&out)
		log.Logger = log.With("forbidden", "identity")
		log.LogHTTPRequest(at, want["path"], want["status_class"], want["latency_bucket"])

		wantLine := "time=2026-12-26T20:42:00.000Z level=INFO msg=\"HTTP Request\" path=/api/v1/invites/:code/preview status_class=2xx latency_bucket=lt_100ms\n"
		assert.Equal(t, wantLine, out.String())
	})
}

func TestFixedHTTPRecordsFailClosedWhenOutputCannotAcceptThem(t *testing.T) {
	t.Run("nil logger", func(t *testing.T) {
		assert.NotPanics(t, func() { (&Logger{}).LogHTTPRequest(time.Now(), "/", "2xx", "lt_100ms") })
	})
	t.Run("disabled handler", func(t *testing.T) {
		var out bytes.Buffer
		log := newLogger(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelError}))
		log.LogHTTPRequest(time.Now(), "/", "2xx", "lt_100ms")
		assert.Empty(t, out.String())
	})
	t.Run("failing writer", func(t *testing.T) {
		log := NewJSON(failingWriter{})
		assert.NotPanics(t, func() { log.LogHTTPServerDiagnostic(time.Now()) })
	})
}

func TestLogSSOBrokerGuardRollbackUsesFixedRecord(t *testing.T) {
	at := time.Date(2026, time.December, 26, 15, 42, 59, 0, time.FixedZone("test", -5*60*60))
	for name, newLog := range map[string]func(io.Writer) *Logger{"JSON": NewJSON, "text": NewWithWriter} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			log := newLog(&out)
			log.Logger = log.With("state", "secret-state")
			log.LogSSOBrokerGuardRollback(at)
			assert.NotContains(t, out.String(), "secret-state")
			assert.NotContains(t, out.String(), "raw error")
			assert.Contains(t, out.String(), "sso broker: one-shot guard rollback failed; state burned until TTL")
		})
	}
}

func TestLogSSOBrokerMintedUsesCleanMinuteRecord(t *testing.T) {
	at := time.Date(2026, time.December, 26, 15, 42, 59, 0, time.FixedZone("test", -5*60*60))
	for name, newLog := range map[string]func(io.Writer) *Logger{"JSON": NewJSON, "text": NewWithWriter} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			log := newLog(&out)
			log.Logger = log.With("state", "secret-state")
			log.LogSSOBrokerMinted(at)
			assert.NotContains(t, out.String(), "secret-state")
			if name == "JSON" {
				var record map[string]string
				require.NoError(t, json.Unmarshal(bytes.TrimSpace(out.Bytes()), &record))
				assert.Equal(t, map[string]string{
					"time": "2026-12-26T20:42:00Z", "level": "INFO", "msg": "sso audit", "event": "apple_client_secret_minted",
				}, record)
				return
			}
			assert.Equal(t, "time=2026-12-26T20:42:00.000Z level=INFO msg=\"sso audit\" event=apple_client_secret_minted\n", out.String())
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, assert.AnError }
