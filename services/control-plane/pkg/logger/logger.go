// Package logger provides structured logging utilities wrapping slog.
package logger

import (
	"context"
	"io"
	"log/slog"
	"os"
	"time"
)

// Logger wraps slog.Logger with convenience methods
type Logger struct {
	*slog.Logger
	handler slog.Handler
}

const (
	httpRequestMessage            = "HTTP Request"
	httpServerDiagnosticMessage   = "HTTP server diagnostic"
	ssoBrokerGuardRollbackMessage = "sso broker: one-shot guard rollback failed; state burned until TTL"
	ssoAuditMessage               = "sso audit"
	ssoMintedEvent                = "apple_client_secret_minted"
)

func newLogger(handler slog.Handler) *Logger {
	return &Logger{
		Logger:  slog.New(handler),
		handler: handler,
	}
}

// New creates a new logger based on environment
func New(environment string) *Logger {
	var handler slog.Handler

	if environment == "production" {
		// JSON output for production
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		})
	} else {
		// Pretty text output for development
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelDebug,
		})
	}

	return newLogger(handler)
}

// NewWithWriter constructs a Logger whose output is routed to the given
// io.Writer. Used by tests to capture log output into a bytes.Buffer for
// assertion. Mirrors New("development") — pretty text handler at
// slog.LevelDebug — because that is the environment tests run in.
func NewWithWriter(w io.Writer) *Logger {
	handler := slog.NewTextHandler(w, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	})
	return newLogger(handler)
}

// NewJSON is New("production")'s handler writing to w instead of os.Stdout:
// the account authority's journald lines, testable (#3587 PR-B2, B2-D28).
func NewJSON(w io.Writer) *Logger {
	return newLogger(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// LogHTTPRequest emits the sole routine HTTP completion record. It always uses
// the constructor's clean handler so attributes attached to the application
// logger, request context, or a derived logger cannot enter this stream.
func (l *Logger) LogHTTPRequest(at time.Time, path, statusClass, latencyBucket string) {
	l.logFixedRecord(at, slog.LevelInfo, httpRequestMessage,
		slog.String("path", path),
		slog.String("status_class", statusClass),
		slog.String("latency_bucket", latencyBucket),
	)
}

// LogHTTPServerDiagnostic emits the fixed diagnostic used only by net/http's
// server error writer. Callers apply rate limiting before invoking it.
func (l *Logger) LogHTTPServerDiagnostic(at time.Time) {
	l.logFixedRecord(at, slog.LevelWarn, httpServerDiagnosticMessage)
}

// LogSSOBrokerGuardRollback records the fixed one-shot guard rollback failure.
func (l *Logger) LogSSOBrokerGuardRollback(at time.Time) {
	l.logFixedRecord(at, slog.LevelWarn, ssoBrokerGuardRollbackMessage)
}

// LogSSOBrokerMinted records the fixed one-shot Apple client-secret mint event.
func (l *Logger) LogSSOBrokerMinted(at time.Time) {
	l.logFixedRecord(at, slog.LevelInfo, ssoAuditMessage, slog.String("event", ssoMintedEvent))
}

func (l *Logger) logFixedRecord(at time.Time, level slog.Level, message string, attrs ...slog.Attr) {
	if l == nil || l.handler == nil {
		return
	}
	ctx := context.Background()
	if !l.handler.Enabled(ctx, level) {
		return
	}
	record := slog.NewRecord(at.UTC().Truncate(time.Minute), level, message, 0)
	record.AddAttrs(attrs...)
	if err := l.handler.Handle(ctx, record); err != nil {
		// Output failures are intentionally terminal for this record: do not
		// retry, alter the completed response, or recursively log the error.
		return
	}
}

// Fatal logs a fatal error and exits
func (l *Logger) Fatal(msg string, args ...any) {
	l.Error(msg, args...)
	os.Exit(1)
}
