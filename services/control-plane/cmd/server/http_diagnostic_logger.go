package main

import (
	stdlog "log"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type httpServerDiagnosticWriter struct {
	log *logger.Logger
	now func() time.Time

	lastMinute    time.Time
	hasLastMinute bool
}

func newHTTPServerDiagnosticLogger(log *logger.Logger) *stdlog.Logger {
	return newHTTPServerDiagnosticLoggerWithClock(log, time.Now)
}

func newHTTPServerDiagnosticLoggerWithClock(log *logger.Logger, now func() time.Time) *stdlog.Logger {
	if now == nil {
		now = time.Now
	}
	return stdlog.New(&httpServerDiagnosticWriter{log: log, now: now}, "", 0)
}

// Write is called serially by the stdlib logger. It never copies server-provided
// diagnostic bytes into another sink and only advances the emitted minute.
func (w *httpServerDiagnosticWriter) Write(p []byte) (int, error) {
	minute := w.now().UTC().Truncate(time.Minute)
	emit := !w.hasLastMinute || minute.After(w.lastMinute)
	if emit && w.log != nil {
		w.lastMinute = minute
		w.hasLastMinute = true
		w.log.LogHTTPServerDiagnostic(minute)
	}
	return len(p), nil
}
