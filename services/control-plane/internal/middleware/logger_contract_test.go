package middleware

import (
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestRequestStatusClass(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   string
	}{
		{name: "1xx", status: 100, want: "1xx"},
		{name: "2xx", status: http.StatusOK, want: "2xx"},
		{name: "3xx", status: http.StatusTemporaryRedirect, want: "3xx"},
		{name: "4xx", status: http.StatusNotFound, want: "4xx"},
		{name: "5xx", status: http.StatusInternalServerError, want: "5xx"},
		{name: "below HTTP range", status: 99, want: "unknown"},
		{name: "above HTTP range", status: 600, want: "unknown"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, requestStatusClass(tc.status))
		})
	}
}

func TestRequestCompletionStatusTreatsOnlyUnwrittenAbortedDisconnectsAsUnknown(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name    string
		err     error
		staged  bool
		written bool
		want    int
	}{
		{name: "EPIPE before write", err: syscall.EPIPE, want: 0},
		{name: "connection reset before write", err: syscall.ECONNRESET, want: 0},
		{name: "staged but uncommitted response is unknown", err: syscall.EPIPE, staged: true, want: 0},
		{name: "committed response remains credible", err: syscall.EPIPE, staged: true, written: true, want: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			context, _ := gin.CreateTestContext(recorder)
			if tc.staged {
				context.Status(http.StatusNoContent)
			}
			if tc.written {
				context.Writer.WriteHeaderNow()
				assert.True(t, context.Writer.Written())
			}
			_ = context.Error(tc.err)
			context.Abort()
			assert.Equal(t, tc.want, requestCompletionStatus(context))
		})
	}
}

func TestRequestLatencyBucketBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		elapsed time.Duration
		want    string
	}{
		{name: "zero", elapsed: 0, want: "lt_100ms"},
		{name: "just below 100ms", elapsed: 100*time.Millisecond - time.Nanosecond, want: "lt_100ms"},
		{name: "100ms", elapsed: 100 * time.Millisecond, want: "100ms_to_1s"},
		{name: "just below 1s", elapsed: time.Second - time.Nanosecond, want: "100ms_to_1s"},
		{name: "1s", elapsed: time.Second, want: "1s_to_5s"},
		{name: "just below 5s", elapsed: 5*time.Second - time.Nanosecond, want: "1s_to_5s"},
		{name: "5s", elapsed: 5 * time.Second, want: "ge_5s"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, requestLatencyBucket(tc.elapsed))
		})
	}
}

func TestBuildRequestLogRecordUsesOnlyClassifiedValues(t *testing.T) {
	got := buildRequestLogRecord("/api/v1/invites/:code/preview", http.StatusUnauthorized, 100*time.Millisecond)

	assert.Equal(t, requestLogRecord{
		Path:          "/api/v1/invites/:code/preview",
		StatusClass:   "4xx",
		LatencyBucket: "100ms_to_1s",
	}, got)
}
