package middleware

import (
	"errors"
	"net/http"
	"syscall"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
)

// unmatchedRoutePath stands in for the path of a request that matched no route.
const unmatchedRoutePath = "<unmatched>"

type requestLogRecord struct {
	Path          string
	StatusClass   string
	LatencyBucket string
}

// Logger returns a gin.HandlerFunc that emits one privacy-preserving completion
// record for every request that reaches it.
func Logger(log *logger.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.FullPath()
		if path == "" {
			path = unmatchedRoutePath
		}

		c.Next()

		record := buildRequestLogRecord(path, requestCompletionStatus(c), time.Since(start))
		log.LogHTTPRequest(time.Now(), record.Path, record.StatusClass, record.LatencyBucket)
	}
}

func requestCompletionStatus(c *gin.Context) int {
	if c.IsAborted() && !c.Writer.Written() {
		if last := c.Errors.Last(); last != nil &&
			(errors.Is(last.Err, http.ErrAbortHandler) || errors.Is(last.Err, syscall.EPIPE) || errors.Is(last.Err, syscall.ECONNRESET)) {
			return 0
		}
	}
	return c.Writer.Status()
}

func buildRequestLogRecord(path string, status int, elapsed time.Duration) requestLogRecord {
	return requestLogRecord{
		Path:          path,
		StatusClass:   requestStatusClass(status),
		LatencyBucket: requestLatencyBucket(elapsed),
	}
}

func requestStatusClass(status int) string {
	switch {
	case status >= 100 && status < 200:
		return "1xx"
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "unknown"
	}
}

func requestLatencyBucket(elapsed time.Duration) string {
	switch {
	case elapsed < 100*time.Millisecond:
		return "lt_100ms"
	case elapsed < time.Second:
		return "100ms_to_1s"
	case elapsed < 5*time.Second:
		return "1s_to_5s"
	default:
		return "ge_5s"
	}
}
