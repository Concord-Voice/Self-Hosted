package reportcontract

import (
	"errors"
	"time"
)

// ErrStaleTimestamp is returned when a report/v1 envelope timestamp falls
// outside the asymmetric freshness window.
var ErrStaleTimestamp = errors.New("stale timestamp")

const (
	// WindowPast accepts up to 300 seconds of past latency.
	WindowPast = 300 * time.Second
	// WindowFuture accepts up to 30 seconds of forward clock skew.
	WindowFuture = 30 * time.Second
	// NonceTTL exceeds WindowPast + WindowFuture so a nonce never expires while
	// its timestamp remains in-window.
	NonceTTL = 360 * time.Second
)

// CheckTimestamp enforces the asymmetric freshness window (-300s / +30s).
func CheckTimestamp(now time.Time, unixSecs int64) error {
	t := time.Unix(unixSecs, 0)
	if t.After(now.Add(WindowFuture)) || t.Before(now.Add(-WindowPast)) {
		return ErrStaleTimestamp
	}
	return nil
}
