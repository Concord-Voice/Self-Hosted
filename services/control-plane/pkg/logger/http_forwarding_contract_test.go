package logger

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This is a local forwarding-contract simulation, not evidence about an
// installed collector or deletion. It proves the replay fixture carries the
// captured source minute unchanged and never uses its retry clock as origin.
func TestHTTPRecordForwardingContractPreservesCapturedSourceMinute(t *testing.T) {
	var captured bytes.Buffer
	source := time.Date(2026, time.December, 26, 15, 42, 51, 0, time.UTC)
	NewJSON(&captured).LogHTTPRequest(source, "/health", "2xx", "lt_100ms")
	payload := append([]byte(nil), captured.Bytes()...)

	for _, limit := range []time.Duration{7 * 24 * time.Hour, 45 * 24 * time.Hour} {
		deadline := source.Truncate(time.Minute).Add(limit)
		first, firstDeadline, accepted := reopenHTTPForwardingFixture(payload, source.Add(time.Hour), limit)
		require.True(t, accepted)
		assert.Equal(t, payload, first, "forwarding must preserve exact captured bytes")
		assert.Equal(t, deadline, firstDeadline)

		second, secondDeadline, accepted := reopenHTTPForwardingFixture(first, source.Add(2*time.Hour), limit)
		require.True(t, accepted)
		assert.Equal(t, first, second, "a retry must forward the original bytes unchanged")
		assert.Equal(t, firstDeadline, secondDeadline, "a retry must keep the original deadline")
		_, _, accepted = reopenHTTPForwardingFixture(payload, deadline, limit)
		assert.False(t, accepted, "expiry is inclusive at the cutoff")
	}
	_, _, accepted := reopenHTTPForwardingFixture([]byte("null"), source.Add(time.Hour), 7*24*time.Hour)
	assert.False(t, accepted, "a missing source time cannot establish a new window")
}

func reopenHTTPForwardingFixture(payload []byte, retryAt time.Time, limit time.Duration) ([]byte, time.Time, bool) {
	var record map[string]string
	if json.Unmarshal(payload, &record) != nil {
		return nil, time.Time{}, false
	}
	source, err := time.Parse(time.RFC3339, record["time"])
	if err != nil {
		return nil, time.Time{}, false
	}
	deadline := source.Add(limit)
	if !retryAt.Before(deadline) {
		return nil, deadline, false
	}
	return append([]byte(nil), payload...), deadline, true
}
