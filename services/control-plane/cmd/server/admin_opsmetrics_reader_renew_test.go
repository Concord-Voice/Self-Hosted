package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The renewal loop calls renew once per tick while the reader is enabled,
// reports a failure and retries on the next tick, and stops when the reader is
// closed (disable or shutdown).
func TestAdminOpsMetricsReaderRenewal_OncePerTickUntilStopped(t *testing.T) {
	ticks := make(chan time.Time)
	var calls, failures atomic.Int32
	renewed := make(chan struct{}, 8)
	stop := startAdminOpsMetricsReaderRenewal(ticks, func(context.Context) error {
		n := calls.Add(1)
		renewed <- struct{}{}
		if n == 2 {
			return errors.New("refused")
		}
		return nil
	}, func(error) { failures.Add(1) })

	for range 3 {
		ticks <- time.Now()
		<-renewed
	}
	assert.EqualValues(t, 3, calls.Load())
	assert.EqualValues(t, 1, failures.Load())

	stop()
	stop() // idempotent
	select {
	case ticks <- time.Now():
		t.Fatal("the loop still receives ticks after stop")
	case <-time.After(50 * time.Millisecond):
	}
	assert.EqualValues(t, 3, calls.Load())
}

func TestAdminOpsMetricsReaderRenewal_Interval(t *testing.T) {
	require.Equal(t, time.Hour, adminOpsMetricsReaderRenewInterval)
}
