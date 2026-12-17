package billing

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type flakyServerChanger struct {
	failures, calls int
}

func (f *flakyServerChanger) OnServerTierChange(context.Context, uuid.UUID, string, string) error {
	f.calls++
	if f.calls <= f.failures {
		return errors.New("invalidate server tier cache: redis down")
	}
	return nil
}

func TestPushServerTier_RetriesUntilBroadcastSucceeds(t *testing.T) {
	var logs bytes.Buffer
	changer := &flakyServerChanger{failures: 1}
	s := &Service{ServerChanger: changer, Log: logger.NewWithWriter(&logs)}

	s.pushServerTier(t.Context(), "sub_test_push", uuid.New(), "groundspeed", "mach2")

	assert.Equal(t, 2, changer.calls)
	assert.NotContains(t, logs.String(), "server tier change push failed")
}

func TestPushServerTier_GivesUpAfterBoundedAttempts(t *testing.T) {
	var logs bytes.Buffer
	changer := &flakyServerChanger{failures: 100}
	s := &Service{ServerChanger: changer, Log: logger.NewWithWriter(&logs)}

	s.pushServerTier(t.Context(), "sub_test_push", uuid.New(), "groundspeed", "mach2")

	assert.Equal(t, serverTierPushAttempts, changer.calls)
	assert.Contains(t, logs.String(), "server tier change push failed")
}

// A budget that ends during the backoff starts no further attempt.
func TestRetryTierPush_StopsWhenBudgetEndsMidBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	err := retryTierPush(ctx, func(context.Context) error {
		calls++
		time.AfterFunc(serverTierPushBackoff/10, cancel)
		return errors.New("invalidate server tier cache: redis down")
	})

	assert.Error(t, err)
	assert.Equal(t, 1, calls)
}
