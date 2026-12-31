package auth_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fail only the selected post-verification operation. The initial
// reservation still goes through the normal test Redis client.
type bookkeepingFailure struct{ mode string }

func (h bookkeepingFailure) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h bookkeepingFailure) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h bookkeepingFailure) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if cmd.Name() == "evalsha" || cmd.Name() == "eval" {
			for _, arg := range cmd.Args() {
				if mode, ok := arg.(string); ok && mode == h.mode {
					return errors.New("private bookkeeping failure")
				}
			}
		}
		return next(ctx, cmd)
	}
}

func TestVerifyPasswordBookkeepingEmitsOnlyDependencyOutcome(t *testing.T) {
	for _, mode := range []string{"checked", "clear"} {
		t.Run(mode, func(t *testing.T) {
			rig := newAdapterRig(t)
			value := uuid.NewString()
			id := insertAdapterUser(t, rig, "bookkeeping@example.test", "bookkeeping", value)
			events := &refreshEventRecorder{}
			rig.Handler.SetSecurityEvents(events)
			rig.Redis.AddHook(bookkeepingFailure{mode: mode})
			if mode == "checked" {
				value = uuid.NewString()
			}
			_, err := rig.Handler.VerifyPassword(t.Context(), id, value)
			if mode == "checked" {
				require.ErrorIs(t, err, auth.ErrInvalidCredentials)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, []securityevent.Event{{
				EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded,
				Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonDependencyUnavailable,
			}}, events.events)
		})
	}
}
