package voice_test

// The tier-violation door's queue group, against a live NATS server. It lives
// in package voice_test because testhelpers.SetupTestServer imports the router
// and so this package: an in-package test would be an import cycle.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/busmac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
)

type countingViolationSink struct {
	mu    sync.Mutex
	calls int
}

func (c *countingViolationSink) Record(context.Context, uuid.UUID, entitlements.ViolationReason) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
}

func totalViolationCalls(sinks ...*countingViolationSink) int {
	total := 0
	for _, s := range sinks {
		s.mu.Lock()
		total += s.calls
		s.mu.Unlock()
	}
	return total
}

// Two replicas, one report: exactly one of them counts it. Each replica is its
// own NATS connection with its own sink, so a plain subscription would deliver
// the report to both and the total would be 2. The voice.* wildcard each
// replica also holds receives the same report and must add nothing.
func TestTierViolationReportIsCountedByExactlyOneReplica(t *testing.T) {
	natsURL, fixture := natstest.StartBroker(t)
	natstest.SetControlPlaneEnv(t, fixture)
	t.Setenv("NATS_URL", natsURL)
	replicaClientA := natstest.ConnectRole(t, natsURL, fixture, natstest.ServiceControlPlane)
	replicaClientB := natstest.ConnectRole(t, natsURL, fixture, natstest.ServiceControlPlane)
	publisher := natstest.ConnectRole(t, natsURL, fixture, natstest.ServiceMediaPlane)
	keyringSpec, err := os.ReadFile(fixture.KeyringFile)
	require.NoError(t, err)
	keyring, err := busmac.ParseKeyring(strings.TrimSpace(string(keyringSpec)))
	require.NoError(t, err)

	// The broker is isolated, but the unique queue still proves these two
	// replicas—not a wildcard delivery—are responsible for each report.
	queue := "test.tier-violation." + uuid.NewString()
	ts := testhelpers.SetupTestServer(t)
	sinkA, sinkB := &countingViolationSink{}, &countingViolationSink{}
	for _, replica := range []struct {
		client *natsclient.Client
		sink   *countingViolationSink
	}{{replicaClientA, sinkA}, {replicaClientB, sinkB}} {
		sub := voice.NewNATSSubscriber(ts.DB, logger.New("test"), ts.Hub, replica.client, ts.Redis, nil, nil)
		sub.SetTierViolationRecorder(replica.sink)
		sub.SetBusMAC(keyring)
		sub.UseTierViolationQueueForTest(queue)
		require.NoError(t, sub.Subscribe())
		t.Cleanup(sub.Close)
		// Interest must reach the server before anything is published.
		require.NoError(t, replica.client.Flush())
	}

	publish := func() {
		body, err := json.Marshal(map[string]string{
			"userId": uuid.New().String(),
			"reason": "audio_ptime_below_tier",
		})
		require.NoError(t, err)
		frame, err := keyring.Sign(busmac.FamilyTelemetry, "voice.tier_violation", body, time.Now())
		require.NoError(t, err)
		require.NoError(t, publisher.Publish("voice.tier_violation", json.RawMessage(frame)))
		require.NoError(t, publisher.Flush())
	}

	publish()
	require.Eventually(t, func() bool { return totalViolationCalls(sinkA, sinkB) >= 1 },
		5*time.Second, 10*time.Millisecond, "the report was never counted")
	assert.Never(t, func() bool { return totalViolationCalls(sinkA, sinkB) > 1 },
		300*time.Millisecond, 10*time.Millisecond, "one report is counted once across replicas")

	for i := 0; i < 3; i++ {
		publish()
	}
	require.Eventually(t, func() bool { return totalViolationCalls(sinkA, sinkB) >= 4 },
		5*time.Second, 10*time.Millisecond, "the later reports were not all counted")
	assert.Never(t, func() bool { return totalViolationCalls(sinkA, sinkB) > 4 },
		300*time.Millisecond, 10*time.Millisecond, "four reports are counted four times in all")
}
