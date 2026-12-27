package nats_test

import (
	"context"
	"testing"
	"time"

	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
	natsgo "github.com/nats-io/nats.go"
	"github.com/stretchr/testify/require"
)

func TestFlushTimeoutRejectsANilClient(t *testing.T) {
	var client *natsclient.Client

	require.ErrorIs(t, client.FlushTimeout(time.Second), natsgo.ErrInvalidConnection)
}

func TestRequestWithContextRejectsANilClient(t *testing.T) {
	var client *natsclient.Client

	_, err := client.RequestWithContext(context.Background(), "voice.enforce.disconnect.ack", map[string]string{"action": "disconnect"})
	require.ErrorIs(t, err, natsgo.ErrInvalidConnection)
}

// Issue #2854 finding A.
//
// A bus that was down AT BOOT used to return an error from Connect, leaving
// natsClient nil. Nothing retried -- MaxReconnects and ReconnectWait govern
// reconnection only AFTER an initial successful dial, and bindRouter runs once
// -- so the nil was PERMANENT for the process lifetime. The boot guard turned
// that into log.Fatal, taking auth and health down and crash-looping
// self-hosted and dev deployments.
//
// THE FIX IS AT THIS LAYER, NOT AT THE GUARD. An earlier attempt weakened the
// boot guard to a "was SetNATS called" flag; three reviewers found three
// separate defects in it, so the guard stayed fail-closed and the connection
// learned to heal itself instead.

// An unreachable bus must NOT be an error. The connection enters the
// reconnecting state and comes back on its own when the bus returns.
//
// Falsified by removing nats.RetryOnFailedConnect(true) from Connect: this then
// fails with "nats: no servers available for connection", which is exactly the
// nil that reached the boot guard.
func TestAnUnreachableBusYieldsAReconnectingClientNotAnError(t *testing.T) {
	fixture, err := natstest.Generate(t.TempDir())
	require.NoError(t, err)
	natstest.SetControlPlaneEnv(t, fixture)
	// Port 1 is privileged and never bound by this suite, so the dial fails
	// immediately rather than hanging.
	c, err := natsclient.Connect("tls://127.0.0.1:1")

	require.NoError(t, err,
		"a bus that is down at boot must not fail Connect -- that nil is what "+
			"reached the boot guard and killed auth and health with it")
	require.NotNil(t, c, "a reconnecting client is still a client")
	require.False(t, c.IsConnected(), "the inaccessible server must not appear connected")

	// Close the reconnect goroutine rather than leaking it into later tests.
	_ = c.Close()
}

// The other half, and the one a careless fix drops: a CONFIGURATION fault must
// still be an error, so the boot guard still fatals on it.
//
// This is what makes the guard's fail-closed arm meaningful after the change.
// If every Connect succeeded, a typo'd NATS_URL would boot silently and the
// erase-account endpoint would keep returning success while no clear was ever
// published -- the exact fail-insecure-on-misconfiguration the guard prevents.
func TestAnUnparseableURLIsStillAnError(t *testing.T) {
	fixture, err := natstest.Generate(t.TempDir())
	require.NoError(t, err)
	natstest.SetControlPlaneEnv(t, fixture)
	for name, url := range map[string]string{
		"unclosed IPv6 bracket": "tls://[::1",
		"control character":     "tls://host\x7f:4222",
	} {
		t.Run(name, func(t *testing.T) {
			c, err := natsclient.Connect(url)

			require.Error(t, err,
				"a malformed URL is a deterministic deploy defect, not a "+
					"transient outage; it must reach the boot guard as nil")
			require.Nil(t, c)
		})
	}
}

// URL validation runs before the dialing client so malformed URL credentials
// never reach a returned error or a log sink.
func TestConnectValidationDoesNotEmbedTheURLCredential(t *testing.T) {
	fixture, err := natstest.Generate(t.TempDir())
	require.NoError(t, err)
	natstest.SetControlPlaneEnv(t, fixture)

	_, err = natsclient.Connect("tls://sentineluser:sentinelsecret@[::1")

	require.Error(t, err)
	require.NotContains(t, err.Error(), "sentinelsecret")
}
