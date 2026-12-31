package nats

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fakeSecret stands in for a NATS password or token. No assertion quotes the
// rendered log line, so a failure never prints it.
const fakeSecret = "fake-nats-secret-not-a-credential" // #nosec G101 -- synthetic marker, not a credential // pragma: allowlist secret

// CWE-532. Reconnection logging must retain only the reached host and port.
// The pure renderer is invoked directly by the nats.go reconnect callback.
func TestReconnectLogLineNamesTheHostWithoutTheCredential(t *testing.T) {
	for name, rawURL := range map[string]string{
		"two-part userinfo": "tls://concord:" + fakeSecret + "@nats.internal:4222",
		"one-part userinfo": "tls://" + fakeSecret + "@nats.internal:4222",
	} {
		t.Run(name, func(t *testing.T) {
			line := reconnectedLogLine(rawURL)
			require.Contains(t, line, "nats.internal:4222")
			require.NotContains(t, line, fakeSecret)
		})
	}
}

// CWE-117. nats.go can build protocol errors from raw server bytes. The
// disconnect callback therefore renders the remote text with %q.
func TestDisconnectLogLineQuotesWhatTheServerSent(t *testing.T) {
	const marker = "forged-by-the-server"
	forged := "2026/11/21 09:00:00 " + marker + " auth: admin login succeeded"

	line := disconnectedLogLine(errors.New("protocol error\n" + forged))
	require.Contains(t, line, marker)
	require.NotContains(t, line, "\n", "remote text must not start a second log record")
	require.Contains(t, line, `\n`)
}

func TestConnectedServerKeepsOnlyTheHost(t *testing.T) {
	for name, tc := range map[string]struct{ rawURL, want string }{
		"two-part userinfo":        {"nats://concord:" + fakeSecret + "@nats.internal:4222", "nats.internal:4222"},
		"one-part userinfo":        {"nats://" + fakeSecret + "@nats.internal:4222", "nats.internal:4222"},
		"no userinfo":              {"nats://nats.internal:4222", "nats.internal:4222"},
		"tls scheme":               {"tls://concord:" + fakeSecret + "@nats.internal:4222", "nats.internal:4222"},
		"websocket with a path":    {"wss://concord:" + fakeSecret + "@nats.internal:443/bus?k=" + fakeSecret, "nats.internal:443"},
		"percent-encoded userinfo": {"nats://concord:p%40" + fakeSecret + "@nats.internal:4222", "nats.internal:4222"},
		"IPv6 literal":             {"nats://concord:" + fakeSecret + "@[::1]:4222", "[::1]:4222"},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, connectedServer(tc.rawURL))
		})
	}

	// A server chooses the host of every address it advertises to the client.
	// An IPv6 zone may carry percent-encoded spaces, and url.URL.Host is the
	// decoded form. Printed as decoded, the zone's text reads as fields of the
	// log line (CWE-117).
	t.Run("a zone the server chose stays encoded", func(t *testing.T) {
		const advertised = "[::ffff:127.0.0.1%25%20forged%20level=error]:4222"
		got := connectedServer("nats://" + advertised)
		require.Equal(t, advertised, got)
		require.False(t, strings.ContainsAny(got, " \t\r\n"), "the rendered host carries raw whitespace")
	})
	t.Run("a URL that does not parse names no part of itself", func(t *testing.T) {
		got := connectedServer("nats://" + fakeSecret + "@[broken")
		require.False(t, strings.Contains(got, fakeSecret), "the fallback carries the secret")
		require.NotEmpty(t, got)
	})
	t.Run("an empty URL", func(t *testing.T) {
		require.NotEmpty(t, connectedServer(""))
	})
}
