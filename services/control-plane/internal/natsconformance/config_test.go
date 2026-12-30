package natsconformance

import (
	"os"
	"strings"
	"testing"
)

func TestShippedBrokerConfigRequiresThreeNKeysAndMutualTLS(t *testing.T) {
	t.Parallel()
	text := readShippedConfig(t)
	for _, want := range []string{
		"NATS_CONTROL_PLANE_NKEY_PUBLIC", "NATS_MEDIA_PLANE_NKEY_PUBLIC", "NATS_OPS_AGENT_NKEY_PUBLIC",
		"cert_file: $NATS_SERVER_TLS_CERT", "key_file: $NATS_SERVER_TLS_KEY", "ca_file: $NATS_SERVER_TLS_CA",
		"verify: true", "min_version: \"1.3\"", "http: \"127.0.0.1:8222\"", "entitlements.tier_changed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("shipped broker config missing %q", want)
		}
	}
	for _, forbidden := range []string{"no_auth_user", "http_port:"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("shipped broker config must not contain %q", forbidden)
		}
	}
}

func TestShippedBrokerConfigKeepsRoleSpecificGrants(t *testing.T) {
	text := readShippedConfig(t)
	controlPlane := configRoleBlock(t, text, "NATS_CONTROL_PLANE_NKEY_PUBLIC")
	mediaPlane := configRoleBlock(t, text, "NATS_MEDIA_PLANE_NKEY_PUBLIC")
	opsAgent := configRoleBlock(t, text, "NATS_OPS_AGENT_NKEY_PUBLIC")

	for _, want := range []string{
		"voice.enforce.>", "entitlements.tier_changed", "ops.metrics.host.v1",
		"ops.metrics.media.v1", "_INBOX.cp.>", "$JS.API.INFO",
	} {
		if !strings.Contains(controlPlane, want) {
			t.Errorf("control-plane grant missing %q", want)
		}
	}
	if strings.Contains(controlPlane, "_INBOX.mp.>") {
		t.Error("control-plane must not subscribe to the media-plane inbox")
	}
	for _, want := range []string{
		"voice.joined", "ops.metrics.media.v1", "entitlements.tier_changed",
		"_INBOX.mp.>", "allow_responses: true",
	} {
		if !strings.Contains(mediaPlane, want) {
			t.Errorf("media-plane grant missing %q", want)
		}
	}
	if strings.Contains(mediaPlane, "_INBOX.cp.>") {
		t.Error("media-plane must not subscribe to the control-plane inbox")
	}
	for _, want := range []string{"publish: [\"ops.metrics.host.v1\"]", "subscribe: { deny: [\">\"] }"} {
		if !strings.Contains(opsAgent, want) {
			t.Errorf("ops-agent grant missing %q", want)
		}
	}
	for _, forbidden := range []string{"_INBOX.", "voice.", "entitlements.", "ops.metrics.media.v1"} {
		if strings.Contains(opsAgent, forbidden) {
			t.Errorf("ops-agent must not have %q access", forbidden)
		}
	}
}

func configRoleBlock(t *testing.T, text, nkey string) string {
	t.Helper()
	start := strings.Index(text, "nkey: $"+nkey)
	if start < 0 {
		t.Fatalf("missing role %q", nkey)
	}
	rest := text[start+1:]
	if end := strings.Index(rest, "nkey: $"); end >= 0 {
		return text[start : start+1+end]
	}
	return text[start:]
}

func readShippedConfig(t *testing.T) string {
	t.Helper()
	config, err := os.ReadFile("../../../../infrastructure/docker/nats/nats-cluster.conf")
	if err != nil {
		t.Fatalf("read shipped broker config: %v", err)
	}
	return string(config)
}
