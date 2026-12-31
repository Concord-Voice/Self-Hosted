package natstest_test

import (
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
	natssdk "github.com/nats-io/nats.go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type environmentRecorder struct {
	recorder
	values map[string]string
}

func (r *environmentRecorder) Setenv(key, value string) {
	if r.values == nil {
		r.values = make(map[string]string)
	}
	r.values[key] = value
}

func TestBrokerHelpersConnectEveryFixtureRole(t *testing.T) {
	address, fixture := natstest.StartBroker(t)
	natstest.SetControlPlaneEnv(t, fixture)
	t.Setenv("NATS_URL", address)

	assert.Equal(t, fixture.Directory, os.Getenv("NATS_TEST_FIXTURE_DIR"))
	assert.NotEmpty(t, os.Getenv("BUS_MAC_KEYRING"))

	for _, role := range []string{
		natstest.ServiceControlPlane,
		natstest.ServiceMediaPlane,
		natstest.ServiceOpsAgent,
	} {
		t.Run(role, func(t *testing.T) {
			client := natstest.ConnectRole(t, address, fixture, role)
			require.NotNil(t, client)
			assert.True(t, client.IsConnected())

			sdk := natstest.SDK(t, address, fixture, role)
			require.NotNil(t, sdk)
			assert.Equal(t, natssdk.CONNECTED, sdk.Status())
		})
	}

	integrationAddress, integrationFixture := natstest.Integration(t)
	assert.Equal(t, address, integrationAddress)
	assert.Equal(t, fixture, integrationFixture)
}

func TestBrokerWithOperatorProvidesJetStreamSetupConnection(t *testing.T) {
	address, fixture, operator := natstest.StartBrokerWithOperator(t)
	require.NotEmpty(t, address)
	require.NotEmpty(t, fixture.Directory)
	require.NotNil(t, operator)
	assert.Equal(t, natssdk.CONNECTED, operator.Status())

	js, err := operator.JetStream(natssdk.MaxWait(time.Second))
	require.NoError(t, err)
	_, err = js.AddStream(&natssdk.StreamConfig{
		Name:     "NATSTEST_WRAPPER",
		Subjects: []string{"natstest.wrapper"},
	})
	require.NoError(t, err)
}

func TestBrokerHelpersKeepUnavailableAndInvalidConfigurationDistinct(t *testing.T) {
	fixture, err := natstest.Generate(t.TempDir())
	require.NoError(t, err)

	t.Run("integration skips when no shared broker is configured", func(t *testing.T) {
		outsideCI(t)
		t.Setenv("NATS_URL", "")
		rec := &recorder{}

		address, gotFixture := natstest.Integration(rec)

		assert.Empty(t, address)
		assert.Empty(t, gotFixture.Directory)
		require.Len(t, rec.skips, 1)
		assert.Empty(t, rec.fatals)
	})

	t.Run("integration fails when fixture is missing", func(t *testing.T) {
		t.Setenv("NATS_URL", "tls://127.0.0.1:4222")
		t.Setenv("NATS_TEST_FIXTURE_DIR", "")
		rec := &recorder{}

		address, gotFixture := natstest.Integration(rec)

		assert.Empty(t, address)
		assert.Empty(t, gotFixture.Directory)
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "load NATS_TEST_FIXTURE_DIR")
	})

	t.Run("role wrappers reject unknown roles before dialing", func(t *testing.T) {
		rec := &recorder{}

		assert.Nil(t, natstest.ConnectRole(rec, noServerURL, fixture, "unknown"))
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "invalid NATS fixture role")

		rec = &recorder{}
		assert.Nil(t, natstest.SDK(rec, noServerURL, fixture, "unknown"))
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "unknown test identity")
	})
}

func TestBrokerHelpersFailClosedForUnreadableFixtureMaterial(t *testing.T) {
	fixture, err := natstest.Generate(t.TempDir())
	require.NoError(t, err)

	missingSeed := fixture
	missingSeed.Services = maps.Clone(fixture.Services)
	credential := missingSeed.Services[natstest.ServiceControlPlane]
	credential.SeedFile = filepath.Join(t.TempDir(), "missing-seed")
	missingSeed.Services[natstest.ServiceControlPlane] = credential

	t.Run("credential reader reports an unknown role and missing seed", func(t *testing.T) {
		_, err := natstest.CredentialsForRole(fixture, "unknown")
		require.EqualError(t, err, `unknown NATS fixture role "unknown"`)

		_, err = natstest.CredentialsForRole(missingSeed, natstest.ServiceControlPlane)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "read NATS fixture seed")
	})

	t.Run("control plane environment stops before writing partial values", func(t *testing.T) {
		rec := &environmentRecorder{}
		natstest.SetControlPlaneEnv(rec, missingSeed)
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "load control-plane test identity")
		assert.Empty(t, rec.values)

		missingKeyring := fixture
		missingKeyring.KeyringFile = filepath.Join(t.TempDir(), "missing-keyring")
		rec = &environmentRecorder{}
		natstest.SetControlPlaneEnv(rec, missingKeyring)
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "read test bus keyring")
		assert.Empty(t, rec.values)
	})

	t.Run("role clients and SDK reject unreadable or invalid input", func(t *testing.T) {
		rec := &recorder{}
		assert.Nil(t, natstest.ConnectRole(rec, noServerURL, missingSeed, natstest.ServiceControlPlane))
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "invalid NATS fixture credentials")

		rec = &recorder{}
		assert.Nil(t, natstest.SDK(rec, noServerURL, missingSeed, natstest.ServiceControlPlane))
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "load NATS fixture")

		rec = &recorder{}
		assert.Nil(t, natstest.SDK(rec, "tls://[invalid", fixture, natstest.ServiceControlPlane))
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "configure NATS fixture")

		rec = &recorder{}
		assert.Nil(t, natstest.ConnectRole(rec, "tls://[invalid", fixture, natstest.ServiceControlPlane))
		require.Len(t, rec.fatals, 1)
		assert.Contains(t, rec.fatals[0], "refused its fixture configuration")
	})

}

func TestDisconnectedHelpersUseFreshFixtureCredentials(t *testing.T) {
	address := natstest.Disconnected(t)
	assert.Equal(t, noServerURL, address)
	assert.NotEmpty(t, os.Getenv("NATS_TEST_FIXTURE_DIR"))
	assert.NotEmpty(t, os.Getenv("NATS_NKEY_SEED"))

	address, keyring := natstest.DisconnectedBus(t)
	assert.Equal(t, noServerURL, address)
	require.NotNil(t, keyring)
}
