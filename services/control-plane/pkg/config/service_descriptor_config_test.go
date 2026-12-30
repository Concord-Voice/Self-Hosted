package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateServiceDescriptorEnv(t *testing.T) {
	t.Run("defaults pass", func(t *testing.T) {
		c := &Config{}
		require.NoError(t, c.validateClientMinVersions())
	})

	t.Run("valid values pass", func(t *testing.T) {
		t.Setenv("CLIENT_MIN_IPC_CONTRACT", "43")
		c := &Config{
			ServiceDisplayName:   "Home Voice",
			ClientMinIPCContract: parseOptionalIPCContract("43"),
			ClientMinSPAVersion:  "0.5.0",
		}
		require.NoError(t, c.validateClientMinVersions())
		assert.Equal(t, 43, c.ClientMinIPCContract)
	})

	t.Run("accepts 32 astral emojis (64 UTF-16 code units)", func(t *testing.T) {
		c := &Config{ServiceDisplayName: strings.Repeat("😀", 32)}
		require.NoError(t, c.validateClientMinVersions())
	})

	t.Run("rejects malformed display names", func(t *testing.T) {
		cases := []string{
			strings.Repeat("a", 65),
			strings.Repeat("😀", 33),
			"bad\nname",
			"bad\x00name",
			"bad\u061cname",
			"bad\u200ename",
			"bad\u200fname",
			"bad\u202ename",
			"bad\u2066name",
			"bad\x7fname",
		}
		for _, tc := range cases {
			c := &Config{ServiceDisplayName: tc}
			assert.Error(t, c.validateClientMinVersions(), "expected error for %q", tc)
		}
	})

	t.Run("rejects malformed ipc contract", func(t *testing.T) {
		for _, raw := range []string{"-1", "+5", "abc", "1.2", "1000001"} {
			t.Setenv("CLIENT_MIN_IPC_CONTRACT", raw)
			c := &Config{ClientMinIPCContract: parseOptionalIPCContract(raw)}
			assert.Error(t, c.validateClientMinVersions(), "expected error for %q", raw)
		}
	})

	t.Run("rejects malformed spa version", func(t *testing.T) {
		for _, raw := range []string{"abc", "1.2", "01.0.0", "1.0.0-beta.1"} {
			c := &Config{ClientMinSPAVersion: raw}
			assert.Error(t, c.validateClientMinVersions(), "expected error for %q", raw)
		}
	})
}
