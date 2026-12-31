package nats

import (
	"bytes"
	"os/exec"
	"testing"

	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

func TestSelfHostNKeyToolMatchesClient(t *testing.T) {
	const tool = "../../../../infrastructure/deploy/selfhost-nats-keys.py"
	generate := exec.Command("python3", "-I", tool, "generate")
	seed, err := generate.Output()
	require.NoError(t, err)
	defer clear(seed)
	pair, err := nkeys.FromSeed(bytes.TrimSpace(seed))
	require.NoError(t, err)
	defer pair.Wipe()
	expected, err := pair.PublicKey()
	require.NoError(t, err)
	require.True(t, nkeys.IsValidPublicUserKey(expected))
	derive := exec.Command("python3", "-I", tool, "public")
	derive.Stdin = bytes.NewReader(seed)
	actual, err := derive.Output()
	require.NoError(t, err)
	require.Equal(t, expected, string(bytes.TrimSpace(actual)))
}
