package voicepresence

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPresenceCaptureMaxChunks_Is8(t *testing.T) {
	assert.Equal(t, 64, presenceCaptureMaxChannels)
	assert.Equal(t, 8, presenceCaptureMaxChunks)
	assert.Equal(t, 512, presenceCaptureMaxTotal)
}

func TestChunkStrings_Partition(t *testing.T) {
	cases := []struct {
		n    int
		want int
	}{
		{0, 0},
		{1, 1},
		{64, 1},
		{65, 2},
		{128, 2},
		{500, 8},
	}
	for _, tc := range cases {
		items := make([]string, tc.n)
		for i := range items {
			items[i] = fmt.Sprintf("ch-%d", i)
		}
		chunks := chunkStrings(items, presenceCaptureMaxChannels)
		assert.Len(t, chunks, tc.want, "n=%d", tc.n)
		seen := 0
		for _, ch := range chunks {
			assert.LessOrEqual(t, len(ch), presenceCaptureMaxChannels)
			seen += len(ch)
		}
		assert.Equal(t, tc.n, seen)
	}
}

func TestPrepareCapture_513Channels_ErrCaptureChannelLimit(t *testing.T) {
	e := &Executor{}
	channels := make([]string, 513)
	for i := range channels {
		channels[i] = uuid.NewString()
	}
	_, err := e.PrepareCapture(context.Background(), uuid.NewString(), channels, nil)
	require.ErrorIs(t, err, ErrCaptureChannelLimit)
}
