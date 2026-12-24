package media_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestCheckInlineImageSize(t *testing.T) {
	staticGIF := testhelpers.GIFBytes(t, 1)
	frame := bytes.IndexByte(staticGIF, 0x2C)
	require.Positive(t, frame)

	// The logical screen stays small; only the first frame declares 65535x65535.
	hugeFrame := bytes.Clone(staticGIF)
	copy(hugeFrame[frame+5:], []byte{0xff, 0xff, 0xff, 0xff})
	comment := []byte{0x21, 0xFE, 0x01, 'x', 0x00}
	behindExtension := append(append(bytes.Clone(hugeFrame[:frame]), comment...), hugeFrame[frame:]...)

	// 8000x8000: each side is allowed, the 64 megapixels are not.
	hugeWebP := testhelpers.WebPBytes(false)
	copy(hugeWebP[24:], []byte{0x3f, 0x1f, 0x00, 0x3f, 0x1f, 0x00})

	for name, tc := range map[string]struct {
		raw     []byte
		wantErr string
	}{
		"png":                       {testhelpers.StaticPNGBytes(t), ""},
		"jpeg":                      {testhelpers.StaticJPEGBytes(t), ""},
		"webp":                      {testhelpers.WebPBytes(false), ""},
		"gif":                       {staticGIF, ""},
		"gif past the frame budget": {testhelpers.GIFBytes(t, 121), ""},
		"webp over the pixel limit": {hugeWebP, "pixel count too large"},
		"gif frame over the limit":  {hugeFrame, "dimensions too large"},
		"gif frame after a comment": {behindExtension, "dimensions too large"},
		"gif cut inside the frame":  {staticGIF[:frame+4], "truncated image descriptor"},
		"gif without a frame":       {staticGIF[:frame], "no image data"},
		"gif cut in an extension":   {append(bytes.Clone(staticGIF[:frame]), 0x21, 0xFE, 0x05), "malformed gif"},
		"gif with an unknown block": {append(bytes.Clone(staticGIF[:frame]), 0x00), "no image data"},
		"not an image":              {[]byte("text"), "failed to decode image config"},
	} {
		t.Run(name, func(t *testing.T) {
			err := media.CheckInlineImageSize(tc.raw)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
