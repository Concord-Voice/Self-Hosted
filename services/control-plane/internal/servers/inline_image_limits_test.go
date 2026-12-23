package servers_test

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// An inline icon or banner is stored verbatim and decoded by every member's
// client, so it must meet the upload route's limits: 10,000 px per side and
// 50 megapixels.

func assertInlineSizeRefusal(t *testing.T, w *httptest.ResponseRecorder, label string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", label, w.Body.String())
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	assert.Contains(t, body["error"], "10,000 px per side", label)
}

func encodedPNG(t *testing.T, width int) []byte {
	t.Helper()
	var b bytes.Buffer
	require.NoError(t, png.Encode(&b, image.NewGray(image.Rect(0, 0, width, 1))))
	return b.Bytes()
}

// oversizedInlineImages are small files that declare too many pixels.
func oversizedInlineImages(t *testing.T) map[string]string {
	t.Helper()
	wide := image.NewGray(image.Rect(0, 0, 10_001, 1))
	var jpg, wideGIF bytes.Buffer
	require.NoError(t, jpeg.Encode(&jpg, wide, nil))
	require.NoError(t, gif.Encode(&wideGIF, wide, nil))

	// 8000x8000: each side is allowed, the 64 megapixels are not.
	webp := testhelpers.WebPBytes(false)
	const vp8xCanvas = 24 // RIFF header (12) + chunk header (8) + flags (4)
	copy(webp[vp8xCanvas:], []byte{0x3f, 0x1f, 0x00, 0x3f, 0x1f, 0x00})

	// A browser grows the canvas to a first frame larger than the logical screen.
	gifFrame := testhelpers.GIFBytes(t, 1)
	const imageDescriptor = 0x2C
	frame := bytes.IndexByte(gifFrame, imageDescriptor)
	require.Positive(t, frame)
	binary.LittleEndian.PutUint16(gifFrame[frame+5:], 8000)
	binary.LittleEndian.PutUint16(gifFrame[frame+7:], 8000)

	return map[string]string{
		"wide png":             testhelpers.DataURL("image/png", encodedPNG(t, 10_001)),
		"wide jpeg":            testhelpers.DataURL("image/jpeg", jpg.Bytes()),
		"wide gif":             testhelpers.DataURL("image/gif", wideGIF.Bytes()),
		"64 megapixel webp":    testhelpers.DataURL("image/webp", webp),
		"gif frame over limit": testhelpers.DataURL("image/gif", gifFrame),
	}
}

func TestCreateServerRefusesOversizedInlineImage(t *testing.T) {
	ts := setupTS(t)
	for label, dataURL := range oversizedInlineImages(t) {
		for _, field := range []string{"icon_url", "banner_url"} {
			user := newInlineOwner(t, ts)
			w := ts.DoRequest("POST", pathServers, map[string]interface{}{
				"name": "Oversized", field: dataURL,
			}, testhelpers.AuthHeaders(user.AccessToken))
			assertInlineSizeRefusal(t, w, label+"/"+field)
			assert.Zero(t, serverCountOwnedBy(t, ts, user.ID), label)
		}
	}
}

func TestUpdateServerRefusesOversizedInlineImage(t *testing.T) {
	ts := setupTS(t)
	for label, dataURL := range oversizedInlineImages(t) {
		for _, field := range []string{"icon_url", "banner_url"} {
			user := newInlineOwner(t, ts)
			serverID := ts.CreateTestServer(t, user.ID, "Oversized")
			w := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
				"name": "Oversized", field: dataURL,
			}, testhelpers.AuthHeaders(user.AccessToken))
			assertInlineSizeRefusal(t, w, label+"/"+field)
			assert.Nil(t, storedServerImage(t, ts, serverID, field), label)
		}
	}
}

func TestCreateServerAcceptsInlineImageAtTheSizeLimit(t *testing.T) {
	ts := setupTS(t)
	user := newInlineOwner(t, ts)
	w := ts.DoRequest("POST", pathServers, map[string]interface{}{
		"name": "At Limit", "icon_url": testhelpers.DataURL("image/png", encodedPNG(t, 10_000)),
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
}
