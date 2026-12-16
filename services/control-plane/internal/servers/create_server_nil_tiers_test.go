package servers

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/gif"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CreateServer resolves the new server's tier for the animated-banner check.
// With no tier resolver wired it must fall back to Groundspeed through the
// nil-safe getServerTier helper, not dereference a nil resolver.
func TestCreateServer_NilServerTiersFallsBackToGroundspeed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{}
	body, err := json.Marshal(map[string]string{
		"name":       "Animated Banner Server",
		"banner_url": animatedGIFDataURL(t),
	})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/servers", bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user_id", "00000000-0000-0000-0000-000000000001")

	require.NotPanics(t, func() { h.CreateServer(c) })
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "animated_server_banner_mach")
}

// animatedGIFDataURL builds a three-frame GIF data URL. The servers package
// cannot import testhelpers from an internal test (import cycle).
func animatedGIFDataURL(t *testing.T) string {
	t.Helper()
	pal := color.Palette{color.Black, color.White}
	anim := &gif.GIF{}
	for i := 0; i < 3; i++ {
		frame := image.NewPaletted(image.Rect(0, 0, 2, 2), pal)
		frame.SetColorIndex(0, 0, uint8(i%2))
		anim.Image = append(anim.Image, frame)
		anim.Delay = append(anim.Delay, 10)
	}
	var buf bytes.Buffer
	require.NoError(t, gif.EncodeAll(&buf, anim))
	return "data:image/gif;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}
