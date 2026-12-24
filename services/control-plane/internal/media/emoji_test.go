package media

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/color/palette"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/storage"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type emojiStoreResolverStub struct {
	store ObjectStore
	err   error
}

func (s emojiStoreResolverStub) ResolveStore(*string) (ObjectStore, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.store, nil
}

func makeAlphaPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			if x < w/2 {
				img.SetNRGBA(x, y, color.NRGBA{R: 255, G: 64, B: 32, A: 128})
			} else {
				img.SetNRGBA(x, y, color.NRGBA{R: 0, G: 0, B: 0, A: 0})
			}
		}
	}
	var buf bytes.Buffer
	require.NoError(t, png.Encode(&buf, img))
	return buf.Bytes()
}

func makeJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x % 256), G: uint8(y % 256), B: 180, A: 255})
		}
	}
	var buf bytes.Buffer
	require.NoError(t, jpeg.Encode(&buf, img, &jpeg.Options{Quality: 90}))
	return buf.Bytes()
}

// makeMinimalWebP returns a valid 1x1 lossless VP8L WebP image without external fixtures.
func makeMinimalWebP() []byte {
	return []byte{
		'R', 'I', 'F', 'F', 20, 0, 0, 0,
		'W', 'E', 'B', 'P',
		'V', 'P', '8', 'L', 8, 0, 0, 0,
		0x2f, 0x00, 0x00, 0x00, 0x00,
		0x88, 0x88, 0x08,
	}
}

func makeOversizedAnimatedEmojiGIF(t *testing.T) []byte {
	t.Helper()
	const (
		w      = 128
		h      = 128
		frames = 60
	)
	pal := palette.Plan9
	imgs := make([]*image.Paletted, frames)
	delays := make([]int, frames)
	disposal := make([]byte, frames)
	for f := 0; f < frames; f++ {
		fr := image.NewPaletted(image.Rect(0, 0, w, h), pal)
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				fr.Pix[y*fr.Stride+x] = uint8(((x*73 + y*151 + f*37) ^ ((x+1)*(y+1) + f*13)) & 0xff)
			}
		}
		imgs[f] = fr
		delays[f] = 5
		disposal[f] = gif.DisposalNone
	}
	raw := encodeTestGIF(t, imgs, delays, disposal, 0, w, h)
	require.LessOrEqual(t, int64(len(raw)), EmojiMaxUploadBytes, "fixture must fit within raw upload limit")
	return raw
}

func TestProcessEmojiImage_SupportedFormats(t *testing.T) {
	t.Run("PNG with alpha resizes to <=128x128 and <=256 KiB", func(t *testing.T) {
		got, err := ProcessEmojiImage(makeAlphaPNG(t, 256, 192))
		require.NoError(t, err)
		assert.False(t, got.IsAnimated)
		assert.Equal(t, mimePNG, got.ContentType)
		assert.LessOrEqual(t, got.Width, EmojiMaxDim)
		assert.LessOrEqual(t, got.Height, EmojiMaxDim)
		assert.Equal(t, 128, got.Width)
		assert.Equal(t, 96, got.Height)
		assert.LessOrEqual(t, len(got.Data), EmojiMaxStaticOutputBytes)

		decoded, err := png.Decode(bytes.NewReader(got.Data))
		require.NoError(t, err)
		_, _, _, aLeft := decoded.At(10, 48).RGBA()
		_, _, _, aRight := decoded.At(110, 48).RGBA()
		assert.NotZero(t, aLeft)
		assert.Zero(t, aRight, "alpha channel transparency should be preserved")
	})

	t.Run("JPEG re-encodes as PNG", func(t *testing.T) {
		got, err := ProcessEmojiImage(makeJPEG(t, 256, 128))
		require.NoError(t, err)
		assert.False(t, got.IsAnimated)
		assert.Equal(t, mimePNG, got.ContentType)
		assert.Equal(t, 128, got.Width)
		assert.Equal(t, 64, got.Height)
		assert.LessOrEqual(t, len(got.Data), EmojiMaxStaticOutputBytes)
		_, err = png.Decode(bytes.NewReader(got.Data))
		require.NoError(t, err)
	})

	t.Run("WebP re-encodes as PNG", func(t *testing.T) {
		got, err := ProcessEmojiImage(makeMinimalWebP())
		require.NoError(t, err)
		assert.False(t, got.IsAnimated)
		assert.Equal(t, mimePNG, got.ContentType)
		assert.Equal(t, 1, got.Width)
		assert.Equal(t, 1, got.Height)
		assert.LessOrEqual(t, len(got.Data), EmojiMaxStaticOutputBytes)
		_, err = png.Decode(bytes.NewReader(got.Data))
		require.NoError(t, err)
	})

	t.Run("single-frame GIF flattens to PNG", func(t *testing.T) {
		pal := gifTestPalette()
		frame := solidPalettedFrame(t, image.Rect(0, 0, 200, 200), gifColRed, pal)
		raw := encodeTestGIF(t, []*image.Paletted{frame}, []int{0}, []byte{gif.DisposalNone}, 0, 200, 200)

		got, err := ProcessEmojiImage(raw)
		require.NoError(t, err)
		assert.False(t, got.IsAnimated)
		assert.Equal(t, mimePNG, got.ContentType)
		assert.Equal(t, 128, got.Width)
		assert.Equal(t, 128, got.Height)
		assert.LessOrEqual(t, len(got.Data), EmojiMaxStaticOutputBytes)
		_, err = png.Decode(bytes.NewReader(got.Data))
		require.NoError(t, err)
	})

	t.Run("animated multi-frame GIF stays animated GIF <=128x128 and <=512 KiB", func(t *testing.T) {
		pal := gifTestPalette()
		frames := []*image.Paletted{
			solidPalettedFrame(t, image.Rect(0, 0, 200, 100), gifColRed, pal),
			solidPalettedFrame(t, image.Rect(0, 0, 200, 100), gifColBlue, pal),
			solidPalettedFrame(t, image.Rect(0, 0, 200, 100), gifColWhite, pal),
		}
		raw := encodeTestGIF(t, frames, []int{10, 10, 10}, []byte{gif.DisposalNone, gif.DisposalNone, gif.DisposalNone}, 0, 200, 100)

		got, err := ProcessEmojiImage(raw)
		require.NoError(t, err)
		assert.True(t, got.IsAnimated)
		assert.Equal(t, mimeGIF, got.ContentType)
		assert.Equal(t, 128, got.Width)
		assert.Equal(t, 64, got.Height)
		assert.LessOrEqual(t, len(got.Data), EmojiMaxAnimatedOutputBytes)

		out, err := gif.DecodeAll(bytes.NewReader(got.Data))
		require.NoError(t, err)
		assert.Len(t, out.Image, 3)
	})
}

func TestProcessEmojiImage_Errors(t *testing.T) {
	t.Run("oversized animated GIF output returns EmojiOutputTooLargeError", func(t *testing.T) {
		raw := makeOversizedAnimatedEmojiGIF(t)
		got, err := ProcessEmojiImage(raw)
		require.Nil(t, got)
		var tooLarge *EmojiOutputTooLargeError
		require.ErrorAs(t, err, &tooLarge)
		assert.Equal(t, EmojiMaxAnimatedOutputBytes, tooLarge.MaxBytes)
		assert.Greater(t, tooLarge.ActualBytes, EmojiMaxAnimatedOutputBytes)
		assert.Contains(t, tooLarge.Error(), "exceeds maximum size")
	})

	t.Run("unsupported format SVG", func(t *testing.T) {
		got, err := ProcessEmojiImage([]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`))
		require.Nil(t, got)
		assert.ErrorIs(t, err, ErrEmojiUnsupportedFormat)
	})

	t.Run("empty input", func(t *testing.T) {
		got, err := ProcessEmojiImage(nil)
		require.Nil(t, got)
		assert.ErrorIs(t, err, ErrEmojiInvalidImage)
	})

	t.Run("upload larger than 2 MiB", func(t *testing.T) {
		oversized := make([]byte, EmojiMaxUploadBytes+1)
		copy(oversized, pngSignature)
		got, err := ProcessEmojiImage(oversized)
		require.Nil(t, got)
		assert.ErrorIs(t, err, ErrEmojiInvalidImage)
	})

	t.Run("malformed PNG and GIF", func(t *testing.T) {
		badPNG := append(append([]byte(nil), pngSignature...), []byte("corrupt-ihdr")...)
		got, err := ProcessEmojiImage(badPNG)
		require.Nil(t, got)
		assert.ErrorIs(t, err, ErrEmojiInvalidImage)

		badGIF := []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00not-a-valid-gif")
		got, err = ProcessEmojiImage(badGIF)
		require.Nil(t, got)
		assert.ErrorIs(t, err, ErrEmojiInvalidImage)
	})

	t.Run("gifProcessingSlots occupied returns ErrEmojiProcessingBusy", func(t *testing.T) {
		gifProcessingSlots <- struct{}{}
		t.Cleanup(func() { <-gifProcessingSlots })

		got, err := ProcessEmojiImage(makeStaticGIFUpload(t))
		require.Nil(t, got)
		assert.ErrorIs(t, err, ErrEmojiProcessingBusy)
	})
}

func TestIsRecognizedEmojiKey(t *testing.T) {
	sid := uuid.NewString()
	eid := uuid.NewString()

	assert.True(t, isRecognizedEmojiKey(emojiKeyPrefix+sid+"/"+eid))
	assert.False(t, isRecognizedEmojiKey(""))
	assert.False(t, isRecognizedEmojiKey("attachments/"+sid+"/"+eid))
	assert.False(t, isRecognizedEmojiKey(emojiKeyPrefix+sid))
	assert.False(t, isRecognizedEmojiKey(emojiKeyPrefix+sid+"/"+eid+"/extra"))
	assert.False(t, isRecognizedEmojiKey(emojiKeyPrefix+strings.ToUpper(sid)+"/"+eid))
	assert.False(t, isRecognizedEmojiKey(emojiKeyPrefix+"not-a-uuid/"+eid))
	assert.False(t, isRecognizedEmojiKey(emojiKeyPrefix+sid+"/{"+eid+"}"))
}

func seedServerEmojiRow(t *testing.T, ts *testSetup, serverID, emojiID, name, mimeType string, isAnimated bool, backend *string) string {
	t.Helper()
	key := emojiKeyPrefix + serverID + "/" + emojiID
	_, err := ts.db.Exec(`
		INSERT INTO server_emojis (
			id, server_id, name, storage_key, storage_backend,
			mime_type, file_size, width, height, is_animated
		)
		VALUES ($1, $2, $3, $4, $5, $6, 128, 64, 64, $7)
	`, emojiID, serverID, name, key, backend, mimeType, isAnimated)
	require.NoError(t, err)
	return key
}

func callProxyServerEmoji(h *Handler, serverID, emojiID string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/media/emojis/"+serverID+"/"+emojiID, nil)
	c.Params = gin.Params{
		{Key: "server_id", Value: serverID},
		{Key: "emoji_id", Value: emojiID},
	}
	h.ProxyServerEmoji(c)
	return w
}

func TestProxyServerEmoji_SuccessPNGAndGIF(t *testing.T) {
	ts := setupMediaTest(t)
	owner := ts.createTestUser(t, "proxyemojiown")
	serverID := ts.createTestServer(t, owner, "Proxy Emoji Server")

	pngID := uuid.NewString()
	pngBytes := makePNG(t, 64, 64)
	pngKey := seedServerEmojiRow(t, ts, serverID, pngID, "wave", mimePNG, false, nil)
	require.NoError(t, ts.store.PutObject(context.Background(), pngKey, bytes.NewReader(pngBytes), int64(len(pngBytes)), mimePNG))

	w := callProxyServerEmoji(ts.handler, serverID, pngID)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, mimePNG, w.Header().Get(headerContentType))
	assert.Equal(t, headerNoSniff, w.Header().Get(headerXContentTypeOptions))
	assert.Equal(t, cacheControlEmoji, w.Header().Get(headerCacheControl))
	assert.Equal(t, pngBytes, w.Body.Bytes())

	gifID := uuid.NewString()
	gifBytes := makeAnimatedGIFUpload(t)
	gifKey := seedServerEmojiRow(t, ts, serverID, gifID, "spin", mimeGIF, true, nil)
	require.NoError(t, ts.store.PutObject(context.Background(), gifKey, bytes.NewReader(gifBytes), int64(len(gifBytes)), mimeGIF))

	w = callProxyServerEmoji(ts.handler, serverID, gifID)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, mimeGIF, w.Header().Get(headerContentType))
	assert.Equal(t, headerNoSniff, w.Header().Get(headerXContentTypeOptions))
	assert.Equal(t, cacheControlEmoji, w.Header().Get(headerCacheControl))
	assert.Equal(t, gifBytes, w.Body.Bytes())
}

func TestProxyServerEmoji_BadRequestsAndNotFound(t *testing.T) {
	ts := setupMediaTest(t)
	owner := ts.createTestUser(t, "proxyemojinotfound")
	serverID := ts.createTestServer(t, owner, "Proxy Emoji NF Server")
	validID := uuid.NewString()

	for _, tc := range []struct {
		name     string
		serverID string
		emojiID  string
	}{
		{name: "invalid server UUID", serverID: "not-a-uuid", emojiID: validID},
		{name: "uppercase server UUID", serverID: strings.ToUpper(serverID), emojiID: validID},
		{name: "braced emoji UUID", serverID: serverID, emojiID: "{" + validID + "}"},
		{name: "uppercase emoji UUID", serverID: serverID, emojiID: strings.ToUpper(validID)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := callProxyServerEmoji(ts.handler, tc.serverID, tc.emojiID)
			assert.Equal(t, http.StatusBadRequest, w.Code)
		})
	}

	t.Run("missing row returns 404 with no-store", func(t *testing.T) {
		w := callProxyServerEmoji(ts.handler, serverID, uuid.NewString())
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, cacheControlNoStore, w.Header().Get(headerCacheControl))
	})

	t.Run("deleted row returns 404 with no-store", func(t *testing.T) {
		emojiID := uuid.NewString()
		key := seedServerEmojiRow(t, ts, serverID, emojiID, "gone", mimePNG, false, nil)
		require.NoError(t, ts.store.PutObject(context.Background(), key, bytes.NewReader(makePNG(t, 32, 32)), 10, mimePNG))
		_, err := ts.db.Exec(`DELETE FROM server_emojis WHERE id = $1`, emojiID)
		require.NoError(t, err)

		w := callProxyServerEmoji(ts.handler, serverID, emojiID)
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, cacheControlNoStore, w.Header().Get(headerCacheControl))
	})

	t.Run("missing storage object returns 404 with no-store", func(t *testing.T) {
		emojiID := uuid.NewString()
		_ = seedServerEmojiRow(t, ts, serverID, emojiID, "missing_blob", mimePNG, false, nil)

		w := callProxyServerEmoji(ts.handler, serverID, emojiID)
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, cacheControlNoStore, w.Header().Get(headerCacheControl))
	})
}

func TestProxyServerEmoji_StorageUnavailable503(t *testing.T) {
	ts := setupMediaTest(t)
	owner := ts.createTestUser(t, "proxyemoji503")
	serverID := ts.createTestServer(t, owner, "Proxy Emoji 503 Server")

	t.Run("unconfigured legacy store returns 503", func(t *testing.T) {
		emojiID := uuid.NewString()
		_ = seedServerEmojiRow(t, ts, serverID, emojiID, "nostore", mimePNG, false, nil)

		h := NewHandler(ts.db, nil, logger.New("test"), &config.Config{}, nil, freeTierStub{})
		w := callProxyServerEmoji(h, serverID, emojiID)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Contains(t, w.Body.String(), errMsgStorageUnavailable)
	})

	t.Run("unknown storage backend without resolver returns 503", func(t *testing.T) {
		emojiID := uuid.NewString()
		unknownBackend := "r2-emojis-unknown"
		_ = seedServerEmojiRow(t, ts, serverID, emojiID, "unknown_backend", mimePNG, false, &unknownBackend)

		w := callProxyServerEmoji(ts.handler, serverID, emojiID)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Contains(t, w.Body.String(), errMsgStorageUnavailable)
	})

	t.Run("store resolver error returns 503", func(t *testing.T) {
		emojiID := uuid.NewString()
		backend := "r2-emojis"
		_ = seedServerEmojiRow(t, ts, serverID, emojiID, "resolver_err", mimePNG, false, &backend)

		h := NewHandler(ts.db, newMockStore(), logger.New("test"), &config.Config{}, nil, freeTierStub{})
		h.SetStoreResolver(emojiStoreResolverStub{err: storage.ErrObjectNotFound})
		w := callProxyServerEmoji(h, serverID, emojiID)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Contains(t, w.Body.String(), errMsgStorageUnavailable)
	})

	t.Run("backend store error returns 503", func(t *testing.T) {
		emojiID := uuid.NewString()
		_ = seedServerEmojiRow(t, ts, serverID, emojiID, "get_err", mimePNG, false, nil)
		failingStore := newMockStore()
		failingStore.getErr = errors.New("backend unreachable")

		h := NewHandler(ts.db, failingStore, logger.New("test"), &config.Config{}, nil, freeTierStub{})
		w := callProxyServerEmoji(h, serverID, emojiID)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Contains(t, w.Body.String(), errMsgStorageUnavailable)
	})
}
