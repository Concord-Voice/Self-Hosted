package emojis

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"image"
	"image/color/palette"
	"image/gif"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/storage"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	unitTestEmojiName     = "valid_name"
	unitTestEmojiFileName = "a.png"
)

func init() {
	gin.SetMode(gin.TestMode)
}

type unitObjectStore struct{}

func (unitObjectStore) PutObject(context.Context, string, io.Reader, int64, string) error {
	return nil
}
func (unitObjectStore) GetObject(context.Context, string) (io.ReadCloser, string, error) {
	return nil, "", storage.ErrObjectNotFound
}
func (unitObjectStore) PresignedGetURL(context.Context, string, time.Duration) (string, error) {
	return "", nil
}
func (unitObjectStore) DeleteObject(context.Context, string) error { return nil }
func (unitObjectStore) NewMultipartUpload(context.Context, string, string) (string, error) {
	return "", nil
}
func (unitObjectStore) PutObjectPart(context.Context, string, string, int, io.Reader, int64) (storage.ObjectPartInfo, error) {
	return storage.ObjectPartInfo{}, nil
}
func (unitObjectStore) ListObjectParts(context.Context, string, string) ([]storage.ObjectPartInfo, error) {
	return nil, nil
}
func (unitObjectStore) CompleteMultipartUpload(context.Context, string, string, []storage.ObjectPartInfo) error {
	return nil
}
func (unitObjectStore) AbortMultipartUpload(context.Context, string, string) error { return nil }
func (unitObjectStore) ListIncompleteUploads(context.Context, time.Time) ([]storage.IncompleteUpload, error) {
	return nil, nil
}

type unitWriteRouter struct {
	store media.ObjectStore
	err   error
}

func (r unitWriteRouter) ResolveTier1WriteStore() (media.ObjectStore, error) {
	return r.store, r.err
}
func (r unitWriteRouter) ResolveAttachmentWriteStore() (media.ObjectStore, string, error) {
	return nil, "", nil
}
func (r unitWriteRouter) ResolveFeedbackScreenshotWriteStore() (media.ObjectStore, string, error) {
	return nil, "", nil
}

type unitStoreResolver struct {
	store media.ObjectStore
	err   error
}

func (r unitStoreResolver) ResolveStore(*string) (media.ObjectStore, error) {
	return r.store, r.err
}

type unitMFAVerifier struct{}

func (unitMFAVerifier) GetEnabledMethods(context.Context, string) ([]string, error) {
	return []string{"totp"}, nil
}
func (unitMFAVerifier) VerifyCodeTx(context.Context, *sql.Tx, string, stepup.Purpose, string) (bool, error) {
	return false, nil
}

func makeUnitPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	var buf bytes.Buffer
	require.NoError(t, png.Encode(&buf, img))
	return buf.Bytes()
}

func makeUnitEmojiMultipart(t *testing.T, fields map[string]string, fileName string, fileData []byte) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	for k, v := range fields {
		require.NoError(t, writer.WriteField(k, v))
	}
	if fileName != "" {
		part, err := writer.CreateFormFile("file", fileName)
		require.NoError(t, err)
		_, err = part.Write(fileData)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return &buf, writer.FormDataContentType()
}

func TestHandlerAccessors(t *testing.T) {
	var nilH *Handler
	assert.False(t, nilH.HasMFAVerifier())
	assert.False(t, nilH.HasRedis())
	assert.False(t, nilH.HasResolver())

	h := NewHandler(nil, nil, logger.New("test"), nil, &rbac.Resolver{}, nil)
	assert.False(t, h.HasMFAVerifier())
	assert.False(t, h.HasRedis())
	assert.True(t, h.HasResolver())

	h.SetRedis(&redis.Client{})
	h.SetMFAVerifier(unitMFAVerifier{})
	assert.True(t, h.HasRedis())
	assert.True(t, h.HasMFAVerifier())
	assert.Equal(t, entitlements.TierGroundspeed, h.resolveServerTier(context.Background(), uuid.NewString()))
	assert.Empty(t, h.resolveServerTiers(context.Background(), []string{uuid.NewString()}))
}

func TestParseCanonicalUUID(t *testing.T) {
	id := uuid.New()
	parsed, ok := parseCanonicalUUID(id.String())
	assert.True(t, ok)
	assert.Equal(t, id, parsed)

	for _, bad := range []string{
		"",
		"not-a-uuid",
		strings.ToUpper(id.String()),
		"{" + id.String() + "}",
		"urn:uuid:" + id.String(),
	} {
		parsed, ok := parseCanonicalUUID(bad)
		assert.False(t, ok, "expected rejection for %q", bad)
		assert.Equal(t, uuid.Nil, parsed)
	}
}

func TestComputeAvailability(t *testing.T) {
	serverID := uuid.NewString()
	makeList := func(n int) []models.ServerEmoji {
		out := make([]models.ServerEmoji, n)
		for i := range out {
			out[i] = models.ServerEmoji{ID: uuid.NewString(), ServerID: serverID}
		}
		return out
	}

	capped := makeList(4)
	computeAvailability(capped, 2)
	assert.True(t, capped[0].Available)
	assert.True(t, capped[1].Available)
	assert.False(t, capped[2].Available)
	assert.False(t, capped[3].Available)
	assert.Equal(t, models.EmojiMediaURL(serverID, capped[0].ID), capped[0].URL)

	uncapped := makeList(3)
	computeAvailability(uncapped, -1)
	for i := range uncapped {
		assert.True(t, uncapped[i].Available)
	}

	zeroCap := makeList(2)
	computeAvailability(zeroCap, 0)
	assert.False(t, zeroCap[0].Available)
	assert.False(t, zeroCap[1].Available)
}

func TestResolveTier1WriteStoreAndBackendResolution(t *testing.T) {
	log := logger.New("test")

	t.Run("writeRouter takes precedence and fails closed on error or nil store", func(t *testing.T) {
		h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
		h.SetWriteRouter(unitWriteRouter{err: errors.New("boom")})
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		store, ok := h.resolveTier1WriteStore(c)
		assert.False(t, ok)
		assert.Nil(t, store)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)

		h.SetWriteRouter(unitWriteRouter{store: unitObjectStore{}})
		w2 := httptest.NewRecorder()
		c2, _ := gin.CreateTestContext(w2)
		store, ok = h.resolveTier1WriteStore(c2)
		assert.True(t, ok)
		assert.NotNil(t, store)
	})

	t.Run("fallback to h.store and 503 when nil", func(t *testing.T) {
		h := NewHandler(nil, nil, log, nil, nil, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		store, ok := h.resolveTier1WriteStore(c)
		assert.False(t, ok)
		assert.Nil(t, store)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	})

	t.Run("resolveStoreForBackend honors resolver and rejects non-legacy without resolver", func(t *testing.T) {
		h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
		s, err := h.resolveStoreForBackend(nil)
		require.NoError(t, err)
		assert.NotNil(t, s)

		backend := "r2-emojis"
		_, err = h.resolveStoreForBackend(&backend)
		require.Error(t, err)

		h.SetStoreResolver(unitStoreResolver{store: unitObjectStore{}})
		s, err = h.resolveStoreForBackend(&backend)
		require.NoError(t, err)
		assert.NotNil(t, s)

		hNoStore := NewHandler(nil, nil, log, nil, nil, nil)
		_, err = hNoStore.resolveStoreForBackend(nil)
		require.Error(t, err)
	})
}

func TestCreateEmoji_UnitValidation(t *testing.T) {
	log := logger.New("test")
	validServerID := uuid.NewString()

	t.Run("invalid server UUID returns 400", func(t *testing.T) {
		h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
		c.Params = gin.Params{{Key: "id", Value: "not-a-uuid"}}
		h.CreateEmoji(c)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("unconfigured store returns 503", func(t *testing.T) {
		h := NewHandler(nil, nil, log, nil, nil, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
		c.Params = gin.Params{{Key: "id", Value: validServerID}}
		h.CreateEmoji(c)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	})

	for _, tc := range []struct {
		name     string
		fields   map[string]string
		fileName string
		fileData []byte
		wantCode int
		wantBody string
	}{
		{
			name:     "invalid emoji name too short",
			fields:   map[string]string{"name": "a"},
			fileName: unitTestEmojiFileName,
			fileData: makeUnitPNG(t, 16, 16),
			wantCode: http.StatusBadRequest,
			wantBody: "invalid_emoji_name",
		},
		{
			name:     "invalid emoji name hyphen",
			fields:   map[string]string{"name": "bad-name"},
			fileName: unitTestEmojiFileName,
			fileData: makeUnitPNG(t, 16, 16),
			wantCode: http.StatusBadRequest,
			wantBody: "invalid_emoji_name",
		},
		{
			name:     "oversized mfa_code",
			fields:   map[string]string{"name": unitTestEmojiName, "mfa_code": strings.Repeat("x", maxStepUpCodeLen+1)},
			fileName: unitTestEmojiFileName,
			fileData: makeUnitPNG(t, 16, 16),
			wantCode: http.StatusBadRequest,
			wantBody: errMsgInvalidRequestBody,
		},
		{
			name:     "missing file",
			fields:   map[string]string{"name": unitTestEmojiName},
			fileName: "",
			wantCode: http.StatusBadRequest,
			wantBody: "Missing or invalid emoji file",
		},
		{
			name:     "file exceeds 2 MiB limit",
			fields:   map[string]string{"name": unitTestEmojiName},
			fileName: "big.png",
			fileData: make([]byte, media.EmojiMaxUploadBytes+1),
			wantCode: http.StatusRequestEntityTooLarge,
			wantBody: "emoji_file_too_large",
		},
		{
			name:     "unsupported SVG image",
			fields:   map[string]string{"name": unitTestEmojiName},
			fileName: "bad.svg",
			fileData: []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`),
			wantCode: http.StatusBadRequest,
			wantBody: "unsupported_image_type",
		},
		{
			name:     "corrupt PNG image",
			fields:   map[string]string{"name": unitTestEmojiName},
			fileName: "bad.png",
			fileData: []byte("\x89PNG\r\n\x1a\ncorrupt"),
			wantCode: http.StatusBadRequest,
			wantBody: "invalid_emoji_image",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
			body, ct := makeUnitEmojiMultipart(t, tc.fields, tc.fileName, tc.fileData)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/", body)
			c.Request.Header.Set("Content-Type", ct)
			c.Params = gin.Params{{Key: "id", Value: validServerID}}
			if _, _, raw, ok := h.parseEmojiUploadForm(c); ok {
				_, _ = h.processEmojiUpload(c, raw)
			}
			assert.Equal(t, tc.wantCode, w.Code)
			assert.Contains(t, w.Body.String(), tc.wantBody)
		})
	}
}

func TestUpdateAndDeleteEmoji_UnitValidation(t *testing.T) {
	log := logger.New("test")
	h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
	sid := uuid.NewString()
	eid := uuid.NewString()

	t.Run("ListEmojis rejects invalid server UUID", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		c.Params = gin.Params{{Key: "id", Value: "bad"}}
		h.ListEmojis(c)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("UpdateEmoji rejects invalid UUIDs", func(t *testing.T) {
		for _, params := range []gin.Params{
			{{Key: "id", Value: "bad"}, {Key: "emoji_id", Value: eid}},
			{{Key: "id", Value: sid}, {Key: "emoji_id", Value: "bad"}},
		} {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"name":"ok_name"}`))
			c.Params = params
			h.UpdateEmoji(c)
			assert.Equal(t, http.StatusBadRequest, w.Code)
		}
	})

	t.Run("UpdateEmoji rejects malformed, unknown, trailing, oversized JSON and bad names", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
			code int
		}{
			{name: "malformed json", body: `{`, code: http.StatusBadRequest},
			{name: "unknown field", body: `{"name":"ok_name","extra":1}`, code: http.StatusBadRequest},
			{name: "trailing json", body: `{"name":"ok_name"}{}`, code: http.StatusBadRequest},
			{name: "oversized mfa_code", body: `{"name":"ok_name","mfa_code":"` + strings.Repeat("a", maxStepUpCodeLen+1) + `"}`, code: http.StatusBadRequest},
			{name: "invalid name", body: `{"name":"bad-name"}`, code: http.StatusBadRequest},
			{name: "oversized body", body: `{"name":"` + strings.Repeat("a", emojiJSONMaxBodyBytes+10) + `"}`, code: http.StatusRequestEntityTooLarge},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(tc.body))
				c.Request.Header.Set("Content-Type", "application/json")
				c.Params = gin.Params{{Key: "id", Value: sid}, {Key: "emoji_id", Value: eid}}
				h.UpdateEmoji(c)
				assert.Equal(t, tc.code, w.Code)
			})
		}
	})

	t.Run("DeleteEmoji rejects invalid UUIDs", func(t *testing.T) {
		for _, params := range []gin.Params{
			{{Key: "id", Value: "bad"}, {Key: "emoji_id", Value: eid}},
			{{Key: "id", Value: sid}, {Key: "emoji_id", Value: "bad"}},
		} {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodDelete, "/", nil)
			c.Params = params
			h.DeleteEmoji(c)
			assert.Equal(t, http.StatusBadRequest, w.Code)
		}
	})
}

func TestWriteEmojiMutationError(t *testing.T) {
	h := NewHandler(nil, nil, logger.New("test"), nil, nil, nil)

	t.Run("insufficient perm", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		h.writeEmojiMutationError(c, errEmojiInsufficientPerm)
		assert.Equal(t, http.StatusForbidden, w.Code)
	})

	t.Run("not found", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		h.writeEmojiMutationError(c, errEmojiNotFound)
		assert.Equal(t, http.StatusNotFound, w.Code)
	})

	t.Run("name taken", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		h.writeEmojiMutationError(c, errEmojiNameTaken)
		assert.Equal(t, http.StatusConflict, w.Code)
		assert.Contains(t, w.Body.String(), "emoji_name_taken")
	})

	t.Run("cosmetic cap reached", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		h.writeEmojiMutationError(c, &cosmeticCapReachedError{
			limit: 100,
			err:   entitlements.CosmeticCapError(entitlements.ForServer(entitlements.TierGroundspeed), entitlements.CosmeticEmoji),
		})
		assert.Equal(t, http.StatusForbidden, w.Code)
		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, "cosmetic_cap_reached", body["code"])
		assert.Equal(t, "emoji", body["kind"])
		assert.Equal(t, float64(100), body["limit"])
	})

	t.Run("server not found via mfaenforce", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		h.writeEmojiMutationError(c, mfaenforce.ErrServerNotFound)
		assert.Equal(t, http.StatusNotFound, w.Code)
	})
}

type failingDeleteStore struct {
	unitObjectStore
	delErr error
}

func (s failingDeleteStore) DeleteObject(context.Context, string) error {
	return s.delErr
}

func makeOversizedGIFBytes(t *testing.T) []byte {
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
	var buf bytes.Buffer
	require.NoError(t, gif.EncodeAll(&buf, &gif.GIF{
		Image:     imgs,
		Delay:     delays,
		Disposal:  disposal,
		LoopCount: 0,
		Config:    image.Config{Width: w, Height: h},
	}))
	require.LessOrEqual(t, int64(buf.Len()), media.EmojiMaxUploadBytes)
	return buf.Bytes()
}

func TestEmojiHandler_EdgeCasesAndBestEffortCleanup(t *testing.T) {
	log := logger.New("test")
	sid := uuid.NewString()
	eid := uuid.NewString()

	t.Run("requireManageServerPrecheck fails closed when resolver is nil", func(t *testing.T) {
		h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		assert.False(t, h.requireManageServerPrecheck(c, sid, uuid.NewString()))
		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})

	t.Run("parseEmojiUploadForm rejects non-multipart body and MaxBytesError body", func(t *testing.T) {
		h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
		w1 := httptest.NewRecorder()
		c1, _ := gin.CreateTestContext(w1)
		c1.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not-multipart"))
		c1.Request.Header.Set("Content-Type", "text/plain")
		_, _, _, ok := h.parseEmojiUploadForm(c1)
		assert.False(t, ok)
		assert.Equal(t, http.StatusBadRequest, w1.Code)

		w2 := httptest.NewRecorder()
		c2, _ := gin.CreateTestContext(w2)
		bigBody, bigCT := makeUnitEmojiMultipart(t, map[string]string{"name": unitTestEmojiName}, "big.png", make([]byte, int(media.EmojiMaxUploadBytes)+emojiMultipartOverhead+64))
		c2.Request = httptest.NewRequest(http.MethodPost, "/", bigBody)
		c2.Request.Header.Set("Content-Type", bigCT)
		_, _, _, ok = h.parseEmojiUploadForm(c2)
		assert.False(t, ok)
		assert.Equal(t, http.StatusRequestEntityTooLarge, w2.Code)
		assert.Contains(t, w2.Body.String(), "emoji_file_too_large")
	})

	t.Run("processEmojiUpload returns 413 for oversized processed GIF", func(t *testing.T) {
		h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		_, ok := h.processEmojiUpload(c, makeOversizedGIFBytes(t))
		assert.False(t, ok)
		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
		assert.Contains(t, w.Body.String(), "emoji_processed_too_large")
	})

	t.Run("DeleteEmoji rejects malformed optional step-up JSON", func(t *testing.T) {
		h := NewHandler(nil, unitObjectStore{}, log, nil, nil, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodDelete, "/", strings.NewReader(`{bad-json`))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Params = gin.Params{{Key: paramServerID, Value: sid}, {Key: paramEmojiID, Value: eid}}
		h.DeleteEmoji(c)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("best-effort cleanup, broadcast, rollback, and closeRows tolerate errors and nil", func(_ *testing.T) {
		h := NewHandler(nil, failingDeleteStore{delErr: errors.New("delete failed")}, log, nil, nil, nil)
		h.cleanupOrphanEmojiPut(context.Background(), failingDeleteStore{delErr: errors.New("cleanup failed")}, "emojis/a/b")
		h.deleteEmojiBlobBestEffort(context.Background(), "emojis/a/b", nil)
		badBackend := "r2-missing"
		h.deleteEmojiBlobBestEffort(context.Background(), "emojis/a/b", &badBackend)
		h.broadcastEmojiEvent(uuid.New(), "server_emoji_created", gin.H{jsonKeyServerID: sid})
		h.rollbackTx(nil)
		h.closeRows(nil)
	})
}
