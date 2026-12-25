package media

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/storage"
)

const (
	// EmojiMaxDim is the maximum width/height in pixels for processed custom emojis.
	EmojiMaxDim = 128
	// EmojiMaxUploadBytes is the maximum raw upload size accepted for a custom emoji (2 MiB).
	EmojiMaxUploadBytes int64 = 2 * 1024 * 1024
	// EmojiMaxStaticOutputBytes is the maximum encoded PNG size for a static emoji (256 KiB).
	EmojiMaxStaticOutputBytes = 256 * 1024
	// EmojiMaxAnimatedOutputBytes is the maximum encoded GIF size for an animated emoji (512 KiB).
	EmojiMaxAnimatedOutputBytes = 512 * 1024

	headerXContentTypeOptions = "X-Content-Type-Options"
	headerNoSniff             = "nosniff"
	cacheControlEmoji         = "public, max-age=86400, immutable"
	errMsgEmojiNotFound       = "Emoji not found"
	emojiJSONErrorKey         = "error"
	emojiParamServerID        = "server_id"
	emojiParamEmojiID         = "emoji_id"
)

var (
	// ErrEmojiProcessingBusy indicates the bounded GIF processing slot is currently in use.
	ErrEmojiProcessingBusy = errors.New("media: emoji gif processing busy")
	// ErrEmojiUnsupportedFormat indicates the uploaded bytes do not match an allowed image signature.
	ErrEmojiUnsupportedFormat = errors.New("media: unsupported emoji image format")
	// ErrEmojiInvalidImage indicates empty, oversized, or malformed image data.
	ErrEmojiInvalidImage = errors.New("media: invalid emoji image")
)

// EmojiOutputTooLargeError is returned when the processed emoji exceeds its tier output byte cap.
type EmojiOutputTooLargeError struct {
	ActualBytes int
	MaxBytes    int
}

func (e *EmojiOutputTooLargeError) Error() string {
	return fmt.Sprintf("media: processed emoji exceeds maximum size (%d > %d bytes)", e.ActualBytes, e.MaxBytes)
}

// ProcessedEmoji holds the processed bytes and metadata for a custom server emoji.
type ProcessedEmoji struct {
	ProcessedImage
	IsAnimated bool
}

// ProcessEmojiImage validates, decodes, resizes, and re-encodes a custom server emoji.
// Format detection relies strictly on magic bytes; animated GIFs remain GIFs and all
// other supported formats (including single-frame GIFs) are flattened to PNG.
func ProcessEmojiImage(raw []byte) (*ProcessedEmoji, error) {
	if len(raw) == 0 || int64(len(raw)) > EmojiMaxUploadBytes {
		return nil, ErrEmojiInvalidImage
	}

	switch {
	case bytes.HasPrefix(raw, []byte("GIF87a")), bytes.HasPrefix(raw, []byte("GIF89a")):
		return processEmojiGIF(raw)
	case bytes.HasPrefix(raw, pngSignature), bytes.HasPrefix(raw, jpegSignature), isRIFFWebP(raw):
		return processStaticEmoji(raw)
	default:
		return nil, ErrEmojiUnsupportedFormat
	}
}

func processEmojiGIF(raw []byte) (*ProcessedEmoji, error) {
	animated, err := isAnimatedGIFStructure(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEmojiInvalidImage, err)
	}

	if !tryAcquireGIFProcessing() {
		return nil, ErrEmojiProcessingBusy
	}
	defer releaseGIFProcessing()

	g, err := safeDecodeGIF(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEmojiInvalidImage, err)
	}

	if !animated {
		return processStaticEmoji(raw)
	}

	processed, err := processDecodedGIF(g, EmojiMaxDim, EmojiMaxDim)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEmojiInvalidImage, err)
	}
	processed.ContentType = mimeGIF
	if len(processed.Data) > EmojiMaxAnimatedOutputBytes {
		return nil, &EmojiOutputTooLargeError{
			ActualBytes: len(processed.Data),
			MaxBytes:    EmojiMaxAnimatedOutputBytes,
		}
	}
	return &ProcessedEmoji{
		ProcessedImage: *processed,
		IsAnimated:     true,
	}, nil
}

func processStaticEmoji(raw []byte) (*ProcessedEmoji, error) {
	processed, err := ProcessImagePNG(bytes.NewReader(raw), EmojiMaxDim, EmojiMaxDim)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEmojiInvalidImage, err)
	}
	processed.ContentType = mimePNG
	if len(processed.Data) > EmojiMaxStaticOutputBytes {
		return nil, &EmojiOutputTooLargeError{
			ActualBytes: len(processed.Data),
			MaxBytes:    EmojiMaxStaticOutputBytes,
		}
	}
	return &ProcessedEmoji{
		ProcessedImage: *processed,
		IsAnimated:     false,
	}, nil
}

func isCanonicalUUID(raw string) bool {
	parsed, err := uuid.Parse(raw)
	return err == nil && parsed.String() == raw
}

// ProxyServerEmoji streams a custom server emoji from object storage.
// GET /api/v1/media/emojis/:server_id/:emoji_id
func (h *Handler) ProxyServerEmoji(c *gin.Context) {
	serverID := c.Param(emojiParamServerID)
	if !isCanonicalUUID(serverID) {
		c.Header(headerCacheControl, cacheControlNoStore)
		c.JSON(http.StatusBadRequest, gin.H{emojiJSONErrorKey: "Invalid server ID"})
		return
	}
	emojiID := c.Param(emojiParamEmojiID)
	if !isCanonicalUUID(emojiID) {
		c.Header(headerCacheControl, cacheControlNoStore)
		c.JSON(http.StatusBadRequest, gin.H{emojiJSONErrorKey: "Invalid emoji ID"})
		return
	}

	var (
		storageKey     string
		storageBackend *string
		mimeType       string
	)
	err := h.db.QueryRowContext(
		c.Request.Context(),
		`SELECT storage_key, storage_backend, mime_type FROM server_emojis WHERE id = $1 AND server_id = $2`,
		emojiID, serverID,
	).Scan(&storageKey, &storageBackend, &mimeType)
	if err != nil {
		c.Header(headerCacheControl, cacheControlNoStore)
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{emojiJSONErrorKey: errMsgEmojiNotFound})
			return
		}
		h.log.Error("Failed to look up server emoji", emojiJSONErrorKey, err)
		c.JSON(http.StatusInternalServerError, gin.H{emojiJSONErrorKey: errMsgInternalServer})
		return
	}

	if mimeType != mimePNG && mimeType != mimeGIF {
		c.Header(headerCacheControl, cacheControlNoStore)
		h.log.Error("Unexpected server emoji MIME type", "mime_type", mimeType)
		c.JSON(http.StatusInternalServerError, gin.H{emojiJSONErrorKey: errMsgInternalServer})
		return
	}

	store, ok := h.requireObjectStoreForRow(c, storageBackend)
	if !ok {
		c.Header(headerCacheControl, cacheControlNoStore)
		return
	}

	obj, _, err := store.GetObject(c.Request.Context(), storageKey)
	if err != nil {
		c.Header(headerCacheControl, cacheControlNoStore)
		if errors.Is(err, storage.ErrObjectNotFound) {
			c.JSON(http.StatusNotFound, gin.H{emojiJSONErrorKey: errMsgEmojiNotFound})
			return
		}
		h.log.Error("Failed to fetch server emoji from storage", emojiJSONErrorKey, err)
		c.JSON(http.StatusServiceUnavailable, gin.H{emojiJSONErrorKey: errMsgStorageUnavailable})
		return
	}
	defer func() {
		if closeErr := obj.Close(); closeErr != nil {
			h.log.Warn("Failed to close server emoji stream", emojiJSONErrorKey, closeErr)
		}
	}()

	c.Header(headerContentType, mimeType)
	c.Header(headerXContentTypeOptions, headerNoSniff)
	c.Header(headerCacheControl, cacheControlEmoji)
	c.Status(http.StatusOK)
	if _, err := io.Copy(c.Writer, obj); err != nil {
		h.log.Warn("Failed to stream server emoji to client", emojiJSONErrorKey, err)
	}
}
