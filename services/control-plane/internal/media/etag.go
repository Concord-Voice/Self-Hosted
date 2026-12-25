package media

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/storage"
)

// ObjectMetaStore is optionally implemented by object stores that can return
// storage metadata (Content-Type, ETag) alongside GetObject with no extra RTT.
type ObjectMetaStore interface {
	GetObjectWithMeta(ctx context.Context, key string) (io.ReadCloser, storage.ObjectMeta, error)
}

func getObjectWithOptionalMeta(ctx context.Context, store ObjectStore, key string) (io.ReadCloser, storage.ObjectMeta, error) {
	if metaStore, ok := store.(ObjectMetaStore); ok {
		return metaStore.GetObjectWithMeta(ctx, key)
	}
	reader, contentType, err := store.GetObject(ctx, key)
	if err != nil {
		return nil, storage.ObjectMeta{}, err
	}
	return reader, storage.ObjectMeta{ContentType: contentType}, nil
}

// opaqueTier1ETag derives an opaque strong ETag from a storage key and its
// backend ETag so raw storage hashes (e.g. S3 MD5) are never exposed and
// identical bytes stored under different keys cannot be correlated.
func opaqueTier1ETag(storageKey, rawETag string) string {
	if rawETag == "" {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte("concord-t1-etag-v1:"))
	_, _ = h.Write([]byte(storageKey))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(rawETag))
	sum := h.Sum(nil)
	return fmt.Sprintf("\"%x\"", sum[:16])
}

// opaqueTier1ETagFromBytes derives an opaque strong ETag directly from the
// object bytes when an ObjectStore does not implement ObjectMetaStore.
func opaqueTier1ETagFromBytes(storageKey string, body []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("concord-t1-etag-bytes-v1:"))
	_, _ = h.Write([]byte(storageKey))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(body)
	sum := h.Sum(nil)
	return fmt.Sprintf("\"%x\"", sum[:16])
}

// ifNoneMatchMatches evaluates RFC 9110 §13.1.2 weak comparison for
// If-None-Match across one or more header field values.
func ifNoneMatchMatches(headers []string, currentETag string) bool {
	if currentETag == "" || len(headers) == 0 {
		return false
	}
	target, ok := stripEntityTag(currentETag)
	if !ok {
		return false
	}
	for _, header := range headers {
		if headerMatchesETag(header, target) {
			return true
		}
	}
	return false
}

func headerMatchesETag(header, targetOpaque string) bool {
	for _, candidate := range splitIfNoneMatchList(header) {
		trimmed := strings.TrimSpace(candidate)
		if trimmed == "*" {
			return true
		}
		tag, ok := stripEntityTag(trimmed)
		if ok && tag == targetOpaque {
			return true
		}
	}
	return false
}

// splitIfNoneMatchList splits a comma-separated If-None-Match value while
// ignoring commas inside quoted entity tags.
func splitIfNoneMatchList(header string) []string {
	var parts []string
	start := 0
	inQuotes := false
	escaped := false
	for i := 0; i < len(header); i++ {
		ch := header[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && ch == ',' {
			parts = append(parts, header[start:i])
			start = i + 1
		}
	}
	parts = append(parts, header[start:])
	return parts
}

func stripEntityTag(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "W/")
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	return s[1 : len(s)-1], true
}
