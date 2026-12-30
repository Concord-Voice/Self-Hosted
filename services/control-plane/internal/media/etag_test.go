package media

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/storage"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestOpaqueTier1ETag(t *testing.T) {
	assert.Equal(t, "", opaqueTier1ETag("server-icons/a", ""))

	etagA := opaqueTier1ETag("server-icons/a", "raw-md5-value")
	etagB := opaqueTier1ETag("server-icons/b", "raw-md5-value")
	etagA2 := opaqueTier1ETag("server-icons/a", "raw-md5-value-2")

	assert.True(t, strings.HasPrefix(etagA, `"`))
	assert.True(t, strings.HasSuffix(etagA, `"`))
	assert.NotContains(t, etagA, "raw-md5-value")
	assert.NotEqual(t, etagA, etagB, "identical backend ETags on different keys must not correlate")
	assert.NotEqual(t, etagA, etagA2, "different backend ETags on the same key must rotate")
	assert.Equal(t, etagA, opaqueTier1ETag("server-icons/a", "raw-md5-value"))
}

func TestOpaqueTier1ETagFromBytes(t *testing.T) {
	etagA := opaqueTier1ETagFromBytes("dm-icons/a", []byte("img"))
	etagB := opaqueTier1ETagFromBytes("dm-icons/b", []byte("img"))
	etagA2 := opaqueTier1ETagFromBytes("dm-icons/a", []byte("img-v2"))

	assert.NotEqual(t, etagA, etagB)
	assert.NotEqual(t, etagA, etagA2)
	assert.Equal(t, etagA, opaqueTier1ETagFromBytes("dm-icons/a", []byte("img")))
}

func TestIfNoneMatchMatches(t *testing.T) {
	etag := `"0123456789abcdef0123456789abcdef"`

	cases := []struct {
		name    string
		headers []string
		current string
		want    bool
	}{
		{name: "empty_headers", headers: nil, current: etag, want: false},
		{name: "empty_current", headers: []string{"*"}, current: "", want: false},
		{name: "malformed_current", headers: []string{etag}, current: "unquoted", want: false},
		{name: "exact_strong", headers: []string{etag}, current: etag, want: true},
		{name: "weak_header_matches_strong", headers: []string{"W/" + etag}, current: etag, want: true},
		{name: "wildcard", headers: []string{"*"}, current: etag, want: true},
		{name: "wildcard_with_spaces", headers: []string{"  *  "}, current: etag, want: true},
		{name: "comma_list_match", headers: []string{`"aaa", W/` + etag + `, "bbb"`}, current: etag, want: true},
		{name: "comma_inside_quotes", headers: []string{`"a,b", ` + etag}, current: etag, want: true},
		{name: "escaped_quote_inside_quotes", headers: []string{`"a\"b", ` + etag}, current: etag, want: true},
		{name: "multiple_header_lines", headers: []string{`"other"`, etag}, current: etag, want: true},
		{name: "mismatch", headers: []string{`"deadbeef"`}, current: etag, want: false},
		{name: "unquoted_candidate_ignored", headers: []string{strings.Trim(etag, `"`)}, current: etag, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ifNoneMatchMatches(tc.headers, tc.current))
		})
	}
}

type trackingUnreadReader struct {
	data   []byte
	reads  int
	closed bool
}

func (r *trackingUnreadReader) Read(p []byte) (int, error) {
	r.reads++
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func (r *trackingUnreadReader) Close() error {
	r.closed = true
	return nil
}

type trackingMetaStore struct {
	*mockStore
	reader *trackingUnreadReader
	etag   string
	err    error
}

func (s *trackingMetaStore) GetObjectWithMeta(_ context.Context, _ string) (io.ReadCloser, storage.ObjectMeta, error) {
	if s.err != nil {
		return nil, storage.ObjectMeta{}, s.err
	}
	s.reader = &trackingUnreadReader{data: []byte("png-bytes")}
	return s.reader, storage.ObjectMeta{ContentType: "image/png", ETag: s.etag}, nil
}

func TestProxyTier1MediaWithCache_ETagAnd304ShortCircuit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := &trackingMetaStore{mockStore: newMockStore(), etag: "storage-v1"}
	h := NewHandler(nil, store, logger.New("error"), nil, nil, nil)
	key := "server-icons/00000000-0000-0000-0000-000000000001"
	expectedETag := opaqueTier1ETag(key, "storage-v1")

	// First fetch returns 200 with opaque ETag and Cache-Control.
	w1 := httptest.NewRecorder()
	c1, _ := gin.CreateTestContext(w1)
	c1.Request = httptest.NewRequest(http.MethodGet, "/api/v1/media/"+key, nil)
	h.proxyTier1MediaWithCache(c1, key, cacheControlPublic)
	require.Equal(t, http.StatusOK, w1.Code)
	assert.Equal(t, expectedETag, w1.Header().Get("ETag"))
	assert.Equal(t, cacheControlPublic, w1.Header().Get("Cache-Control"))
	assert.Equal(t, "image/png", w1.Header().Get("Content-Type"))
	assert.Equal(t, "png-bytes", w1.Body.String())
	assert.True(t, store.reader.closed)
	assert.Greater(t, store.reader.reads, 0)

	// Revalidation with matching If-None-Match returns 304 without reading body.
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodGet, "/api/v1/media/"+key, nil)
	c2.Request.Header.Set("If-None-Match", "W/"+expectedETag)
	h.proxyTier1MediaWithCache(c2, key, cacheControlPublic)
	require.Equal(t, http.StatusNotModified, w2.Code)
	assert.Equal(t, expectedETag, w2.Header().Get("ETag"))
	assert.Equal(t, cacheControlPublic, w2.Header().Get("Cache-Control"))
	assert.Empty(t, w2.Body.Bytes())
	assert.True(t, store.reader.closed)
	assert.Equal(t, 0, store.reader.reads, "304 must short-circuit without reading object body")

	// After backend ETag rotates, stale If-None-Match returns 200 with new ETag.
	store.etag = "storage-v2"
	w3 := httptest.NewRecorder()
	c3, _ := gin.CreateTestContext(w3)
	c3.Request = httptest.NewRequest(http.MethodGet, "/api/v1/media/"+key, nil)
	c3.Request.Header.Set("If-None-Match", expectedETag)
	h.proxyTier1MediaWithCache(c3, key, cacheControlPublic)
	require.Equal(t, http.StatusOK, w3.Code)
	assert.Equal(t, opaqueTier1ETag(key, "storage-v2"), w3.Header().Get("ETag"))
	assert.NotEqual(t, expectedETag, w3.Header().Get("ETag"))
	assert.Equal(t, "png-bytes", w3.Body.String())
}

func TestGetObjectWithOptionalMeta_FallbackStore(t *testing.T) {
	// Store that implements ObjectStore only (not ObjectMetaStore).
	type basicStore struct{ ObjectStore }
	ms := newMockStore()
	require.NoError(t, ms.PutObject(context.Background(), "k", bytes.NewReader([]byte("x")), 1, "image/png"))

	r, meta, err := getObjectWithOptionalMeta(context.Background(), basicStore{ms}, "k")
	require.NoError(t, err)
	defer func() { _ = r.Close() }()
	assert.Equal(t, "image/png", meta.ContentType)
	assert.Empty(t, meta.ETag)

	ms.getErr = errors.New("boom")
	_, _, err = getObjectWithOptionalMeta(context.Background(), basicStore{ms}, "k")
	require.Error(t, err)
}

type readerWithErrStore struct{ ObjectStore }

func (readerWithErrStore) GetObject(_ context.Context, _ string) (io.ReadCloser, string, error) {
	return &trackingUnreadReader{data: []byte("partial")}, "image/png", errors.New("acquire err")
}

func TestGetObjectWithOptionalMeta_PreservesReaderOnError(t *testing.T) {
	r, meta, err := getObjectWithOptionalMeta(context.Background(), readerWithErrStore{}, "k")
	require.Error(t, err)
	require.NotNil(t, r)
	assert.Equal(t, "image/png", meta.ContentType)
	_ = r.Close()
}
