package collection

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type collectionReviewMarshalError struct{}

func (collectionReviewMarshalError) MarshalJSON() ([]byte, error) {
	return nil, errors.New("intentional encoding failure")
}

func TestCollectionReviewRenderWritesCheckedJSONResponse(t *testing.T) {
	p := collectionPage(t, Bans, "")
	p.Limit = 1
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	items := []Item{
		{Key: collectionKey(collectionID(), at), Value: gin.H{"id": "first"}},
		{Key: collectionKey(collectionID(), at.Add(time.Microsecond)), Value: gin.H{"id": "second"}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil).WithContext(collectionTestContext())

	require.NoError(t, p.Render(c, "entries", gin.H{"kind": "review"}, items))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"))
	var body struct {
		Kind       string              `json:"kind"`
		Entries    []map[string]string `json:"entries"`
		NextCursor string              `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Equal(t, "review", body.Kind)
	assert.Equal(t, []map[string]string{{"id": "first"}}, body.Entries)
	require.NotEmpty(t, body.NextCursor)
	_, err := p.open(body.NextCursor)
	assert.NoError(t, err)
}

func TestCollectionReviewBuildRejectsEncodingAndEnvelopeFailures(t *testing.T) {
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	valid := collectionPage(t, Bans, "")
	valid.Limit = 1
	key := collectionKey(collectionID(), at)

	for _, tc := range []struct {
		name  string
		page  Page
		field string
		meta  gin.H
		items []Item
		bytes int
	}{
		{
			name:  "disabled page",
			page:  Page{},
			field: "entries",
			bytes: MaxBytes,
		},
		{
			name:  "reserved cursor metadata",
			page:  valid,
			field: "entries",
			meta:  gin.H{"next_cursor": "caller-owned"},
			bytes: MaxBytes,
		},
		{
			name:  "metadata marshal failure",
			page:  valid,
			field: "entries",
			meta:  gin.H{"bad": collectionReviewMarshalError{}},
			bytes: MaxBytes,
		},
		{
			name:  "metadata consumes budget",
			page:  valid,
			field: "entries",
			meta:  gin.H{"large": strings.Repeat("x", MaxBytes)},
			bytes: MaxBytes,
		},
		{
			name:  "row marshal failure",
			page:  valid,
			field: "entries",
			items: []Item{{Key: key, Value: collectionReviewMarshalError{}}},
			bytes: MaxBytes,
		},
		{
			name:  "deferred row marshal failure",
			page:  valid,
			field: "entries",
			items: []Item{{Key: key, Value: gin.H{"large": strings.Repeat("x", MaxBytes)}, Small: collectionReviewMarshalError{}}},
			bytes: MaxBytes,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, returned, err := tc.page.Build(tc.field, tc.meta, tc.items, tc.bytes)
			assert.Error(t, err)
			assert.Zero(t, returned)
		})
	}
}

func TestCollectionReviewBuildByteBoundaryKeepsProgressAndContinuation(t *testing.T) {
	p := collectionPage(t, Bans, "")
	p.Limit = 2
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	items := []Item{
		{Key: collectionKey(collectionID(), at), Value: gin.H{"id": "first", "payload": strings.Repeat("a", 120)}},
		// The second row must cost materially more than replacing the cursor
		// with null, otherwise it legitimately fits at this boundary.
		{Key: collectionKey(collectionID(), at.Add(time.Microsecond)), Value: gin.H{"id": "second", "payload": strings.Repeat("b", 1000)}},
	}

	// This one-row form reserves exactly the same continuation as a two-row
	// traversal after its first item. It supplies a real serialized boundary,
	// rather than guessing cursor overhead from implementation details.
	p.More = &items[0].Key
	oneRow, _, err := p.Build("entries", nil, items[:1], MaxBytes)
	require.NoError(t, err)
	p.More = nil
	body, returned, err := p.Build("entries", nil, items, len(oneRow))
	require.NoError(t, err)
	assert.Equal(t, 1, returned)
	assert.Len(t, body, len(oneRow))
	var response struct {
		Entries    []map[string]any `json:"entries"`
		NextCursor string           `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(body, &response))
	require.Len(t, response.Entries, 1)
	assert.Equal(t, "first", response.Entries[0]["id"])
	after, err := p.open(response.NextCursor)
	require.NoError(t, err)
	assert.Equal(t, items[0].Key.ID, after.ID)
}

func TestCollectionReviewBuildEmptyScanContinuationAndCodecErrors(t *testing.T) {
	p := collectionPage(t, Bans, "")
	key := collectionKey(collectionID(), time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	p.More = &key
	body, returned, err := p.Build("entries", nil, nil, MaxBytes)
	require.NoError(t, err)
	assert.Zero(t, returned)
	var response struct {
		Entries    []any  `json:"entries"`
		NextCursor string `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(body, &response))
	assert.Empty(t, response.Entries)
	after, err := p.open(response.NextCursor)
	require.NoError(t, err)
	assert.Equal(t, key.ID, after.ID)

	assert.Nil(t, NewCodec(""))
	_, err = New(WithCodec(collectionTestContext(), nil), Bans, collectionID(), collectionID(), "")
	assert.Error(t, err)
	_, err = (Page{Enabled: true}).Cursor(key)
	assert.Error(t, err)
}

func TestCollectionReviewLifecycleRejectsInvalidPublicInputs(t *testing.T) {
	ctx := collectionTestContext()
	viewer, parent := collectionID(), collectionID()
	for _, tc := range []struct {
		name   string
		route  Route
		viewer string
		parent string
	}{
		{name: "unknown route", route: Route(99), viewer: viewer, parent: parent},
		{name: "invalid viewer", route: Bans, viewer: "not-a-uuid", parent: parent},
		{name: "invalid parent", route: Bans, viewer: viewer, parent: "not-a-uuid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(ctx, tc.route, tc.viewer, tc.parent, "")
			assert.Error(t, err)
		})
	}

	p, err := New(ctx, Bans, viewer, parent, "")
	require.NoError(t, err)
	_, err = p.Cursor(Key{ID: "not-a-uuid"})
	assert.Error(t, err)
	_, err = (Page{}).Cursor(Key{ID: collectionID()})
	assert.Error(t, err, "a disabled page cannot mint a cursor")

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/?page=v1&cursor=", nil).WithContext(ctx)
	_, err = Parse(c, Bans, viewer, parent, "")
	assert.Error(t, err, "an explicitly empty cursor is not a first page")
}

func TestCollectionReviewZeroTimestampKeyRoundTripsThroughParse(t *testing.T) {
	ctx := collectionTestContext()
	viewer, parent := collectionID(), collectionID()
	p, err := New(ctx, Bans, viewer, parent, "")
	require.NoError(t, err)
	zero := time.Time{}
	token, err := p.Cursor(Key{ID: collectionID(), Time: &zero, Position: -1, Target: "role"})
	require.NoError(t, err)

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/?page=v1&cursor="+token, nil).WithContext(ctx)
	parsed, err := Parse(c, Bans, viewer, parent, "")
	require.NoError(t, err)
	require.NotNil(t, parsed.After)
	require.NotNil(t, parsed.After.Time)
	assert.True(t, parsed.After.Time.IsZero(), "a real zero timestamp differs from a nullable timestamp")
	assert.Equal(t, -1, parsed.After.Position)
	assert.Equal(t, "role", parsed.After.Target)
}

func TestCollectionReviewLegacyParseAndUnboundRenderWriteNothing(t *testing.T) {
	viewer, parent := collectionID(), collectionID()
	legacyContext, _ := gin.CreateTestContext(httptest.NewRecorder())
	legacyContext.Request = httptest.NewRequest(http.MethodGet, "/?limit=25", nil)
	legacy, err := Parse(legacyContext, Bans, viewer, parent, "")
	require.NoError(t, err)
	assert.False(t, legacy.Enabled, "legacy requests do not require a cursor binding")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, (Page{Enabled: true, Limit: 1}).Render(c, "entries", nil, nil))
	assert.JSONEq(t, `{"entries":[],"next_cursor":null}`, w.Body.String())

	continuation := collectionKey(collectionID(), time.Now().UTC())
	for _, page := range []Page{
		{},
		{Enabled: true, Limit: 1, More: &continuation},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		assert.Error(t, page.Render(c, "entries", nil, nil))
		assert.Empty(t, w.Body.String(), "render errors must leave the handler free to choose its error response")
	}
}
