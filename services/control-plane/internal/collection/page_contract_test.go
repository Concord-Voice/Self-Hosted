package collection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func collectionID() string { return uuid.NewString() }

func collectionTestContext() context.Context {
	return WithCodec(context.Background(), NewCodec("synthetic test key"))
}

func collectionPage(t *testing.T, route Route, filter string) Page {
	t.Helper()
	p, err := New(collectionTestContext(), route, collectionID(), collectionID(), filter)
	require.NoError(t, err)
	return p
}

func collectionKey(id string, at time.Time) Key {
	return Key{ID: id, Time: &at, Position: -7, Target: "user"}
}

func TestCollectionCursorRoundTripAndScope(t *testing.T) {
	at := time.Date(2026, 12, 26, 11, 30, 0, 123456000, time.FixedZone("test", -5*60*60))
	viewer, parent, id := collectionID(), collectionID(), collectionID()
	p, err := New(collectionTestContext(), ChannelOverrides, viewer, parent, "view=members")
	require.NoError(t, err)

	for _, want := range []Key{
		{ID: id, Time: &at, Position: -4, Target: "user"},
		{ID: id, Time: nil, Position: 0, NullPosition: true, Target: "role"},
	} {
		token, err := p.Cursor(want)
		require.NoError(t, err)
		assert.LessOrEqual(t, len(token), MaxCursorLen)
		assert.NotContains(t, token, "=")

		got, err := p.open(token)
		require.NoError(t, err)
		assert.Equal(t, want.ID, got.ID)
		assert.Equal(t, want.Position, got.Position)
		assert.Equal(t, want.NullPosition, got.NullPosition)
		assert.Equal(t, want.Target, got.Target)
		if want.Time == nil {
			assert.Nil(t, got.Time)
		} else {
			assert.True(t, got.Time.Equal(*want.Time))
		}
	}

	token, err := p.Cursor(collectionKey(id, at))
	require.NoError(t, err)
	for _, wrong := range []Page{
		mustCollectionPage(t, collectionTestContext(), ChannelOverrides, viewer, parent, "other-filter"),
		mustCollectionPage(t, collectionTestContext(), CategoryOverrides, viewer, parent, "view=members"),
		mustCollectionPage(t, collectionTestContext(), ChannelOverrides, collectionID(), parent, "view=members"),
		mustCollectionPage(t, collectionTestContext(), ChannelOverrides, viewer, collectionID(), "view=members"),
	} {
		_, err := wrong.open(token)
		assert.Error(t, err, "cursor must be bound to its exact route and scope")
	}
}

func mustCollectionPage(t *testing.T, ctx context.Context, route Route, viewer, parent, filter string) Page {
	t.Helper()
	p, err := New(ctx, route, viewer, parent, filter)
	require.NoError(t, err)
	return p
}

func TestCollectionEmojiCursorHistoricalBoundary(t *testing.T) {
	p := collectionPage(t, Reactions, "")
	for _, emoji := range []string{strings.Repeat("🦀", 64), "👍"} {
		token, err := p.Cursor(Key{Emoji: emoji})
		require.NoError(t, err)
		assert.LessOrEqual(t, len(token), MaxCursorLen)
		got, err := p.open(token)
		require.NoError(t, err)
		assert.Equal(t, emoji, got.Emoji)
	}
	_, err := p.Cursor(Key{Emoji: strings.Repeat("🦀", 65)})
	assert.Error(t, err)
}

func TestCollectionParseNegotiationAndLegacy(t *testing.T) {
	viewer, parent := collectionID(), collectionID()
	legacy := func(rawQuery string) Page {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/?"+rawQuery, nil).WithContext(collectionTestContext())
		p, err := Parse(c, Audit, "not-a-uuid", "not-a-uuid", "")
		require.NoError(t, err)
		return p
	}
	assert.False(t, legacy("").Enabled)
	assert.False(t, legacy("limit=20&offset=10").Enabled, "legacy audit offsets stay supported")

	for _, rawQuery := range []string{
		"page=v1&limit=0", "page=v1&limit=101", "page=v1&limit=two",
		"page=v1&limit=2&limit=3", "page=v1&offset=1", "page=v2",
		"cursor=not-negotiated", "page=v1&view=users", "page=v1&emoji=%F0%9F%91%8D",
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/?"+rawQuery, nil).WithContext(collectionTestContext())
		_, err := Parse(c, Bans, viewer, parent, "")
		assert.Error(t, err, rawQuery)
	}

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/?page=v1&limit=20", nil).WithContext(collectionTestContext())
	p, err := Parse(c, Reactions, viewer, parent, "")
	require.NoError(t, err)
	assert.True(t, p.Enabled)
	assert.Equal(t, ReactionLimit, p.Limit)
}

func TestCollectionParseRejectsOversizedAndForeignCursor(t *testing.T) {
	viewer, parent := collectionID(), collectionID()
	p := mustCollectionPage(t, collectionTestContext(), Bans, viewer, parent, "")
	token, err := p.Cursor(collectionKey(collectionID(), time.Now().UTC()))
	require.NoError(t, err)

	for _, rawQuery := range []string{
		"page=v1&cursor=" + strings.Repeat("a", MaxCursorLen+1),
		"page=v1&cursor=" + token,
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/?"+rawQuery, nil).WithContext(collectionTestContext())
		parseViewer := viewer
		if strings.Contains(rawQuery, token) {
			parseViewer = collectionID()
		}
		_, err := Parse(c, Bans, parseViewer, parent, "")
		assert.Error(t, err, rawQuery)
	}
}

func TestCollectionCursorSurvivesSameConfiguredCodecAndRejectsRotation(t *testing.T) {
	viewer, parent := collectionID(), collectionID()
	first := WithCodec(context.Background(), NewCodec("stable configured key"))
	second := WithCodec(context.Background(), NewCodec("stable configured key"))
	p, err := New(first, Bans, viewer, parent, "")
	require.NoError(t, err)
	token, err := p.Cursor(collectionKey(collectionID(), time.Now().UTC()))
	require.NoError(t, err)

	parse := func(ctx context.Context) error {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/?page=v1&cursor="+token, nil).WithContext(ctx)
		page, err := Parse(c, Bans, viewer, parent, "")
		if err == nil {
			require.NotNil(t, page.After)
		}
		return err
	}
	assert.NoError(t, parse(second), "a restart with the same configured codec continues safely")
	assert.Error(t, parse(WithCodec(context.Background(), NewCodec("rotated configured key"))), "a rotated codec makes the client restart with invalid_page")

	unavailable := WithCodec(context.Background(), NewCodec(""))
	_, err = New(unavailable, Bans, viewer, parent, "")
	assert.Error(t, err, "negotiation is unavailable when no codec is configured")
	assert.Error(t, parse(unavailable))
}

func TestCollectionEnforcementIsContextOnly(t *testing.T) {
	assert.False(t, Enforced(context.Background()))
	assert.True(t, Enforced(WithEnforcement(context.Background())))
}

func TestCollectionBuildContinuationAndByteProgress(t *testing.T) {
	p := collectionPage(t, Bans, "")
	p.Limit = 2
	at := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	items := []Item{
		{Key: collectionKey(collectionID(), at), Value: gin.H{"id": "one"}},
		{Key: collectionKey(collectionID(), at.Add(time.Microsecond)), Value: gin.H{"id": "two"}},
		{Key: collectionKey(collectionID(), at.Add(2*time.Microsecond)), Value: gin.H{"id": "three"}},
	}
	body, returned, err := p.Build("bans", gin.H{"stable": true}, items, MaxBytes)
	require.NoError(t, err)
	assert.Equal(t, 2, returned)
	assert.LessOrEqual(t, len(body), MaxBytes)

	var response struct {
		Bans       []map[string]string `json:"bans"`
		NextCursor string              `json:"next_cursor"`
		Stable     bool                `json:"stable"`
	}
	require.NoError(t, json.Unmarshal(body, &response))
	assert.Equal(t, []map[string]string{{"id": "one"}, {"id": "two"}}, response.Bans)
	assert.True(t, response.Stable)
	require.NotEmpty(t, response.NextCursor)
	after, err := p.open(response.NextCursor)
	require.NoError(t, err)
	assert.Equal(t, items[1].Key.ID, after.ID, "continuation resumes after the last emitted row")

	p.Limit = 1
	overseized := Item{Key: collectionKey(collectionID(), at), Value: gin.H{"payload": strings.Repeat("x", MaxBytes)}}
	_, returned, err = p.Build("bans", nil, []Item{overseized}, MaxBytes)
	assert.Error(t, err)
	assert.Zero(t, returned, "an unrepresentable first item must not create a non-progressing page")

	deferred := overesizedWithSmall(overseized)
	body, returned, err = p.Build("bans", nil, []Item{deferred, items[1]}, MaxBytes)
	require.NoError(t, err)
	assert.Equal(t, 1, returned)
	assert.Contains(t, string(body), `"deferred":true`)
}

func overesizedWithSmall(item Item) Item {
	item.Small = gin.H{"deferred": true}
	return item
}

func TestCollectionBuildRejectsFieldCollision(t *testing.T) {
	p := collectionPage(t, Bans, "")
	_, _, err := p.Build("bans", gin.H{"bans": "must-not-be-overwritten"}, nil, MaxBytes)
	assert.Error(t, err, "callers may not silently replace metadata with list data")
}

func TestCollectionBadAndLimitResponses(t *testing.T) {
	for name, write := range map[string]func(*gin.Context){
		"bad request": BadRequest,
		"limit":       func(c *gin.Context) { LimitError(c, "channel_groups", 500) },
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			write(c)
			if name == "bad request" {
				assert.Equal(t, http.StatusBadRequest, w.Code)
				assert.JSONEq(t, `{"error":"Invalid collection page","code":"invalid_page"}`, w.Body.String())
				return
			}
			assert.Equal(t, http.StatusConflict, w.Code)
			assert.JSONEq(t, `{"error":"Collection limit reached","code":"collection_limit","collection":"channel_groups","limit":500}`, w.Body.String())
		})
	}
}
