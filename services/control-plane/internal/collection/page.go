// Package collection implements the negotiated v1 list protocol. The caller
// remains responsible for authorization and for ordering its database query.
package collection

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// Route separates cursor purposes even for lists with identical sort keys.
type Route byte

const (
	// Bans pages server ban records.
	Bans Route = iota + 1
	// Audit pages server audit records.
	Audit
	// ChannelOverrides pages channel permission overrides.
	ChannelOverrides
	// CategoryOverrides pages category permission overrides.
	CategoryOverrides
	// Groups pages channel groups.
	Groups
	// Channels pages server channels.
	Channels
	// Conversations pages direct-message conversations.
	Conversations
	// Reactions pages reaction summaries.
	Reactions
	// Reactors pages users for one reaction emoji.
	Reactors
)

const (
	// DefaultLimit is the standard number of items returned by a page.
	DefaultLimit = 50
	// MaxLimit is the largest page size permitted for standard collections.
	MaxLimit = 100
	// ReactionLimit is the largest page size permitted for reaction collections.
	ReactionLimit = 20
	// MaxBytes is the largest serialized response body for a collection page.
	MaxBytes = 256 * 1024
)

var errPage = errors.New("invalid collection page")

// Key contains the last examined row's database sort values. Time and position
// use separate null indicators since zero is a valid rank and timestamp.
type Key struct {
	ID           string
	Time         *time.Time
	Position     int
	NullPosition bool
	Target       string
	Emoji        string
}

// Page carries the negotiated collection traversal state and response limits.
type Page struct {
	Enabled bool
	Limit   int
	After   *Key
	// More is the last examined candidate if an authorized scan stops early.
	// A response split before that point resumes at the last emitted row.
	More  *Key
	scope scope
	codec *Codec
}

// New starts a traversal, including continuations produced by embedded lists.
func New(ctx context.Context, route Route, viewer, parent, filter string) (Page, error) {
	codec, _ := ctx.Value(codecKey{}).(*Codec)
	if codec == nil || codec.aead == nil {
		return Page{}, errors.New("collection cursor unavailable")
	}
	binding, err := bind(route, viewer, parent, filter)
	if err != nil {
		return Page{}, err
	}
	limit := DefaultLimit
	if route == Reactions {
		limit = ReactionLimit
	}
	return Page{Enabled: true, Limit: limit, scope: binding, codec: codec}, nil
}

// Parse keeps legacy requests intact, including the audit reader's offset.
// A cursor must always be accompanied by explicit version negotiation.
func Parse(c *gin.Context, route Route, viewer, parent, filter string) (Page, error) {
	q, err := url.ParseQuery(c.Request.URL.RawQuery)
	if err != nil {
		return Page{}, errPage
	}
	if err := validatePageQuery(q, route); err != nil {
		return Page{}, err
	}
	if !q.Has("page") {
		return Page{}, nil
	}
	p, err := New(c.Request.Context(), route, viewer, parent, filter)
	if err != nil {
		return Page{}, err
	}
	if limit, err := parseLimit(q, route); err != nil {
		return Page{}, err
	} else if limit != 0 {
		p.Limit = limit
	}
	if q.Has("cursor") {
		p.After, err = p.open(q.Get("cursor"))
		if err != nil {
			return Page{}, err
		}
	}
	return p, nil
}

func validatePageQuery(q url.Values, route Route) error {
	for _, name := range []string{"page", "limit", "cursor", "offset", "view", "emoji"} {
		if len(q[name]) > 1 {
			return errPage
		}
	}
	if !q.Has("page") {
		if q.Has("cursor") || q.Has("view") || q.Has("emoji") {
			return errPage
		}
		return nil
	}
	if q.Get("page") != "v1" || q.Has("offset") || ((q.Has("view") || q.Has("emoji")) && route != Reactors) {
		return errPage
	}
	return nil
}

func parseLimit(q url.Values, route Route) (int, error) {
	if !q.Has("limit") {
		return 0, nil
	}
	maxLimit := MaxLimit
	if route == Reactions {
		maxLimit = ReactionLimit
	}
	n, err := strconv.ParseUint(q.Get("limit"), 10, 8)
	if err != nil || n == 0 || int(n) > maxLimit {
		return 0, errPage
	}
	return int(n), nil
}

// BadRequest writes the fixed invalid-page response.
func BadRequest(c *gin.Context) {
	c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid collection page", "code": "invalid_page"})
}

// LimitError writes the fixed response for a refused collection growth.
func LimitError(c *gin.Context, name string, limit int) {
	c.JSON(http.StatusConflict, gin.H{"error": "Collection limit reached", "code": "collection_limit", "collection": name, "limit": limit})
}

// Enforcement is a deployment decision. Never accept this flag from a client.
type enforcementKey struct{}

// WithEnforcement marks a request context as eligible for collection limits.
func WithEnforcement(ctx context.Context) context.Context {
	return context.WithValue(ctx, enforcementKey{}, true)
}

// Enforced reports whether collection limits apply to a request context.
func Enforced(ctx context.Context) bool { return ctx.Value(enforcementKey{}) == true }

// Enforce reports whether collection limits apply to a Gin request.
func Enforce(c *gin.Context) bool { return Enforced(c.Request.Context()) }
