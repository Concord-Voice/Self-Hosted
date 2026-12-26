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
	Bans Route = iota + 1
	Audit
	ChannelOverrides
	CategoryOverrides
	Groups
	Channels
	Conversations
	Reactions
	Reactors
)

const (
	DefaultLimit  = 50
	MaxLimit      = 100
	ReactionLimit = 20
	MaxBytes      = 256 * 1024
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
	for _, name := range []string{"page", "limit", "cursor", "offset", "view", "emoji"} {
		if len(q[name]) > 1 {
			return Page{}, errPage
		}
	}
	if !q.Has("page") {
		if q.Has("cursor") || q.Has("view") || q.Has("emoji") {
			return Page{}, errPage
		}
		return Page{}, nil
	}
	if q.Get("page") != "v1" || q.Has("offset") {
		return Page{}, errPage
	}
	if (q.Has("view") || q.Has("emoji")) && route != Reactors {
		return Page{}, errPage
	}
	p, err := New(c.Request.Context(), route, viewer, parent, filter)
	if err != nil {
		return Page{}, err
	}
	if q.Has("limit") {
		maxLimit := MaxLimit
		if route == Reactions {
			maxLimit = ReactionLimit
		}
		n, err := strconv.ParseUint(q.Get("limit"), 10, 8)
		if err != nil || n == 0 || int(n) > maxLimit {
			return Page{}, errPage
		}
		p.Limit = int(n)
	}
	if q.Has("cursor") {
		p.After, err = p.open(q.Get("cursor"))
		if err != nil {
			return Page{}, err
		}
	}
	return p, nil
}

func BadRequest(c *gin.Context) {
	c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid collection page", "code": "invalid_page"})
}

func LimitError(c *gin.Context, name string, limit int) {
	c.JSON(http.StatusConflict, gin.H{"error": "Collection limit reached", "code": "collection_limit", "collection": name, "limit": limit})
}

// Enforcement is a deployment decision. Never accept this flag from a client.
type enforcementKey struct{}

func WithEnforcement(ctx context.Context) context.Context {
	return context.WithValue(ctx, enforcementKey{}, true)
}
func Enforced(ctx context.Context) bool { return ctx.Value(enforcementKey{}) == true }
func Enforce(c *gin.Context) bool       { return Enforced(c.Request.Context()) }
