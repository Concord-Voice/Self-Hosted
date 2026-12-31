package mfa

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/clientversion"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

type phoneSourceKey struct{}

// phoneSource describes the request behind a phone action. The consent record
// keeps it. Application and version are the client's own claims: evidence only,
// so a bad one is dropped and never blocks the request.
// The send budgets count bucket, which groups an IPv6 /64.
type phoneSource struct{ ip, bucket, application, version string }

// PhoneRequestSource uses Gin's configured trusted proxy rules. Handlers never
// accept an account, destination, or source identifier from the JSON body for
// purposes of accounting. One IPv6 /64 is one source, as in the request limits.
func PhoneRequestSource(c *gin.Context) {
	ctx := context.WithValue(c.Request.Context(), phoneSourceKey{}, newPhoneSource(c))
	c.Request = c.Request.WithContext(ctx)
	c.Next()
}

func newPhoneSource(c *gin.Context) phoneSource {
	source := phoneSource{ip: c.ClientIP(), bucket: middleware.ClientIPBucket(c)}
	if raw := c.GetHeader(middleware.ClientVersionHeader); raw != "" {
		if _, err := clientversion.ParseClient(raw); err == nil {
			source.version = raw
		}
	}
	platform := c.GetHeader(middleware.ClientPlatformHeader)
	switch {
	case platform == "ios" || platform == "android":
		source.application = platform
	case c.GetBool(middleware.WebClientOriginKey):
		source.application = "web"
	case platform == "" && source.version != "":
		source.application = "desktop"
	}
	return source
}

func phoneSourceFrom(ctx context.Context) phoneSource {
	source, _ := ctx.Value(phoneSourceKey{}).(phoneSource)
	return source
}

// address is the client address for an INET column, or "" when there is none.
func (s phoneSource) address() string {
	addr, err := netip.ParseAddr(s.ip)
	if err != nil {
		return ""
	}
	return addr.Unmap().WithZone("").String()
}

var phoneBudget = redis.NewScript(`
	local wait = 0
	for _, key in ipairs(KEYS) do
		if tonumber(redis.call('GET', key) or '0') >= tonumber(ARGV[1]) then
			local ttl = redis.call('TTL', key)
			wait = math.max(wait, ttl < 0 and 900 or math.max(1, ttl))
		end
	end
	if wait > 0 then return -wait end
	for _, key in ipairs(KEYS) do
		if redis.call('INCR', key) == 1 then
			redis.call('EXPIRE', key, 900)
		end
	end
	return 1`)

type phoneRetryDelay int

func (phoneRetryDelay) Error() string { return ErrPhoneMFACooldown.Error() }
func (phoneRetryDelay) Unwrap() error { return ErrPhoneMFACooldown }

func setPhoneRetryAfter(c *gin.Context, err error) {
	var delay phoneRetryDelay
	if !errors.As(err, &delay) || delay < 1 {
		delay = phoneRetryDelay(phoneOperationCooldown.Seconds())
	}
	c.Header("Retry-After", strconv.Itoa(int(delay)))
}

// Both identities and the source charge independent windows. They survive a
// new challenge, route switch, operation cleanup or account deletion.
func (p *PhoneOperations) charge(ctx context.Context, kind, userID, digest string) error {
	if p.limits == nil {
		return ErrPhoneMFAUnavailable
	}
	prefix := "mfa:{phone-budget}:" + kind + ":"
	keys := []string{prefix + "account:" + userID, prefix + "destination:" + digest}
	if source := phoneSourceFrom(ctx).bucket; source != "" {
		mac := hmac.New(sha256.New, []byte(p.phone.DestinationHMACKey))
		mac.Write([]byte("concord/phone-mfa/source/v1\x00" + source))
		keys = append(keys, prefix+"source:"+hex.EncodeToString(mac.Sum(nil)))
	}
	limit := phoneOperationMaxSends
	if kind == "check" {
		limit = phoneOperationMaxChecks
	}
	allowed, err := phoneBudget.Run(ctx, p.limits, keys, limit).Int()
	if err != nil {
		return ErrPhoneMFAUnavailable
	}
	if allowed < 0 {
		return phoneRetryDelay(-allowed)
	}
	if allowed != 1 {
		return ErrPhoneMFAUnavailable
	}
	return nil
}
