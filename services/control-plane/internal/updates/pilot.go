package updates

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const (
	// PilotTicketHeader carries the single-use opaque Pilot update ticket.
	// Never logged, never accepted via query string, never added to CORS.
	PilotTicketHeader = "X-Pilot-Update-Ticket"

	pilotTicketTTL      = 60 * time.Second
	pilotPresignTTL     = 60 * time.Second
	pilotTicketPrefix   = "pilot_update_ticket:"
	pilotTicketBytes    = 32
	pilotCacheControl   = "private, no-store"
	pilotDeniedCode     = "PILOT_ACCESS_DENIED"
	pilotDeniedMessage  = "Pilot updates are not available for this account"
	pilotUnavailMessage = "Pilot updates temporarily unavailable"
	pilotInvalidTicket  = "Invalid or expired update ticket"
)

var (
	pilotTicketHexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

	pilotManifestFileRe = regexp.MustCompile(`^pilot(?:-(?:mac|linux|linux-arm64))?\.yml$`)
	pilotBundleFileRe   = regexp.MustCompile(
		`^ConcordVoice-[0-9]+\.[0-9]+\.0-pilot\.[1-9][0-9]*-(?:macos-(?:arm64|x64)\.(?:zip|dmg)|windows-(?:arm64|x64)-Setup\.exe|linux-(?:arm64|x64)\.AppImage(?:\.sig)?)$`,
	)
	pilotDebFileRe = regexp.MustCompile(`^concord-voice_[0-9]+\.[0-9]+\.0-pilot\.[1-9][0-9]*_linux-(?:arm64|x64)\.deb(?:\.sig)?$`)
	pilotRpmFileRe = regexp.MustCompile(`^concord-voice-[0-9]+\.[0-9]+\.0-pilot\.[1-9][0-9]*-linux-(?:arm64|x64)\.rpm(?:\.sig)?$`)

	pilotRedeemScript = redis.NewScript(`
		local val = redis.call('GET', KEYS[1])
		if val then
			redis.call('DEL', KEYS[1])
		end
		return val
	`)
)

// PilotObjectStore provides read-only existence checks and presigned GET URLs
// for the private Pilot release bucket.
type PilotObjectStore interface {
	ObjectExists(ctx context.Context, key string) (bool, error)
	PresignedGetURLWithParams(ctx context.Context, key string, expires time.Duration, reqParams url.Values) (string, error)
}

// PilotTierChecker checks live account tier without swallowing DB/cache errors.
type PilotTierChecker interface {
	GetTierChecked(ctx context.Context, userID string) (string, error)
}

// PilotHandler issues single-use Pilot update tickets and serves gated
// presigned redirects for private Pilot desktop builds.
type PilotHandler struct {
	cfg           *config.Config
	db            *sql.DB
	redis         *redis.Client
	credFence     *credepoch.Fence
	tiers         PilotTierChecker
	store         PilotObjectStore
	log           *logger.Logger
	now           func() time.Time
	recheckAccess func(*gin.Context) (loginfamily.AccessIdentity, loginfamily.AccessGrant, error)
	resolveAccess func(context.Context, loginfamily.AccessIdentity) (loginfamily.AccessGrant, error)
}

// NewPilotHandler creates a new gated Pilot update handler.
func NewPilotHandler(
	cfg *config.Config,
	db *sql.DB,
	redisClient *redis.Client,
	credFence *credepoch.Fence,
	tiers PilotTierChecker,
	store PilotObjectStore,
	log *logger.Logger,
) *PilotHandler {
	return &PilotHandler{
		cfg:           cfg,
		db:            db,
		redis:         redisClient,
		credFence:     credFence,
		tiers:         tiers,
		store:         store,
		log:           log,
		now:           time.Now,
		recheckAccess: middleware.RecheckVerifiedAccess,
		resolveAccess: func(ctx context.Context, id loginfamily.AccessIdentity) (loginfamily.AccessGrant, error) {
			if db == nil {
				return loginfamily.AccessGrant{}, nil
			}
			return loginfamily.ResolveVerifiedAccess(ctx, db, id)
		},
	}
}

// IssueTicket handles POST /api/v1/updates/pilot/ticket.
// Issues a 60s single-use opaque ticket for an eligible paid SaaS account.
func (h *PilotHandler) IssueTicket(c *gin.Context) {
	c.Header("Cache-Control", pilotCacheControl)
	c.Writer.Header().Add("Vary", "Authorization")

	// Self-hosted check MUST precede entitlements.Cache (which short-circuits
	// to TierPremium when IsSelfHostedInstance is true).
	if h.cfg == nil || config.IsSelfHostedInstance(h.cfg.InstanceType) {
		c.JSON(http.StatusForbidden, gin.H{"error": pilotDeniedMessage, "code": pilotDeniedCode})
		return
	}
	if h.store == nil || h.redis == nil || h.tiers == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": pilotUnavailMessage})
		return
	}

	identity, _, err := h.recheckAccess(c)
	if err != nil {
		status, message := http.StatusUnauthorized, "Authentication required"
		if errors.Is(err, loginfamily.ErrUnavailable) {
			status, message = http.StatusServiceUnavailable, pilotUnavailMessage
		} else if !errors.Is(err, loginfamily.ErrDenied) {
			status = http.StatusInternalServerError
			message = "Failed to verify session"
		}
		c.JSON(status, gin.H{"error": message})
		return
	}

	tier, err := h.tiers.GetTierChecked(c.Request.Context(), identity.UserID.String())
	if err != nil || tier != entitlements.TierPremium {
		c.JSON(http.StatusForbidden, gin.H{"error": pilotDeniedMessage, "code": pilotDeniedCode})
		return
	}

	now := h.now()
	ttl := min(pilotTicketTTL, identity.AccessExpiresAt.Sub(now))
	if ttl <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}

	b := make([]byte, pilotTicketBytes)
	if _, err := rand.Read(b); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": pilotUnavailMessage})
		return
	}
	ticket := hex.EncodeToString(b)
	value := fmt.Sprintf("%s:%s:%s:%d", identity.UserID.String(), identity.SID.String(), identity.CredentialEpoch, identity.AccessExpiresAt.Unix())

	setCtx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	ok, err := h.redis.SetNX(setCtx, pilotTicketPrefix+ticket, value, ttl).Result()
	if err != nil || !ok {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": pilotUnavailMessage})
		return
	}

	expiresIn := max(int(ttl.Seconds()), 1)
	c.JSON(http.StatusOK, gin.H{
		"ticket":     ticket,
		"expires_in": expiresIn,
	})
}

// ServePilotUpdateAsset handles GET /api/v1/updates/pilot/:filename.
// Atomically redeems a single-use ticket, re-verifies live SaaS entitlement
// and account authority, and redirects (302) to a short-lived presigned R2 URL.
func (h *PilotHandler) ServePilotUpdateAsset(c *gin.Context) {
	c.Header("Cache-Control", pilotCacheControl)
	c.Writer.Header().Add("Vary", PilotTicketHeader)

	// Self-hosted check MUST precede Redis/entitlements/R2.
	if h.cfg == nil || config.IsSelfHostedInstance(h.cfg.InstanceType) {
		c.JSON(http.StatusForbidden, gin.H{"error": pilotDeniedMessage})
		return
	}
	if h.store == nil || h.redis == nil || h.tiers == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": pilotUnavailMessage})
		return
	}

	ticket := strings.TrimSpace(c.GetHeader(PilotTicketHeader))
	if !pilotTicketHexRe.MatchString(ticket) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": pilotInvalidTicket})
		return
	}

	// Atomically consume the ticket BEFORE filename/object checks so probes
	// cannot test filenames or amplify R2 StatObject calls without burning a ticket.
	identity, status, message := h.redeemPilotTicket(c.Request.Context(), ticket)
	if status == 0 {
		status, message = h.checkPilotAccount(c.Request.Context(), identity)
	}
	if status == 0 {
		status, message = h.checkPilotEntitlement(c.Request.Context(), identity)
	}
	if status != 0 {
		c.JSON(status, gin.H{"error": message})
		return
	}

	filename := strings.TrimPrefix(c.Param("filename"), "/")
	if !isAllowedPilotFilename(filename) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Asset not found"})
		return
	}

	statCtx, statCancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer statCancel()
	exists, err := h.store.ObjectExists(statCtx, filename)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": pilotUnavailMessage})
		return
	}
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "Asset not found"})
		return
	}

	reqParams := url.Values{}
	reqParams.Set("response-cache-control", pilotCacheControl)
	reqParams.Set("response-content-type", contentTypeForFile(filename))

	presignedURL, err := h.store.PresignedGetURLWithParams(c.Request.Context(), filename, pilotPresignTTL, reqParams)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": pilotUnavailMessage})
		return
	}

	c.Redirect(http.StatusFound, presignedURL)
}

// redeemPilotTicket atomically consumes a ticket and returns the identity it
// was issued to. A nonzero status is the HTTP refusal to send.
func (h *PilotHandler) redeemPilotTicket(ctx context.Context, ticket string) (loginfamily.AccessIdentity, int, string) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rawVal, err := pilotRedeemScript.Run(ctx, h.redis, []string{pilotTicketPrefix + ticket}).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return loginfamily.AccessIdentity{}, http.StatusServiceUnavailable, pilotUnavailMessage
	}

	// A missing ticket leaves rawVal nil, which parses as an invalid value.
	value, _ := rawVal.(string)
	identity, ok := parsePilotTicketValue(value)
	if !ok || !h.now().Before(identity.AccessExpiresAt) {
		return loginfamily.AccessIdentity{}, http.StatusUnauthorized, pilotInvalidTicket
	}
	return identity, 0, ""
}

// parsePilotTicketValue decodes the "user:sid:epoch:expiry" value stored by IssueTicket.
func parsePilotTicketValue(value string) (loginfamily.AccessIdentity, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 4 {
		return loginfamily.AccessIdentity{}, false
	}
	userID, userErr := uuid.Parse(parts[0])
	sid, sidErr := uuid.Parse(parts[1])
	expUnix, expErr := strconv.ParseInt(parts[3], 10, 64)
	if userErr != nil || sidErr != nil || expErr != nil {
		return loginfamily.AccessIdentity{}, false
	}
	return loginfamily.AccessIdentity{
		UserID:          userID,
		SID:             sid,
		CredentialEpoch: parts[2],
		AccessExpiresAt: time.Unix(expUnix, 0).UTC(),
	}, true
}

// checkPilotAccount re-verifies that the account is not disabled, blocked for
// token theft, or past the ticket's credential epoch. Every check fails closed.
// A nonzero status is the HTTP refusal to send.
func (h *PilotHandler) checkPilotAccount(ctx context.Context, identity loginfamily.AccessIdentity) (int, string) {
	userID := identity.UserID.String()

	disabledCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	disabled, err := h.redis.Exists(disabledCtx, middleware.UserDisabledKey(userID)).Result()
	if err != nil {
		return http.StatusServiceUnavailable, pilotUnavailMessage
	}
	if disabled > 0 {
		return http.StatusForbidden, pilotDeniedMessage
	}

	if h.db != nil {
		err = middleware.CheckTokenTheftBlocked(ctx, h.redis, h.db, userID)
	}
	if err == nil && h.credFence != nil {
		err = h.credFence.Check(ctx, userID, identity.CredentialEpoch)
	}
	switch {
	case err == nil:
		return 0, ""
	case errors.Is(err, middleware.ErrTokenTheftRevocationPending),
		errors.Is(err, credepoch.ErrBlocked),
		errors.Is(err, credepoch.ErrEpochMismatch):
		return http.StatusForbidden, pilotDeniedMessage
	default:
		return http.StatusServiceUnavailable, pilotUnavailMessage
	}
}

// checkPilotEntitlement re-verifies the login session and the live paid tier.
// Every check fails closed. A nonzero status is the HTTP refusal to send.
func (h *PilotHandler) checkPilotEntitlement(ctx context.Context, identity loginfamily.AccessIdentity) (int, string) {
	if h.resolveAccess != nil {
		_, err := h.resolveAccess(ctx, identity)
		if errors.Is(err, loginfamily.ErrUnavailable) {
			return http.StatusServiceUnavailable, pilotUnavailMessage
		}
		if err != nil {
			return http.StatusForbidden, pilotDeniedMessage
		}
	}

	tier, err := h.tiers.GetTierChecked(ctx, identity.UserID.String())
	if err != nil || tier != entitlements.TierPremium {
		return http.StatusForbidden, pilotDeniedMessage
	}
	return 0, ""
}

func isAllowedPilotFilename(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	return pilotManifestFileRe.MatchString(name) ||
		pilotBundleFileRe.MatchString(name) ||
		pilotDebFileRe.MatchString(name) ||
		pilotRpmFileRe.MatchString(name)
}
