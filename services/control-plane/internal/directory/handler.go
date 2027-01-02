package directory

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/channels"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/contentfilter"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

// Handler serves Airspace directory search, server listing management, and
// reactive TOS delisting endpoints.
type Handler struct {
	db          *sql.DB
	log         *logger.Logger
	redis       *redis.Client
	resolver    *rbac.Resolver
	serverTiers entitlements.ServerTierResolver
	mfaVerifier mfa.Verifier
	adminAudit  *admin.AuditLog
	adminToken  string
}

// HandlerDeps configures a directory Handler.
type HandlerDeps struct {
	DB          *sql.DB
	Log         *logger.Logger
	Redis       *redis.Client
	Resolver    *rbac.Resolver
	ServerTiers entitlements.ServerTierResolver
	MFAVerifier mfa.Verifier
	AdminAudit  *admin.AuditLog
	AdminToken  string
}

// NewHandler constructs an Airspace directory handler.
func NewHandler(deps HandlerDeps) *Handler {
	return &Handler{
		db:          deps.DB,
		log:         deps.Log,
		redis:       deps.Redis,
		resolver:    deps.Resolver,
		serverTiers: deps.ServerTiers,
		mfaVerifier: deps.MFAVerifier,
		adminAudit:  deps.AdminAudit,
		adminToken:  deps.AdminToken,
	}
}

// SetServerTierResolver sets the server-axis tier resolver.
func (h *Handler) SetServerTierResolver(r entitlements.ServerTierResolver) {
	h.serverTiers = r
}

// SetMFAVerifier sets the MFA verifier for dangerous-action gates (#3454).
func (h *Handler) SetMFAVerifier(v mfa.Verifier) {
	h.mfaVerifier = v
}

// SetRedis sets the Redis client used for step-up attempt budgets and grace.
func (h *Handler) SetRedis(r *redis.Client) {
	h.redis = r
}

// SetAdminToken sets the shared secret guarding admin delist/reinstate routes.
func (h *Handler) SetAdminToken(token string) {
	h.adminToken = token
}

// HasMFAVerifier reports whether an MFA verifier is wired.
func (h *Handler) HasMFAVerifier() bool {
	return h.mfaVerifier != nil
}

// HasRedis reports whether a Redis client is wired.
func (h *Handler) HasRedis() bool {
	return h.redis != nil
}

func lockDirectoryNSFWRatioTx(ctx context.Context, tx *sql.Tx, serverID string) error {
	if _, err := tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtext('directory_nsfw_ratio:' || $1))`,
		serverID,
	); err != nil {
		return fmt.Errorf("lock directory nsfw ratio: %w", err)
	}
	return nil
}

// SyncAutoNSFWTx updates server_directory_listings.auto_nsfw inside a channel
// mutation transaction whenever the server has a directory listing row.
func SyncAutoNSFWTx(ctx context.Context, tx *sql.Tx, serverID string, _ channels.ServerNSFWRatio) error {
	if err := lockDirectoryNSFWRatioTx(ctx, tx, serverID); err != nil {
		return err
	}
	ratio, err := channels.ComputeServerNSFWRatioTx(ctx, tx, serverID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE server_directory_listings
		SET auto_nsfw = $2, updated_at = NOW()
		WHERE server_id = $1 AND auto_nsfw IS DISTINCT FROM $2
	`, serverID, ratio.AutoNSFW)
	if err != nil {
		return fmt.Errorf("sync directory auto_nsfw: %w", err)
	}
	return nil
}

// serverAllowsTag reports whether serverID currently holds the AllowServerTag
// entitlement. Fails closed to false when no tier resolver is configured.
func (h *Handler) serverAllowsTag(ctx context.Context, serverID string) bool {
	if h.serverTiers == nil {
		return false
	}
	return entitlements.ForServer(h.serverTiers.GetServerTier(ctx, serverID)).AllowServerTag
}

// SyncServerNameTx refreshes server_directory_listings.search_document inside
// a server update transaction when the server has a directory listing row, and
// enforces directory content filtering when the server is publicly listed.
func SyncServerNameTx(ctx context.Context, tx *sql.Tx, serverID, serverName string, allowServerTag bool) error {
	var isListed, reservedTermExempt bool
	var desc, tagText string
	var tags, keywords pq.StringArray
	err := tx.QueryRowContext(ctx, `
		SELECT sdl.is_listed, sdl.description, sdl.tags, sdl.keywords, COALESCE(s.tag_text, ''),
		       EXISTS(SELECT 1 FROM server_reserved_term_allowlist srta WHERE srta.server_id = s.id)
		FROM server_directory_listings sdl
		JOIN servers s ON s.id = sdl.server_id
		WHERE sdl.server_id = $1
		FOR UPDATE OF sdl
	`, serverID).Scan(&isListed, &desc, &tags, &keywords, &tagText, &reservedTermExempt)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read directory listing for search sync: %w", err)
	}
	if isListed {
		if cfErr := contentfilter.CheckDirectoryNameWithOptions(serverName, contentfilter.CheckOptions{SkipReservedTerms: reservedTermExempt}); cfErr != nil {
			return cfErr
		}
		if allowServerTag {
			if cfErr := contentfilter.CheckDirectoryServerTag(tagText); cfErr != nil {
				return cfErr
			}
		}
	}

	searchText := BuildSearchText(serverName, desc, tags, keywords)
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_directory_listings
		SET search_document = to_tsvector('simple', $2), updated_at = NOW()
		WHERE server_id = $1
	`, serverID, searchText); err != nil {
		return fmt.Errorf("sync directory search_document: %w", err)
	}
	return nil
}
