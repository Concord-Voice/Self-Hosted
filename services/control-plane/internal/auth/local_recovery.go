package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
)

const (
	// DefaultLocalRecoveryTokenTTL is the default lifetime for an operator-issued local recovery token.
	DefaultLocalRecoveryTokenTTL = 15 * time.Minute
	maxLocalRecoveryTokenTTL     = time.Hour
	localRecoveryTokenBytes      = 32
)

var (
	// ErrLocalRecoveryUserNotFound indicates the target username does not exist or is disabled.
	ErrLocalRecoveryUserNotFound = errors.New("local recovery target user not found")
	// ErrLocalRecoveryTokenInvalid indicates the token is unknown, expired, consumed, or epoch-stale.
	ErrLocalRecoveryTokenInvalid = errors.New("invalid or expired local recovery token")
)

// IssuedLocalRecoveryToken is returned once by IssueLocalRecoveryToken.
// Token must be written only to operator stdout and never logged.
type IssuedLocalRecoveryToken struct {
	UserID    string
	Username  string
	Token     string
	ExpiresAt time.Time
}

// IssueLocalRecoveryToken mints a single-use, credential-epoch-bound local
// recovery token for username and stores only its SHA-256 digest.
func IssueLocalRecoveryToken(
	ctx context.Context,
	db *sql.DB,
	username, issuedBy string,
	ttl time.Duration,
) (IssuedLocalRecoveryToken, error) {
	normUsername := strings.ToLower(strings.TrimSpace(username))
	if normUsername == "" {
		return IssuedLocalRecoveryToken{}, ErrLocalRecoveryUserNotFound
	}
	if ttl <= 0 {
		ttl = DefaultLocalRecoveryTokenTTL
	}
	if ttl > maxLocalRecoveryTokenTTL {
		return IssuedLocalRecoveryToken{}, fmt.Errorf("ttl must not exceed %s", maxLocalRecoveryTokenTTL)
	}

	var userID, canonicalUsername string
	var credEpoch sql.NullString
	var disabled bool
	err := db.QueryRowContext(ctx,
		`SELECT id, username, credential_epoch, disabled FROM public.users WHERE LOWER(username) = $1`,
		normUsername,
	).Scan(&userID, &canonicalUsername, &credEpoch, &disabled)
	if errors.Is(err, sql.ErrNoRows) || disabled {
		return IssuedLocalRecoveryToken{}, ErrLocalRecoveryUserNotFound
	}
	if err != nil {
		return IssuedLocalRecoveryToken{}, fmt.Errorf("lookup user for local recovery: %w", err)
	}

	raw := make([]byte, localRecoveryTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return IssuedLocalRecoveryToken{}, fmt.Errorf("generate local recovery token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return IssuedLocalRecoveryToken{}, fmt.Errorf("begin local recovery issuance tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`UPDATE public.local_recovery_tokens SET consumed_at = NOW() WHERE user_id = $1 AND consumed_at IS NULL`,
		userID,
	); err != nil {
		return IssuedLocalRecoveryToken{}, fmt.Errorf("revoke prior local recovery tokens: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO public.local_recovery_tokens (user_id, token_hash, credential_epoch, issued_by, created_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		userID, digest[:], credEpoch.String, strings.TrimSpace(issuedBy), now, expiresAt,
	); err != nil {
		return IssuedLocalRecoveryToken{}, fmt.Errorf("store local recovery token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return IssuedLocalRecoveryToken{}, fmt.Errorf("commit local recovery token: %w", err)
	}
	return IssuedLocalRecoveryToken{
		UserID:    userID,
		Username:  canonicalUsername,
		Token:     token,
		ExpiresAt: expiresAt,
	}, nil
}

// ConsumeLocalRecoveryToken atomically redeems a single-use local recovery token
// bound to the target username and its current credential_epoch.
func ConsumeLocalRecoveryToken(ctx context.Context, db *sql.DB, username, rawToken string) (userID, credEpoch string, err error) {
	normUsername := strings.ToLower(strings.TrimSpace(username))
	trimmedToken := strings.TrimSpace(rawToken)
	if normUsername == "" || trimmedToken == "" {
		return "", "", ErrLocalRecoveryTokenInvalid
	}
	digest := sha256.Sum256([]byte(trimmedToken))
	var epoch sql.NullString
	err = db.QueryRowContext(ctx, `
		UPDATE public.local_recovery_tokens AS lrt
		SET consumed_at = NOW()
		FROM public.users AS u
		WHERE lrt.user_id = u.id
		  AND LOWER(u.username) = $1
		  AND lrt.token_hash = $2
		  AND lrt.consumed_at IS NULL
		  AND lrt.expires_at > NOW()
		  AND NOT u.disabled
		  AND lrt.credential_epoch = COALESCE(u.credential_epoch, '')
		RETURNING u.id, u.credential_epoch
	`, normUsername, digest[:]).Scan(&userID, &epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrLocalRecoveryTokenInvalid
	}
	if err != nil {
		return "", "", fmt.Errorf("consume local recovery token: %w", err)
	}
	return userID, epoch.String, nil
}

// RecoveryVerifyLocal redeems a host-shell operator-issued local recovery token
// on self-hosted instances. MFA is still enforced if enrolled, and successful
// verification enters CompleteRecovery to mint the standard recovery_v3 token.
func (h *Handler) RecoveryVerifyLocal(c *gin.Context) {
	if !config.IsSelfHostedInstance(h.instanceType) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Local recovery tokens are only available on self-hosted instances", "code": "local_recovery_disabled"})
		return
	}
	var req struct {
		Username      string `json:"username" binding:"required"`
		RecoveryToken string `json:"recovery_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	if h.mfaChecker == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errRecoveryVerificationFailed, "code": "mfa_unavailable"})
		return
	}

	ctx := c.Request.Context()
	userID, _, err := ConsumeLocalRecoveryToken(ctx, h.db, req.Username, req.RecoveryToken)
	if err != nil {
		if errors.Is(err, ErrLocalRecoveryTokenInvalid) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired recovery token", "code": "invalid_local_recovery_token"})
			return
		}
		h.log.Error("Failed to consume local recovery token", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return
	}

	methods, ok := h.recoveryMethods(ctx, c, userID)
	if !ok {
		return
	}
	if len(methods) > 0 {
		h.issueRecoveryChallenge(ctx, c, userID, methods, "")
		return
	}

	h.CompleteRecovery(c, userID, "local_admin_token")
}
