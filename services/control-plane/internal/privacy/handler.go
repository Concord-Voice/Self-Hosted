// Package privacy provides a GDPR Article 17 account-erasure handler.
package privacy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// Handler exposes the privacy erasure endpoints.
type Handler struct {
	account            users.AccountDeleter
	ownedServersDB     *sql.DB
	redis              *redis.Client
	log                *logger.Logger
	erasureEmailSender ErasureEmailSender
	emailDisabled      bool
	erasureHistory     erasureHistoryService
}

// ErasureEmailSender sends the one-use account-erasure confirmation link.
// Implementations must never log the URL or its embedded secret.
type ErasureEmailSender interface {
	SendAccountErasureConfirmation(to, confirmationURL string) error
}

// NewHandler builds a Handler wired to the given account-deletion service.
// Panics if account is nil — every method dereferences it unconditionally;
// a nil value would surface as an opaque nil-pointer panic on the first
// request. Panicking at construction makes mis-wiring obvious at startup.
//
// A nil redis client IS allowed in direct unit tests that do not exercise
// current-token revocation; production callers must always pass a non-nil
// client. A nil logger IS allowed in tests that do not exercise the failure
// path; production callers must always pass a non-nil logger. The log field is
// only dereferenced behind a nil-check on the error path.
func NewHandler(account users.AccountDeleter, redisClient *redis.Client, log *logger.Logger) *Handler {
	if account == nil {
		panic("privacy.NewHandler: account AccountDeleter must not be nil")
	}
	return &Handler{account: account, redis: redisClient, log: log}
}

// SetErasureEmailSender wires delivery for unverified-email erasure intents.
func (h *Handler) SetErasureEmailSender(sender ErasureEmailSender) { h.erasureEmailSender = sender }

// SetEmailDisabled marks a deployment that sends no email. Account erasure then
// needs no email confirmation, because none could ever arrive; the password and
// MFA proof still apply.
func (h *Handler) SetEmailDisabled(disabled bool) { h.emailDisabled = disabled }

// SetOwnedServersDB wires the read-only erasure acknowledgement preview.
func (h *Handler) SetOwnedServersDB(db *sql.DB) { h.ownedServersDB = db }

type ownedServerPreview struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	MemberCount int64  `json:"member_count"`
}

// ListOwnedServers previews only the owned servers that erasure requires the
// user to acknowledge. Erasure rechecks and locks this set before deletion.
func (h *Handler) ListOwnedServers(c *gin.Context) {
	actorID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil || h.ownedServersDB == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "owned_server_list_unavailable"})
		return
	}
	rows, err := h.ownedServersDB.QueryContext(c.Request.Context(), `
		SELECT s.id, s.name,
			(SELECT COUNT(*) FROM server_members m WHERE m.server_id = s.id)
		FROM servers s
		WHERE s.owner_id = $1
			AND EXISTS (SELECT 1 FROM server_members m WHERE m.server_id = s.id AND m.user_id <> $1)
		ORDER BY s.id`, actorID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "owned_server_list_unavailable"})
		return
	}
	servers := make([]ownedServerPreview, 0)
	for rows.Next() {
		var server ownedServerPreview
		if err = rows.Scan(&server.ID, &server.Name, &server.MemberCount); err != nil {
			break
		}
		servers = append(servers, server)
	}
	if err == nil {
		err = rows.Err()
	}
	if closeErr := rows.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "owned_server_list_unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"servers": servers})
}

const maxEraseAccountRequestBytes int64 = 8192

const (
	errMsgAuthenticationRequired       = "authentication required"
	errMsgEmailConfirmationUnavailable = "email confirmation unavailable"
)

type eraseAccountRequest struct {
	Password                string   `json:"password"` //nolint:gosec // request field, not a stored secret
	MFACode                 string   `json:"mfa_code"`
	ConfirmedOwnedServerIDs []string `json:"confirmed_owned_server_ids"`
	// ClientID remains accepted only for the compatibility window. It has no
	// authority and is deliberately not copied into AccountErasureRequest.
	ClientID          string                         `json:"clientId"`
	EmailConfirmation *eraseEmailConfirmationRequest `json:"email_confirmation"`
}

type eraseEmailConfirmationRequest struct {
	RequestID string `json:"request_id"`
	Token     string `json:"token"`
}

type parsedEraseAccountRequest struct {
	Password                string
	MFACode                 string
	ConfirmedOwnedServerIDs []uuid.UUID
	EmailConfirmation       *eraseEmailConfirmationRequest
}

func bindEraseAccountRequest(c *gin.Context) (parsedEraseAccountRequest, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxEraseAccountRequestBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var body eraseAccountRequest
	if err := decoder.Decode(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return parsedEraseAccountRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return parsedEraseAccountRequest{}, false
	}
	if body.ConfirmedOwnedServerIDs == nil {
		// A bearer-only request must reach the proof gate and receive the
		// indistinguishable step_up_required refusal. Once any proof material is
		// supplied, the acknowledgement array is independently mandatory.
		if body.Password != "" || body.MFACode != "" || body.EmailConfirmation != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return parsedEraseAccountRequest{}, false
		}
		return parsedEraseAccountRequest{}, true
	}
	confirmed := make([]uuid.UUID, len(body.ConfirmedOwnedServerIDs))
	var previous string
	for i, value := range body.ConfirmedOwnedServerIDs {
		id, err := uuid.Parse(value)
		if err != nil || id == uuid.Nil || id.String() != value || (i > 0 && value <= previous) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return parsedEraseAccountRequest{}, false
		}
		confirmed[i] = id
		previous = value
	}
	return parsedEraseAccountRequest{
		Password:                body.Password,
		MFACode:                 body.MFACode,
		ConfirmedOwnedServerIDs: confirmed,
		EmailConfirmation:       body.EmailConfirmation,
	}, true
}

// EraseAccount handles POST /api/v1/privacy/erase-account.
// Performs the atomic DB erasure via the AccountDeleter, which cascades
// through every user_id-FK table configured with ON DELETE CASCADE and
// inserts a privacy-safe audit row.
func (h *Handler) EraseAccount(c *gin.Context) {
	userID := c.GetString("user_id")
	// Defense-in-depth: auth middleware is expected to have populated user_id
	// before this handler runs. If a future routing change exposed this
	// endpoint behind optional auth, DeleteAccount would attempt a
	// DELETE WHERE id = '' and the audit row would be written without a
	// meaningful subject. Fail closed instead.
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthenticationRequired})
		return
	}

	request, ok := bindEraseAccountRequest(c)
	if !ok {
		return
	}
	identity, ok := erasureActor(c, userID)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthenticationRequired})
		return
	}
	attempt, mfaCharge, stepErr := h.account.PrepareAccountErasure(c.Request.Context(), userID, request.Password, request.MFACode)
	if stepErr != nil {
		stepErr.Write(c)
		return
	}
	erasure := users.AccountErasureRequest{
		Actor:                   identity,
		Password:                request.Password,
		MFACode:                 request.MFACode,
		PasswordAttempt:         attempt,
		MFACharge:               mfaCharge,
		ConfirmedOwnedServerIDs: request.ConfirmedOwnedServerIDs,
	}
	claim, ok := h.admitEmailErasure(c, erasure, request.EmailConfirmation)
	if !ok {
		return
	}
	var erasureErr error
	if claim != nil {
		defer h.settleEmailErasureConfirmation(claim, &erasureErr)
	}

	// deliveryFailed marks a DURABLE erasure whose presence delivery did not
	// settle. The account is gone; only the fan-out failed.
	var deliveryFailed bool
	// queued marks an erasure whose job committed and disabled the account but
	// had not finished when DeleteAccount returned; the worker resumes it.
	var queued bool
	if erasureErr = h.account.DeleteAccount(c.Request.Context(), erasure); errors.Is(erasureErr, users.ErrErasureQueued) {
		queued = true
		h.logErasureQueued()
		// The job is committed, so the email confirmation is consumed: settle
		// it as a committed erasure rather than releasing it for reuse.
		erasureErr = nil
	} else if erasureErr != nil {
		if h.writeDeleteAccountFailure(c, erasureErr) {
			return
		}
		// Returning here would be two separate failures. First it would answer
		// 500 for an account that IS erased, and a client retry then gets 404 —
		// the duplicate-action lie the post-commit classification exists to
		// prevent. Second, and worse, it would skip revokeAccessTokens below, so
		// the jti blacklist and the user_disabled:<id> key are never written and
		// an already-issued access token keeps working against an erased
		// account. [internal]rules/backend.md requires both to be set BEFORE
		// returning success (code review, PR #2840).
		deliveryFailed = true
	}

	h.finishErasureResponse(c, userID, queued, deliveryFailed)
}

// erasureActor returns the request's access identity when it belongs to
// userID; any other identity, or none, is refused.
func erasureActor(c *gin.Context, userID string) (loginfamily.AccessIdentity, bool) {
	identity, ok := loginfamily.AccessIdentityFromContext(c.Request.Context())
	return identity, ok && identity.UserID.String() == userID
}

// logErasureQueued reports a queued erasure job. Like every erase-account log
// line it names no account.
func (h *Handler) logErasureQueued() {
	if h.log != nil {
		h.log.Warn("erase-account: erasure job queued", "failure_class", "erasure_job")
	}
}

// finishErasureResponse de-authorizes the erased account's access tokens and
// writes the response that matches how far the erasure got.
func (h *Handler) finishErasureResponse(c *gin.Context, userID string, queued, deliveryFailed bool) {
	if err := h.revokeAccessTokens(c, userID); err != nil {
		if h.log != nil {
			h.log.Error("erase-account: access token revocation failed",
				"error", err,
			)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "access token revocation failed"})
		return
	}

	// Disabled and de-authorized; the job deletes the account when it finishes.
	// The client observes completion when the account no longer exists (any
	// further request with its credentials answers as for an unknown account).
	if queued {
		c.JSON(http.StatusAccepted, gin.H{"status": "erasure_in_progress"})
		return
	}

	// Erased and de-authorized; only the presence fan-out is unsettled. Report
	// that rather than a 204 the caller would read as fully settled.
	if deliveryFailed {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "Your account was deleted. Updating everyone who could see you is taking longer than usual.",
		})
		return
	}

	c.Status(http.StatusNoContent)
}

// admitEmailErasure decides whether erasure can run and returns a claim to
// settle if the account needed an email confirmation.
func (h *Handler) admitEmailErasure(
	c *gin.Context, request users.AccountErasureRequest, confirmation *eraseEmailConfirmationRequest,
) (*EmailConfirmationClaim, bool) {
	verifiedEmail, err := h.account.EmailVerified(c.Request.Context(), request.Actor.UserID.String())
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "email confirmation status unavailable"})
		return nil, false
	}
	if verifiedEmail || h.emailDisabled {
		if confirmation != nil {
			h.writeErasurePreparationError(c, users.ErrErasureEmailAlreadyVerified)
			return nil, false
		}
		return nil, true
	}
	if confirmation == nil {
		h.issueEmailErasureConfirmation(c, request)
		return nil, false
	}
	return h.claimEmailErasureConfirmation(c, request, confirmation)
}

func (h *Handler) issueEmailErasureConfirmation(c *gin.Context, request users.AccountErasureRequest) {
	prepared, err := h.account.PrepareEmailErasureConfirmation(c.Request.Context(), request)
	if h.writeErasurePreparationError(c, err) {
		return
	}
	intent, err := NewEmailConfirmationStore(h.redis).Issue(c.Request.Context(), EmailConfirmationBinding{
		Recipient: prepared.Recipient, UserID: request.Actor.UserID.String(), FamilyID: prepared.FamilyID,
		CredentialEpoch: prepared.CredentialEpoch, OwnedServerIDs: prepared.OwnedServerIDs,
	})
	if err != nil {
		h.writeEmailConfirmationError(c, err)
		return
	}
	if h.erasureEmailSender == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgEmailConfirmationUnavailable})
		return
	}
	confirmationURL := "concord://account-erasure/confirm/" + intent.RequestID + "/" + intent.Token
	if err := h.erasureEmailSender.SendAccountErasureConfirmation(prepared.Recipient, confirmationURL); err != nil {
		if h.log != nil {
			h.log.Error("erase-account: email confirmation delivery failed", "error", err)
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgEmailConfirmationUnavailable})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"status": "email_confirmation_required", "request_id": intent.RequestID,
		"expires_in": int(intent.ExpiresIn.Seconds()),
	})
}

func (h *Handler) claimEmailErasureConfirmation(
	c *gin.Context, request users.AccountErasureRequest, confirmation *eraseEmailConfirmationRequest,
) (*EmailConfirmationClaim, bool) {
	if confirmation.RequestID == "" || confirmation.Token == "" {
		c.JSON(http.StatusConflict, gin.H{"error_code": "email_confirmation_stale"})
		return nil, false
	}
	prepared, err := h.account.EmailErasureConfirmationBinding(c.Request.Context(), request)
	if h.writeErasurePreparationError(c, err) {
		return nil, false
	}
	claim, err := NewEmailConfirmationStore(h.redis).Claim(c.Request.Context(), confirmation.RequestID, confirmation.Token,
		EmailConfirmationBinding{Recipient: prepared.Recipient, UserID: request.Actor.UserID.String(), FamilyID: prepared.FamilyID,
			CredentialEpoch: prepared.CredentialEpoch, OwnedServerIDs: prepared.OwnedServerIDs})
	if err != nil {
		h.writeEmailConfirmationError(c, err)
		return nil, false
	}
	return claim, true
}

func (h *Handler) settleEmailErasureConfirmation(claim *EmailConfirmationClaim, operationErr *error) {
	if *operationErr == nil || errors.Is(*operationErr, presencecapture.ErrPostCommitDelivery) {
		if err := claim.Commit(context.Background()); err != nil && h.log != nil {
			h.log.Error("erase-account: email confirmation commit failed", "error", err)
		}
		return
	}
	if errors.Is(*operationErr, presencecapture.ErrCommitUnresolved) {
		return
	}
	if err := claim.Release(context.Background()); err != nil && h.log != nil {
		h.log.Error("erase-account: email confirmation release failed", "error", err)
	}
}

func (h *Handler) writeErasurePreparationError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	var verificationErr *stepup.Error
	if errors.As(err, &verificationErr) {
		verificationErr.Write(c)
		return true
	}
	var ownedSetErr *users.ErrErasureOwnedServerSetDrifted
	if errors.As(err, &ownedSetErr) {
		c.JSON(http.StatusConflict, gin.H{"error_code": "owned_server_confirmation_stale", "required_owned_server_ids": ownedSetErr.RequiredOwnedServerIDs})
		return true
	}
	if errors.Is(err, users.ErrErasureEmailAlreadyVerified) {
		c.JSON(http.StatusConflict, gin.H{"error_code": "email_confirmation_stale"})
		return true
	}
	if errors.Is(err, credepoch.ErrEpochMismatch) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthenticationRequired})
		return true
	}
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgEmailConfirmationUnavailable})
	return true
}

func (h *Handler) writeEmailConfirmationError(c *gin.Context, err error) {
	if errors.Is(err, ErrEmailConfirmationStale) || errors.Is(err, ErrEmailConfirmationInvalid) {
		c.JSON(http.StatusConflict, gin.H{"error_code": "email_confirmation_stale"})
		return
	}
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgEmailConfirmationUnavailable})
}

// writeDeleteAccountFailure classifies a DeleteAccount error. For every
// failure that leaves the account in place (or is a precondition refusal) it
// writes the response and returns true. It returns false only for a DURABLE
// erasure whose post-commit presence delivery did not settle: the caller must
// still revoke access tokens before answering.
//
// The arms are checked in this exact order; an error wrapping several
// sentinels takes the first matching arm.
func (h *Handler) writeDeleteAccountFailure(c *gin.Context, err error) bool {
	var verificationErr *stepup.Error
	if errors.As(err, &verificationErr) {
		verificationErr.Write(c)
		return true
	}
	var ownedSetErr *users.ErrErasureOwnedServerSetDrifted
	if errors.As(err, &ownedSetErr) {
		c.JSON(http.StatusConflict, gin.H{
			"error_code":                "owned_server_confirmation_stale",
			"required_owned_server_ids": ownedSetErr.RequiredOwnedServerIDs,
		})
		return true
	}
	switch {
	case errors.Is(err, users.ErrUserNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "account not found"})
		return true
	case errors.Is(err, credepoch.ErrEpochMismatch):
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthenticationRequired})
		return true
	case errors.Is(err, users.ErrErasureCandidateSetDrifted):
		c.JSON(http.StatusConflict, gin.H{
			"error": "account state changed; retry the deletion",
		})
		return true
	case errors.Is(err, loginfamily.ErrUnavailable):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Authentication temporarily unavailable"})
		return true
	case !errors.Is(err, presencecapture.ErrPostCommitDelivery):
		if h.log != nil {
			h.log.Error("erase-account: account deletion failed",
				"error", err,
			)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "account deletion failed"})
		return true
	}
	if h.log != nil {
		h.log.Error("erase-account: presence delivery did not settle",
			"failure_class", "delivery",
			"error", err,
		)
	}
	return false
}

func (h *Handler) revokeAccessTokens(c *gin.Context, userID string) error {
	if h.redis == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	if err := h.redis.Set(ctx, middleware.UserDisabledKey(userID), "1", auth.AccessTokenTTL).Err(); err != nil {
		return fmt.Errorf("denylist erased user: %w", err)
	}

	rawClaims, ok := c.Get(middleware.JWTClaimsContextKey)
	if !ok {
		return nil
	}
	claims, ok := rawClaims.(jwt.MapClaims)
	if !ok {
		return errors.New("jwt claims have unexpected type")
	}

	jti, ok := claims["jti"].(string)
	if !ok || jti == "" {
		return errors.New("jwt claims missing jti")
	}
	expiresAt, err := claims.GetExpirationTime()
	if err != nil {
		return fmt.Errorf("read jwt expiration: %w", err)
	}
	if expiresAt == nil {
		return errors.New("jwt claims missing expiration")
	}

	if err := middleware.BlacklistToken(ctx, h.redis, jti, time.Until(expiresAt.Time)); err != nil {
		return fmt.Errorf("blacklist current access token: %w", err)
	}
	return nil
}
