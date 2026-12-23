package users

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
)

// AuthorityEnroller is the account-authority enrollment backend behind
// POST /users/me/keys/enrollment and its challenge route. Each method answers
// with an HTTP status and the JSON body to write. The users package never
// imports the client: cmd/server supplies the implementation.
type AuthorityEnroller interface {
	// Enroll signs and stores the session user's enroll_new from body.
	// tokenEpoch is the session token's credential-epoch claim, "" when absent.
	Enroll(ctx context.Context, userID, tokenEpoch string, body []byte) (int, map[string]string)
	// Challenge issues the session user's proof-of-possession challenge.
	// tokenEpoch is the session token's credential-epoch claim, as for Enroll.
	Challenge(ctx context.Context, userID, tokenEpoch string) (int, map[string]string)
}

// enrollmentBodyCap bounds the enrollment body read before the enroller sees it.
const enrollmentBodyCap = 64 << 10

// SetAuthorityEnroller wires the enrollment backend. Nil, the default, answers
// both routes 404 authority_not_configured.
func (h *Handler) SetAuthorityEnroller(e AuthorityEnroller) {
	h.authorityEnroller = e
}

// EnrollMyKey enrolls the session user's E2EE key with the account authority.
// The account is the session's alone: a body field never names it. The body is
// passed on unparsed, so the enroller owns its validation and its answer.
func (h *Handler) EnrollMyKey(c *gin.Context) {
	userID, ok := enrollmentSession(c)
	if !ok || !h.authorityConfigured(c) {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, enrollmentBodyCap)
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	status, answer := h.authorityEnroller.Enroll(c.Request.Context(), userID, middleware.TokenCredentialEpoch(c), body)
	c.JSON(status, answer)
}

// EnrollMyKeyChallenge issues the session user's enrollment challenge: a nonce
// encrypted to the account's E2EE public key, which only the private key's
// holder can return in the enrollment body.
func (h *Handler) EnrollMyKeyChallenge(c *gin.Context) {
	userID, ok := enrollmentSession(c)
	if !ok || !h.authorityConfigured(c) {
		return
	}
	status, answer := h.authorityEnroller.Challenge(c.Request.Context(), userID, middleware.TokenCredentialEpoch(c))
	c.JSON(status, answer)
}

// enrollmentSession is the authenticated user id AuthRequired set, or a 401.
func enrollmentSession(c *gin.Context) (string, bool) {
	raw, exists := c.Get("user_id")
	userID, ok := raw.(string)
	if !exists || !ok || userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return "", false
	}
	return userID, true
}

// authorityConfigured answers 404 authority_not_configured when no enroller is
// wired.
func (h *Handler) authorityConfigured(c *gin.Context) bool {
	if h.authorityEnroller == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Account authority is not configured", "code": "authority_not_configured"})
		return false
	}
	return true
}
