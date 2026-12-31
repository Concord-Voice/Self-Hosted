package serviceinvites

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	headerCacheControl   = "Cache-Control"
	headerReferrerPolicy = "Referrer-Policy"
	noStoreValue         = "no-store"
	noReferrerValue      = "no-referrer"

	jsonKeyErrorCode = "error_code"

	errCodeInternalError  = "internal_error"
	errCodeInvalidRequest = "invalid_request"
	errCodeUnauthorized   = "unauthorized"
)

// Handler serves the service owner/admin HTTP endpoints (/api/v1/service/invites*).
type Handler struct {
	svc *Service
}

// NewHandler creates a Handler for service invite management.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

type issueHTTPRequest struct {
	TTLSeconds int64  `json:"ttl_seconds"`
	Note       string `json:"note"`
}

func setNoCacheHeaders(c *gin.Context) {
	c.Header(headerCacheControl, noStoreValue)
	c.Header(headerReferrerPolicy, noReferrerValue)
}

// RejectQuerySecretMiddleware refuses any request carrying an invite secret in URL query params.
func RejectQuerySecretMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		q := c.Request.URL.Query()
		if q.Has("service_invite_code") || q.Has("invite_code") {
			setNoCacheHeaders(c)
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{jsonKeyErrorCode: "invite_in_query_forbidden"})
			return
		}
		c.Next()
	}
}

// RequireServiceInviteIssuer gates endpoints strictly on `service_roles` (never community RBAC)
// and refuses when the deployment is not self-hosted.
func RequireServiceInviteIssuer(svc *Service, selfHosted bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		setNoCacheHeaders(c)
		if !selfHosted || svc == nil {
			c.AbortWithStatusJSON(http.StatusNotFound, gin.H{jsonKeyErrorCode: "service_invites_unavailable"})
			return
		}
		rawUserID, ok := c.Get("user_id")
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{jsonKeyErrorCode: errCodeUnauthorized})
			return
		}
		userID, err := uuid.Parse(strFromAny(rawUserID))
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{jsonKeyErrorCode: errCodeUnauthorized})
			return
		}
		allowed, role, err := svc.HasInviteAuthority(c.Request.Context(), userID)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{jsonKeyErrorCode: errCodeInternalError})
			return
		}
		if !allowed {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{jsonKeyErrorCode: "service_invite_authority_required"})
			return
		}
		c.Set("service_role", string(role))
		c.Next()
	}
}

func strFromAny(v any) string {
	s, _ := v.(string)
	return s
}

// Issue creates a member-kind service invite (owner_bootstrap is CLI-only).
func (h *Handler) Issue(c *gin.Context) {
	setNoCacheHeaders(c)
	var body issueHTTPRequest
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{jsonKeyErrorCode: errCodeInvalidRequest})
			return
		}
	}
	userID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{jsonKeyErrorCode: errCodeUnauthorized})
		return
	}
	ttl, err := ParseTTLSeconds(body.TTLSeconds)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyErrorCode: errCodeInvalidRequest})
		return
	}
	issued, err := h.svc.Issue(c.Request.Context(), IssueRequest{
		Kind: KindMember,
		TTL:  ttl,
		Note: body.Note,
		Actor: Actor{
			Via:    ViaServiceRole,
			UserID: &userID,
		},
	})
	if err != nil {
		writeServiceInviteError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"invite": issued.Summary,
		"code":   issued.Code,
	})
}

// List returns safe invite summaries (never codes or digests).
func (h *Handler) List(c *gin.Context) {
	setNoCacheHeaders(c)
	limit := DefaultListLimit
	if raw := c.Query("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			limit = parsed
		}
	}
	items, err := h.svc.List(c.Request.Context(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyErrorCode: errCodeInternalError})
		return
	}
	c.JSON(http.StatusOK, gin.H{"invites": items})
}

// Revoke revokes a non-terminal invite by ID.
func (h *Handler) Revoke(c *gin.Context) {
	setNoCacheHeaders(c)
	inviteID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyErrorCode: "invalid_invite_id"})
		return
	}
	userID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{jsonKeyErrorCode: errCodeUnauthorized})
		return
	}
	summary, err := h.svc.Revoke(c.Request.Context(), inviteID, Actor{
		Via:    ViaServiceRole,
		UserID: &userID,
	})
	if err != nil {
		writeServiceInviteError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"invite": summary})
}

func writeServiceInviteError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{jsonKeyErrorCode: "service_invite_not_found"})
	case errors.Is(err, ErrAlreadyTerminal):
		c.JSON(http.StatusConflict, gin.H{jsonKeyErrorCode: "service_invite_terminal"})
	case errors.Is(err, ErrTooManyActiveInvites):
		c.JSON(http.StatusConflict, gin.H{jsonKeyErrorCode: "active_invite_limit_reached"})
	case errors.Is(err, ErrForbidden):
		c.JSON(http.StatusForbidden, gin.H{jsonKeyErrorCode: "forbidden"})
	case errors.Is(err, ErrOwnerExists):
		c.JSON(http.StatusConflict, gin.H{jsonKeyErrorCode: "service_owner_exists"})
	case errors.Is(err, ErrInvalidRequest):
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyErrorCode: errCodeInvalidRequest})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyErrorCode: errCodeInternalError})
	}
}
