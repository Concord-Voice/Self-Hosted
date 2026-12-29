package admin

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	verbServiceInvite = "service-invite"
	verbServiceRole   = "service-role"

	adminServiceInviteRateLimit  = 30
	adminServiceInviteRateWindow = time.Minute

	adminJSONKeyErrorCode = "error_code"

	adminErrCodeInternalError  = "internal_error"
	adminErrCodeInvalidRequest = "invalid_request"
	adminErrCodeUnauthorized   = "unauthorized"
)

// SetServiceInvites attaches the service-admission invite service (Self-Hosted#115).
func (h *Handler) SetServiceInvites(svc *serviceinvites.Service) {
	h.serviceInvites = svc
}

type adminIssueServiceInviteRequest struct {
	TTLSeconds int64  `json:"ttl_seconds"`
	Note       string `json:"note"`
}

func (h *Handler) requireServiceInvitesReady(c *gin.Context) (*serviceinvites.Service, bool) {
	c.Header(cacheControlHeader, cacheControlNoStore)
	c.Header("Referrer-Policy", "no-referrer")
	if h.serviceInvites == nil || h.cfg == nil || !config.IsSelfHostedInstance(h.cfg.InstanceType) {
		c.JSON(http.StatusNotFound, gin.H{adminJSONKeyErrorCode: "service_invites_unavailable"})
		return nil, false
	}
	return h.serviceInvites, true
}

func adminActorID(c *gin.Context) (*uuid.UUID, *string, string) {
	idStr := c.GetString(adminIDContextKey)
	if idStr == "" {
		return nil, nil, "unknown"
	}
	if parsed, err := uuid.Parse(idStr); err == nil {
		return &parsed, &idStr, idStr
	}
	return nil, &idStr, idStr
}

// IssueServiceInvite issues a member-kind invite from the authenticated /admin console.
// owner_bootstrap invites remain strictly CLI-only.
func (h *Handler) IssueServiceInvite(c *gin.Context) {
	svc, ok := h.requireServiceInvitesReady(c)
	if !ok {
		return
	}
	var req adminIssueServiceInviteRequest
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{adminJSONKeyErrorCode: adminErrCodeInvalidRequest})
			return
		}
	}
	adminUUID, adminIDStr, actor := adminActorID(c)
	if adminUUID == nil {
		c.JSON(http.StatusUnauthorized, gin.H{adminJSONKeyErrorCode: adminErrCodeUnauthorized})
		return
	}
	ttl, err := serviceinvites.ParseTTLSeconds(req.TTLSeconds)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{adminJSONKeyErrorCode: adminErrCodeInvalidRequest})
		return
	}
	issued, err := svc.Issue(c.Request.Context(), serviceinvites.IssueRequest{
		Kind: serviceinvites.KindMember,
		TTL:  ttl,
		Note: req.Note,
		Actor: serviceinvites.Actor{
			Via:     serviceinvites.ViaAdminUser,
			AdminID: adminUUID,
		},
	})
	if err != nil {
		h.writeAdminServiceInviteError(c, err)
		return
	}
	h.writeAudit(c.Request.Context(), AuditEvent{
		AdminID:   adminIDStr,
		Actor:     actor,
		EventType: EventServiceInvite,
		Result:    AuditSuccess,
		Detail: map[string]any{
			"action":      "issue",
			"invite_id":   issued.Summary.ID.String(),
			"code_hint":   issued.Summary.CodeHint,
			"invite_kind": string(issued.Summary.InviteKind),
		},
	})
	c.JSON(http.StatusCreated, gin.H{
		"invite": issued.Summary,
		"code":   issued.Code,
	})
}

// ListServiceInvites returns safe invite summaries (never plaintext codes or digests).
func (h *Handler) ListServiceInvites(c *gin.Context) {
	svc, ok := h.requireServiceInvitesReady(c)
	if !ok {
		return
	}
	limit := serviceinvites.DefaultListLimit
	if raw := c.Query("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			limit = parsed
		}
	}
	items, err := svc.List(c.Request.Context(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{adminJSONKeyErrorCode: adminErrCodeInternalError})
		return
	}
	c.JSON(http.StatusOK, gin.H{"invites": items})
}

// RevokeServiceInvite revokes a non-terminal service invite and records an audit event.
func (h *Handler) RevokeServiceInvite(c *gin.Context) {
	svc, ok := h.requireServiceInvitesReady(c)
	if !ok {
		return
	}
	inviteID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{adminJSONKeyErrorCode: "invalid_invite_id"})
		return
	}
	adminUUID, adminIDStr, actor := adminActorID(c)
	if adminUUID == nil {
		c.JSON(http.StatusUnauthorized, gin.H{adminJSONKeyErrorCode: adminErrCodeUnauthorized})
		return
	}
	summary, err := svc.Revoke(c.Request.Context(), inviteID, serviceinvites.Actor{
		Via:     serviceinvites.ViaAdminUser,
		AdminID: adminUUID,
	})
	if err != nil {
		h.writeAdminServiceInviteError(c, err)
		return
	}
	h.writeAudit(c.Request.Context(), AuditEvent{
		AdminID:   adminIDStr,
		Actor:     actor,
		EventType: EventServiceInvite,
		Result:    AuditSuccess,
		Detail: map[string]any{
			"action":    "revoke",
			"invite_id": summary.ID.String(),
			"code_hint": summary.CodeHint,
		},
	})
	c.JSON(http.StatusOK, gin.H{"invite": summary})
}

func (h *Handler) writeAdminServiceInviteError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, serviceinvites.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{adminJSONKeyErrorCode: "service_invite_not_found"})
	case errors.Is(err, serviceinvites.ErrAlreadyTerminal):
		c.JSON(http.StatusConflict, gin.H{adminJSONKeyErrorCode: "service_invite_terminal"})
	case errors.Is(err, serviceinvites.ErrTooManyActiveInvites):
		c.JSON(http.StatusConflict, gin.H{adminJSONKeyErrorCode: "active_invite_limit_reached"})
	case errors.Is(err, serviceinvites.ErrInvalidRequest):
		c.JSON(http.StatusBadRequest, gin.H{adminJSONKeyErrorCode: adminErrCodeInvalidRequest})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{adminJSONKeyErrorCode: adminErrCodeInternalError})
	}
}

func runServiceInviteCLI(ctx context.Context, deps adminCtlDeps, args []string) error {
	if deps.serviceInvites == nil {
		return errors.New("service invite service unavailable")
	}
	if len(args) == 0 {
		return errors.New("usage: service-invite <issue|list|revoke> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "issue":
		return runServiceInviteIssueCLI(ctx, deps, rest)
	case "list":
		return runServiceInviteListCLI(ctx, deps, rest)
	case "revoke":
		return runServiceInviteRevokeCLI(ctx, deps, rest)
	default:
		return fmt.Errorf("unknown service-invite action %q (want issue|list|revoke)", sub)
	}
}

func runServiceInviteIssueCLI(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("service-invite issue", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	kindStr := fs.String("kind", string(serviceinvites.KindMember), "member or owner_bootstrap")
	ttlStr := fs.String("ttl", "24h", "invite lifetime (5m..720h)")
	note := fs.String("note", "", "optional operator note")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ttl, err := time.ParseDuration(*ttlStr)
	if err != nil {
		return fmt.Errorf("invalid ttl: %w", err)
	}
	issued, err := deps.serviceInvites.Issue(ctx, serviceinvites.IssueRequest{
		Kind:  serviceinvites.InviteKind(strings.TrimSpace(*kindStr)),
		TTL:   ttl,
		Note:  *note,
		Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	if err != nil {
		return err
	}
	// Print plaintext code ONLY to stdout; never emit to logs.
	outf(deps.stdout, "id=%s\nkind=%s\nhint=%s\nexpires_at=%s\ncode=%s\n",
		issued.Summary.ID, issued.Summary.InviteKind, issued.Summary.CodeHint,
		issued.Summary.ExpiresAt.UTC().Format(time.RFC3339), issued.Code,
	)
	return nil
}

func runServiceInviteListCLI(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("service-invite list", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	limit := fs.Int("limit", serviceinvites.DefaultListLimit, "max rows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	items, err := deps.serviceInvites.List(ctx, *limit)
	if err != nil {
		return err
	}
	for _, it := range items {
		outf(deps.stdout, "%s\t%s\t%s\t%s\t%s\n",
			it.ID, it.CodeHint, it.InviteKind, it.Status, it.ExpiresAt.UTC().Format(time.RFC3339),
		)
	}
	return nil
}

func runServiceInviteRevokeCLI(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("service-invite revoke", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	idStr := fs.String("id", "", "invite UUID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	inviteID, err := uuid.Parse(strings.TrimSpace(*idStr))
	if err != nil {
		return errors.New("valid --id UUID required")
	}
	summary, err := deps.serviceInvites.Revoke(ctx, inviteID, serviceinvites.Actor{
		Via: serviceinvites.ViaCLI,
	})
	if err != nil {
		return err
	}
	outf(deps.stdout, "revoked id=%s hint=%s\n", summary.ID, summary.CodeHint)
	return nil
}

func runServiceRoleCLI(ctx context.Context, deps adminCtlDeps, args []string) error {
	if deps.serviceInvites == nil {
		return errors.New("service invite service unavailable")
	}
	if len(args) == 0 {
		return errors.New("usage: service-role <grant|revoke> [flags]")
	}
	fs := flag.NewFlagSet("service-role "+args[0], flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	userStr := fs.String("user", "", "user UUID")
	roleStr := fs.String("role", string(serviceinvites.RoleAdmin), "owner or admin")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	userID, err := uuid.Parse(strings.TrimSpace(*userStr))
	if err != nil {
		return errors.New("valid --user UUID required")
	}
	switch args[0] {
	case "grant":
		role := serviceinvites.Role(strings.TrimSpace(*roleStr))
		if role != serviceinvites.RoleOwner && role != serviceinvites.RoleAdmin {
			return fmt.Errorf("invalid role %q (want owner|admin)", role)
		}
		if err := deps.serviceInvites.GrantRole(ctx, serviceinvites.GrantRoleRequest{
			UserID:     userID,
			Role:       role,
			GrantedVia: "cli",
		}); err != nil {
			return err
		}
		outf(deps.stdout, "granted role=%s user=%s\n", role, userID)
		return nil
	case "revoke":
		revoked, err := deps.serviceInvites.RevokeRole(ctx, userID)
		if err != nil {
			return err
		}
		outf(deps.stdout, "revoked=%t user=%s\n", revoked, userID)
		return nil
	default:
		return fmt.Errorf("unknown service-role action %q (want grant|revoke)", args[0])
	}
}
