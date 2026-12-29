package admin

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	actionReenableAgeAccount = "reenable_age_account"
	maxAgeReenableBody       = 64 << 10
)

type ageReenableHTTPRequest struct {
	Reason    string            `json:"reason"`
	TicketRef string            `json:"ticket_ref,omitempty"`
	StepUp    *adminStepUpProof `json:"stepup,omitempty"`
}

func parseTargetUserUUID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("user_id"))
	if err != nil || id == uuid.Nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handler) auditAgeReenableStepUp(ctx context.Context, adminID, targetUserID, result, reason string) {
	acting := adminID
	if err := h.audit.Write(ctx, AuditEvent{
		AdminID:   &acting,
		Actor:     acting,
		EventType: EventAgeAccountReenabled,
		Result:    result,
		SourceRef: ageReenableSourceAdminHTTP,
		Detail: map[string]any{
			detailTargetUserID: targetUserID,
			detailDenialReason: reason,
		},
	}); err != nil {
		h.log.Warn("admin age re-enable step-up audit failed", "admin_id", adminID, "user_id", targetUserID, "error", err)
	}
}

func ageReenableStepUpAction(targetID uuid.UUID) string {
	return actionReenableAgeAccount + ":" + targetID.String()
}

// AgeReenableStepUpBegin issues a short-lived WebAuthn step-up handle bound to
// (admin, session, reenable_age_account:<target_user_id>).
func (h *Handler) AgeReenableStepUpBegin(c *gin.Context) {
	targetID, ok := parseTargetUserUUID(c)
	if !ok {
		return
	}
	adminID := c.GetString(adminIDContextKey)
	h.beginAdminStepUp(c, ageReenableStepUpAction(targetID), func(ctx context.Context, result, reason string) {
		h.auditAgeReenableStepUp(ctx, adminID, targetID.String(), result, reason)
	})
}

func (h *Handler) requireAgeReenableStepUp(c *gin.Context, targetID uuid.UUID, proof *adminStepUpProof) bool {
	ctx := c.Request.Context()
	adminID := c.GetString(adminIDContextKey)
	if proof == nil {
		h.auditAgeReenableStepUp(ctx, adminID, targetID.String(), AuditDenied, "stepup_required")
		c.JSON(http.StatusForbidden, gin.H{"error": "stepup_required"})
		return false
	}
	adminSession := c.GetString(adminSessionContextKey)
	refusal := h.redeemAdminStepUp(ctx, adminID, adminSession, ageReenableStepUpAction(targetID), proof.Handle, proof.Assertion)
	if refusal == nil {
		return true
	}
	if refusal.unavailable {
		h.auditAgeReenableStepUp(ctx, adminID, targetID.String(), AuditFailure, refusal.reason)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errServiceUnavailable})
		return false
	}
	h.auditAgeReenableStepUp(ctx, adminID, targetID.String(), AuditDenied, refusal.reason)
	c.JSON(http.StatusForbidden, gin.H{"error": "stepup_failed"})
	return false
}

// ReenableAgeAccount handles POST /admin/api/v1/users/:user_id/age-reenable.
// Input shape is validated before redeeming the WebAuthn step-up handle so a
// typo never spends a hardware-key tap.
func (h *Handler) ReenableAgeAccount(c *gin.Context) {
	targetID, ok := parseTargetUserUUID(c)
	if !ok {
		return
	}
	var req ageReenableHTTPRequest
	if err := decodeStrict(c, &req, maxAgeReenableBody); err != nil {
		h.log.Warn("admin age re-enable body refused", "admin_id", c.GetString(adminIDContextKey), "user_id", targetID.String(), "reason", "decode_failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	reason := AgeReenableReason(req.Reason)
	if !IsValidAgeReenableReason(reason) || !ValidateAgeReenableTicketRef(req.TicketRef) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if !h.requireAgeReenableStepUp(c, targetID, req.StepUp) {
		return
	}

	ctx := c.Request.Context()
	actingID := c.GetString(adminIDContextKey)
	res, err := ReenableAgeAccount(ctx, h.audit, h.redis, h.log, AgeReenableRequest{
		UserID:    targetID,
		Reason:    reason,
		TicketRef: req.TicketRef,
		AdminID:   &actingID,
		Actor:     actingID,
		SourceRef: ageReenableSourceAdminHTTP,
	})
	switch {
	case err == nil:
		c.JSON(http.StatusOK, res)
	case errors.Is(err, ErrAgeReenableInvalidInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
	case errors.Is(err, ErrAgeReenableUserNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": denialReasonUserNotFound})
	case errors.Is(err, ErrAgeReenableNotAgeDisabled):
		c.JSON(http.StatusConflict, gin.H{"error": denialReasonNotAgeDisabled})
	case errors.Is(err, ErrAgeReenableRedisUnavailable):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errServiceUnavailable})
	default:
		h.log.Error("admin age re-enable failed", "admin_id", actingID, "user_id", targetID.String(), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal_error"})
	}
}
