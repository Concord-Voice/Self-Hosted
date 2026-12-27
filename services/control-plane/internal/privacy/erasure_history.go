package privacy

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	erasureHistoryCacheHeader  = "Cache-Control"
	erasureHistoryCacheControl = "no-store"
)

// erasureHistoryService is deliberately the small HTTP-facing boundary of the
// domain service. Keeping it private lets the request edge be tested without
// exposing an alternate authority path to other packages.
type erasureHistoryService interface {
	Preview(context.Context, loginfamily.AccessIdentity) (erasurehistory.Preview, error)
	Prepare(context.Context, loginfamily.AccessIdentity, erasurehistory.PrepareRequest) (erasurehistory.Review, error)
	Review(context.Context, loginfamily.AccessIdentity) (erasurehistory.Review, error)
	Cancel(context.Context, loginfamily.AccessIdentity, erasurehistory.CancelRequest) error
	Confirm(context.Context, loginfamily.AccessIdentity, erasurehistory.ConfirmRequest) (erasurehistory.Result, error)
	Status(context.Context, erasurehistory.StatusRequest) (erasurehistory.Result, error)
}

// SetErasureHistoryService injects the scoped erasure decision service. A nil
// service intentionally keeps the V2 HTTP surface unavailable: routes may be
// deployed for compatibility without advertising or accepting this workflow.
func (h *Handler) SetErasureHistoryService(service erasureHistoryService) {
	h.erasureHistory = service
}

// ErasureHistoryPreview returns the signed-in account’s current erasure options.
func (h *Handler) ErasureHistoryPreview(c *gin.Context) {
	actor, ok := erasureHistoryActor(c)
	if !ok {
		writeErasureHistoryError(c, erasurehistory.ErrUnauthorized)
		return
	}
	preview, err := h.erasureHistoryPreview(c.Request.Context(), actor)
	if err != nil {
		writeErasureHistoryError(c, err)
		return
	}
	writeErasureHistoryJSON(c, http.StatusOK, preview)
}

// ErasureHistoryPrepare records an explicit choice for review and issues a status receipt.
func (h *Handler) ErasureHistoryPrepare(c *gin.Context) {
	actor, ok := erasureHistoryActor(c)
	if !ok {
		writeErasureHistoryError(c, erasurehistory.ErrUnauthorized)
		return
	}
	request, err := bindErasureHistoryPrepare(c)
	if err != nil {
		writeErasureHistoryError(c, erasurehistory.ErrInvalid)
		return
	}
	review, err := h.erasureHistoryPrepare(c.Request.Context(), actor, request)
	if err != nil {
		writeErasureHistoryError(c, err)
		return
	}
	if review.Action != request.Action || review.OperationNonce != request.OperationNonce ||
		!slices.Equal(review.ContextDecisions, request.ContextDecisions) {
		writeErasureHistoryError(c, erasurehistory.ErrUnavailable)
		return
	}
	writeErasureHistoryReview(c, review, true)
}

// ErasureHistoryReview retrieves a pending choice without reissuing the status secret.
func (h *Handler) ErasureHistoryReview(c *gin.Context) {
	actor, ok := erasureHistoryActor(c)
	if !ok {
		writeErasureHistoryError(c, erasurehistory.ErrUnauthorized)
		return
	}
	review, err := h.erasureHistoryReview(c.Request.Context(), actor)
	if err != nil {
		writeErasureHistoryError(c, err)
		return
	}
	// A receipt is issued only by preparation. Reopening an operation must not
	// make a lost status capability recoverable through an authenticated read.
	writeErasureHistoryReview(c, review, false)
}

// ErasureHistoryCancel withdraws the caller’s pending operation.
func (h *Handler) ErasureHistoryCancel(c *gin.Context) {
	actor, ok := erasureHistoryActor(c)
	if !ok {
		writeErasureHistoryError(c, erasurehistory.ErrUnauthorized)
		return
	}
	request, err := bindErasureHistoryCancel(c)
	if err != nil {
		writeErasureHistoryError(c, erasurehistory.ErrInvalid)
		return
	}
	if err := h.erasureHistoryCancel(c.Request.Context(), actor, request); err != nil {
		writeErasureHistoryError(c, err)
		return
	}
	c.Header(erasureHistoryCacheHeader, erasureHistoryCacheControl)
	c.Status(http.StatusNoContent)
}

// ErasureHistoryConfirm submits the reviewed choice and account proofs for admission.
func (h *Handler) ErasureHistoryConfirm(c *gin.Context) {
	actor, ok := erasureHistoryActor(c)
	if !ok {
		writeErasureHistoryError(c, erasurehistory.ErrUnauthorized)
		return
	}
	request, err := bindErasureHistoryConfirm(c)
	if err != nil {
		writeErasureHistoryError(c, erasurehistory.ErrInvalid)
		return
	}
	result, err := h.erasureHistoryConfirm(c.Request.Context(), actor, request)
	if err != nil {
		writeErasureHistoryError(c, err)
		return
	}
	if result.Action != request.Action {
		writeErasureHistoryError(c, erasurehistory.ErrUnavailable)
		return
	}
	switch result.State {
	case erasurehistory.Completed:
		if !result.ActiveDone {
			writeErasureHistoryError(c, erasurehistory.ErrUnavailable)
			return
		}
		c.Header(erasureHistoryCacheHeader, erasureHistoryCacheControl)
		c.Status(http.StatusNoContent)
	case erasurehistory.EmailRequired, erasurehistory.InProgress:
		writeErasureHistoryJSON(c, http.StatusAccepted, result)
	default:
		writeErasureHistoryError(c, erasurehistory.ErrUnavailable)
	}
}

// ErasureHistoryStatus is deliberately unauthenticated. The receipt verifier
// is its only authority, so this endpoint cannot reconstruct a login grant or
// disclose the authenticated review if the caller has since been signed out.
func (h *Handler) ErasureHistoryStatus(c *gin.Context) {
	request, err := bindErasureHistoryStatus(c)
	if err != nil {
		writeErasureHistoryStatusRefusal(c)
		return
	}
	result, err := h.erasureHistoryStatus(c.Request.Context(), request)
	if err != nil {
		if errors.Is(err, erasurehistory.ErrInvalid) || errors.Is(err, erasurehistory.ErrUnauthorized) || errors.Is(err, erasurehistory.ErrConflict) {
			writeErasureHistoryStatusRefusal(c)
			return
		}
		writeErasureHistoryError(c, err)
		return
	}
	writeErasureHistoryJSON(c, http.StatusOK, result)
}

func (h *Handler) erasureHistoryPreview(ctx context.Context, actor loginfamily.AccessIdentity) (erasurehistory.Preview, error) {
	if h.erasureHistory == nil {
		return erasurehistory.Preview{}, erasurehistory.ErrUnavailable
	}
	return h.erasureHistory.Preview(ctx, actor)
}

func (h *Handler) erasureHistoryPrepare(ctx context.Context, actor loginfamily.AccessIdentity, request erasurehistory.PrepareRequest) (erasurehistory.Review, error) {
	if h.erasureHistory == nil {
		return erasurehistory.Review{}, erasurehistory.ErrUnavailable
	}
	return h.erasureHistory.Prepare(ctx, actor, request)
}

func (h *Handler) erasureHistoryReview(ctx context.Context, actor loginfamily.AccessIdentity) (erasurehistory.Review, error) {
	if h.erasureHistory == nil {
		return erasurehistory.Review{}, erasurehistory.ErrUnavailable
	}
	return h.erasureHistory.Review(ctx, actor)
}

func (h *Handler) erasureHistoryCancel(ctx context.Context, actor loginfamily.AccessIdentity, request erasurehistory.CancelRequest) error {
	if h.erasureHistory == nil {
		return erasurehistory.ErrUnavailable
	}
	return h.erasureHistory.Cancel(ctx, actor, request)
}

func (h *Handler) erasureHistoryConfirm(ctx context.Context, actor loginfamily.AccessIdentity, request erasurehistory.ConfirmRequest) (erasurehistory.Result, error) {
	if h.erasureHistory == nil {
		return erasurehistory.Result{}, erasurehistory.ErrUnavailable
	}
	return h.erasureHistory.Confirm(ctx, actor, request)
}

func (h *Handler) erasureHistoryStatus(ctx context.Context, request erasurehistory.StatusRequest) (erasurehistory.Result, error) {
	if h.erasureHistory == nil {
		return erasurehistory.Result{}, erasurehistory.ErrUnavailable
	}
	return h.erasureHistory.Status(ctx, request)
}

func erasureHistoryActor(c *gin.Context) (loginfamily.AccessIdentity, bool) {
	userID := c.GetString("user_id")
	if userID == "" {
		return loginfamily.AccessIdentity{}, false
	}
	return erasureActor(c, userID)
}

func validErasureHistoryAction(action erasurehistory.Action) bool {
	return action == erasurehistory.KeepEligible || action == erasurehistory.PurgeAuthored
}

func validErasureHistoryDecisions(decisions []erasurehistory.Decision) bool {
	if decisions == nil || len(decisions) > erasurehistory.MaxContexts {
		return false
	}
	for index, decision := range decisions {
		if decision.ContextID == uuid.Nil || strings.TrimSpace(decision.Revision) == "" || !decision.ApproveRetirement {
			return false
		}
		if index > 0 && slices.Compare(decisions[index-1].ContextID[:], decision.ContextID[:]) >= 0 {
			return false
		}
	}
	return true
}

func writeErasureHistoryReview(c *gin.Context, review erasurehistory.Review, includeStatusSecret bool) {
	if (review.State != erasurehistory.Ready && review.State != erasurehistory.EmailRequired) ||
		!validErasureHistoryAction(review.Action) || !validErasureHistoryDecisions(review.ContextDecisions) {
		writeErasureHistoryError(c, erasurehistory.ErrUnavailable)
		return
	}
	if !includeStatusSecret {
		review.StatusSecret = ""
	}
	writeErasureHistoryJSON(c, http.StatusOK, review)
}

func writeErasureHistoryStatusRefusal(c *gin.Context) {
	c.Header(erasureHistoryCacheHeader, erasureHistoryCacheControl)
	c.JSON(http.StatusUnauthorized, gin.H{"error_code": "status_receipt_invalid"})
}

func writeErasureHistoryError(c *gin.Context, err error) {
	status, code := http.StatusServiceUnavailable, "erasure_unavailable"
	switch {
	case errors.Is(err, erasurehistory.ErrInvalid):
		status, code = http.StatusBadRequest, "invalid_request"
	case errors.Is(err, erasurehistory.ErrUnauthorized):
		status, code = http.StatusUnauthorized, "authentication_required"
	case errors.Is(err, erasurehistory.ErrConflict):
		status, code = http.StatusConflict, "erasure_conflict"
	case errors.Is(err, erasurehistory.ErrLimited):
		status, code = http.StatusTooManyRequests, "erasure_rate_limited"
	case errors.Is(err, erasurehistory.ErrUnavailable):
		status, code = http.StatusServiceUnavailable, "erasure_unavailable"
	}
	c.Header(erasureHistoryCacheHeader, erasureHistoryCacheControl)
	c.JSON(status, gin.H{"error_code": code})
}

func writeErasureHistoryJSON(c *gin.Context, status int, payload any) {
	c.Header(erasureHistoryCacheHeader, erasureHistoryCacheControl)
	c.JSON(status, payload)
}
