package dm

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmvisibility"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/expiration"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/reservationquota"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	maxExpirationRequestBytes    int64 = 1024
	errMsgExpirationBodyTooLarge       = "Request body too large"
	errMsgConversationNotFound         = "Conversation not found"
	errMsgRollbackDMExpirationTx       = "Failed to roll back DM expiration transaction"
)

type dmExpirationAuth struct {
	isGroup     bool
	needsStepUp bool
	subject     stepup.Subject
	applyAuthor *string
}

type dmExpirationInput struct {
	userID           string
	tokenEpoch       string
	conversationUUID uuid.UUID
	request          expiration.Request
	stepUpInput      stepup.Input
	charged          stepup.Charged
}

type dmExpirationSettlement struct {
	started          time.Time
	conversationUUID uuid.UUID
	userID           string
	auth             dmExpirationAuth
	service          *expiration.Service
	transition       expiration.Transition
	staged           expiration.StagedEvent
	respawned        []uuid.UUID
}

// UpdateExpiration changes a DM conversation's shared message-expiration policy.
func (h *Handler) UpdateExpiration(c *gin.Context) {
	started := time.Now()
	userID, conversationID := c.GetString("user_id"), c.Param("id")
	conversationUUID, err := uuid.Parse(conversationID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidConversationID})
		return
	}
	conversationID = conversationUUID.String()
	request, stepUpInput, ok := h.bindExpirationRequest(c)
	if !ok {
		return
	}
	charged, ok := h.chargeDMExpirationBudget(c, userID, request.Mode, stepUpInput.MFACode)
	if !ok {
		return
	}

	mutationCtx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	tx, err := h.db.BeginTx(mutationCtx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("Failed to begin DM expiration transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateConversation})
		return
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			h.log.Error(errMsgRollbackDMExpirationTx, "error", rollbackErr)
		}
	}()

	in := dmExpirationInput{
		userID:           userID,
		tokenEpoch:       middleware.TokenCredentialEpoch(c),
		conversationUUID: conversationUUID,
		request:          request,
		stepUpInput:      stepUpInput,
		charged:          charged,
	}
	auth, ok := h.prepareDMExpirationTx(mutationCtx, c, tx, in)
	if !ok {
		return
	}
	service := expiration.NewService(h.db)
	transition, err := service.StartConversationTransitionScoped(mutationCtx, tx, conversationID, request, auth.applyAuthor)
	if err != nil {
		h.writeExpirationStartError(c, err)
		return
	}
	staged, respawned, ok := h.stageDMExpirationEvent(mutationCtx, c, tx, conversationUUID, userID, request, transition)
	if !ok {
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("DM expiration commit outcome is ambiguous", "error", err)
		c.JSON(http.StatusServiceUnavailable, transition.Current)
		return
	}
	h.settleDMExpirationPostCommit(c, dmExpirationSettlement{
		started:          started,
		conversationUUID: conversationUUID,
		userID:           userID,
		auth:             auth,
		service:          service,
		transition:       transition,
		staged:           staged,
		respawned:        respawned,
	})
}

func (h *Handler) chargeDMExpirationBudget(c *gin.Context, userID, mode, mfaCode string) (stepup.Charged, bool) {
	if mode != "set" {
		return stepup.Charged{}, true
	}
	charged, budgetErr := stepup.ChargeAttempt(c.Request.Context(), stepup.DangerousActionBudget(h.redis), userID, mfaCode)
	if budgetErr != nil {
		if budgetErr.Cause != nil {
			h.log.Error("DM expiration step-up budget unavailable", "error", budgetErr.Cause)
		}
		budgetErr.Write(c)
		return stepup.Charged{}, false
	}
	return charged, true
}

func (h *Handler) lockDMExpirationSubjectTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, userID, tokenEpoch string,
) (stepup.Subject, bool, bool) {
	if guardErr := credepoch.GuardFamilyTx(ctx, tx, userID, tokenEpoch); guardErr != nil {
		h.respondGuardTxError(c, guardErr, errMsgFailedUpdateConversation)
		return stepup.Subject{}, false, false
	}
	subject, subjectErr := stepup.LockSubjectTx(ctx, tx, userID, stepup.LockForShare, tokenEpoch)
	if subjectErr != nil {
		if subjectErr.Cause != nil {
			h.log.Error("DM expiration step-up subject lock failed", "error", subjectErr.Cause)
		}
		subjectErr.Write(c)
		return stepup.Subject{}, false, false
	}
	requireAuth, settingsErr := requireClearAuth(ctx, tx, userID)
	if settingsErr != nil {
		h.log.Error("Failed to read DM expiration privacy setting", "error", settingsErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateConversation})
		return stepup.Subject{}, false, false
	}
	return subject, requireAuth, true
}

func dmExpirationNeedsStepUp(requireAuth, prevKeepsPins bool, request expiration.Request) bool {
	if !requireAuth || request.Mode != "set" {
		return false
	}
	return request.Retroactive == "apply" || (prevKeepsPins && request.IncludePinned != nil && *request.IncludePinned)
}

func (h *Handler) enforceDMExpirationStepUpTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, in dmExpirationInput, subject stepup.Subject,
) bool {
	stepErr := h.verifyDMExpirationStepUpTx(ctx, tx, in.userID, in.stepUpInput, subject)
	if stepErr == nil {
		return true
	}
	if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
		h.log.Error(errMsgRollbackDMExpirationTx, "error", rbErr)
	}
	if refundErr := stepup.RefundIfBusy(c.Request.Context(), stepErr, in.charged); refundErr != nil {
		h.log.Warn("Could not refund busy DM expiration step-up attempt", "error", refundErr)
	}
	if stepErr.Cause != nil {
		h.log.Error("DM expiration step-up verification failed", "error", stepErr.Cause)
	}
	stepErr.Write(c)
	return false
}

func (h *Handler) prepareDMExpirationTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, in dmExpirationInput,
) (dmExpirationAuth, bool) {
	subject, requireAuth, ok := h.lockDMExpirationSubjectTx(ctx, c, tx, in.userID, in.tokenEpoch)
	if !ok {
		return dmExpirationAuth{}, false
	}
	isGroup, prevKeepsPins, ok := h.authorizeDMExpirationTx(ctx, c, tx, in.conversationUUID, in.userID)
	if !ok {
		return dmExpirationAuth{}, false
	}
	needsStepUp := dmExpirationNeedsStepUp(requireAuth, prevKeepsPins, in.request)
	if needsStepUp && !h.enforceDMExpirationStepUpTx(ctx, c, tx, in, subject) {
		return dmExpirationAuth{}, false
	}
	var applyAuthor *string
	if !isGroup {
		actor := in.userID
		applyAuthor = &actor
	}
	return dmExpirationAuth{
		isGroup:     isGroup,
		needsStepUp: needsStepUp,
		subject:     subject,
		applyAuthor: applyAuthor,
	}, true
}

func (h *Handler) settleDMExpirationPostCommit(c *gin.Context, s dmExpirationSettlement) {
	policy := s.transition.Current
	if s.auth.needsStepUp && s.auth.subject.MFAEnabled {
		settleCtx, settleCancel := stepup.SettleContext(c.Request.Context())
		defer settleCancel()
		if clearErr := stepup.DangerousActionBudget(h.redis).Clear(settleCtx, s.userID); clearErr != nil {
			h.log.Warn("Could not clear DM expiration MFA budget", "error", clearErr)
		}
	}
	// After a clean commit, in this order (#3459 §8): announce the policy
	// change, delete the pins that were already due when the conversation
	// stopped keeping them, then resume any backfill. That is the order the
	// calls are ISSUED in, so a slow deletion cannot hold the announcement
	// back. It is not the order a client receives the two frames in: the hub
	// delivers the policy broadcast and dm_purged on separate lanes, and either
	// can arrive first. The issue order is pinned by
	// TestDMExpiration_PolicyIsAnnouncedWhileTheDueDeletionIsStillHeld. The
	// deletion runs on the REQUEST context, never mutationCtx: that 3-second
	// budget bounds the write transaction, and the expirer bounds its own run.
	if s.staged.Present {
		h.hub.PublishDMRespawn(s.conversationUUID, s.respawned)
		h.broadcastDMExpirationEvent(s.conversationUUID, s.staged.MessageID, s.userID, s.staged.Payload, policy)
	}
	// The deletion and the backfill share one deadline measured from the
	// handler's start, so the response still goes out inside the server's
	// write timeout however long the steps before them took.
	answerCtx, cancel := context.WithDeadline(c.Request.Context(), h.responseDeadline(s.started))
	defer cancel()
	conversationID := s.conversationUUID.String()
	if len(s.transition.DuePinnedIDs) > 0 {
		h.pinnedExpirer.ExpireConversationPins(answerCtx, conversationID, s.auth.isGroup, s.transition)
	}
	if !policy.BackfillPending {
		c.JSON(http.StatusOK, policy)
		return
	}
	h.respondDMExpirationBackfill(answerCtx, c, s.service, conversationID, policy)
}

// bindExpirationRequest applies the byte cap and the strict full-document read
// this repo requires of every JSON handler: MaxBytesReader alone is not enough,
// because the decoder may stop after the first valid value without reading the
// oversized remainder, so the cached body is re-checked with json.Valid. Error
// ordering is part of the wire contract — 413 before 400.
// Optional step-up fields (mfa_code, step_up_token) are extracted and
// validated through stepup.Fields before decoding the strict expiration.Request
// payload; current_password is always rejected with 400.
func (h *Handler) bindExpirationRequest(c *gin.Context) (expiration.Request, stepup.Input, bool) {
	var rawFields map[string]json.RawMessage
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxExpirationRequestBytes)
	if err := c.ShouldBindBodyWithJSON(&rawFields); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": errMsgExpirationBodyTooLarge})
			return expiration.Request{}, stepup.Input{}, false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return expiration.Request{}, stepup.Input{}, false
	}
	body, ok := c.Get(gin.BodyBytesKey)
	bodyBytes, bodyIsBytes := body.([]byte)
	if !ok || !bodyIsBytes || !json.Valid(bodyBytes) || rawFields == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return expiration.Request{}, stepup.Input{}, false
	}
	stepUpInput, stepErr := extractExpirationStepUp(rawFields)
	if stepErr != nil {
		stepErr.Write(c)
		return expiration.Request{}, stepup.Input{}, false
	}
	filtered, err := json.Marshal(rawFields)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return expiration.Request{}, stepup.Input{}, false
	}
	var request expiration.Request
	if err := json.Unmarshal(filtered, &request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return expiration.Request{}, stepup.Input{}, false
	}
	if err := request.Validate(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return expiration.Request{}, stepup.Input{}, false
	}
	return request, stepUpInput, true
}

func extractExpirationStepUp(fields map[string]json.RawMessage) (stepup.Input, *stepup.Error) {
	var sf stepup.Fields
	if raw, ok := fields["mfa_code"]; ok {
		if err := json.Unmarshal(raw, &sf.MFACode); err != nil {
			return stepup.Input{}, &stepup.Error{Status: http.StatusBadRequest, Body: gin.H{"error": errMsgInvalidRequestBody}}
		}
		delete(fields, "mfa_code")
	}
	if raw, ok := fields["step_up_token"]; ok {
		if err := json.Unmarshal(raw, &sf.StepUpToken); err != nil {
			return stepup.Input{}, &stepup.Error{Status: http.StatusBadRequest, Body: gin.H{"error": errMsgInvalidRequestBody}}
		}
		delete(fields, "step_up_token")
	}
	if raw, ok := fields["current_password"]; ok {
		sf.CurrentPassword = raw
	}
	return sf.Input()
}

func (h *Handler) verifyDMExpirationStepUpTx(
	ctx context.Context, tx *sql.Tx, userID string, in stepup.Input, subject stepup.Subject,
) *stepup.Error {
	return stepup.VerifyOwnRuleTx(ctx, tx, h.mfaVerifier, userID,
		stepup.OwnRuleRoute{
			Purpose: stepup.PurposeDMExpiration,
			Copy:    stepup.OwnRuleCopy(stepup.PurposeDMExpiration),
		}, in, subject)
}

// authorizeDMExpirationTx locks the conversation and every participant in
// canonical order before it locks the actor's row and applies the group-admin
// rule. This preserves membership stability and the users -> conversation ->
// participants -> message lock order.
//
// A non-participant and a missing conversation deliberately return the same
// 404: distinguishing them would tell a stranger that a conversation exists.
// It also returns is_group and prevKeepsPins, read under the conversation lock.
func (h *Handler) authorizeDMExpirationTx(
	ctx context.Context,
	c *gin.Context,
	tx *sql.Tx,
	conversationID uuid.UUID,
	userID string,
) (isGroupConversation bool, prevKeepsPins bool, ok bool) {
	var isGroup bool
	if err := tx.QueryRowContext(ctx,
		`SELECT is_group, (expiration_window_seconds IS NOT NULL AND NOT expiration_include_pinned) FROM dm_conversations WHERE id = $1 FOR NO KEY UPDATE`, conversationID,
	).Scan(&isGroup, &prevKeepsPins); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": errMsgConversationNotFound})
			return false, false, false
		}
		h.log.Error("Failed to lock DM expiration scope", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateConversation})
		return false, false, false
	}
	if err := dmvisibility.LockParticipantsForWrite(ctx, tx, conversationID); err != nil {
		h.log.Error("Failed to lock DM expiration participant visibility", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateConversation})
		return false, false, false
	}
	var role string
	if err := tx.QueryRowContext(ctx,
		`SELECT role FROM dm_participants WHERE conversation_id = $1 AND user_id = $2 FOR UPDATE`, conversationID, userID,
	).Scan(&role); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": errMsgConversationNotFound})
			return false, false, false
		}
		h.log.Error("Failed to lock DM expiration participant", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateConversation})
		return false, false, false
	}
	if isGroup && role != "admin" {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotAdmin})
		return false, false, false
	}
	return isGroup, prevKeepsPins, true
}

// stageDMExpirationEvent writes the durable system row on the SAME transaction
// as the policy update — see insertDMExpirationEvent's doc comment for the
// transactional-correctness argument. The second return is "keep going", not
// "wrote a row".
func (h *Handler) stageDMExpirationEvent(
	ctx context.Context,
	c *gin.Context,
	tx *sql.Tx,
	conversationID uuid.UUID,
	userID string,
	request expiration.Request,
	transition expiration.Transition,
) (expiration.StagedEvent, []uuid.UUID, bool) {
	payload, ok := expiration.EventFor(request, transition, userID)
	if !ok {
		return expiration.StagedEvent{}, nil, true
	}
	messageID, respawned, err := insertDMExpirationEvent(ctx, tx, conversationID, userID, payload)
	if err != nil {
		if reservationquota.IsExhausted(err) {
			h.log.Warn("Message ID issuance quota exhausted during DM expiration update", "error", err)
			c.JSON(http.StatusInsufficientStorage, gin.H{
				"error": reservationquota.Message, "code": reservationquota.Code,
			})
			return expiration.StagedEvent{}, nil, false
		}
		h.log.Error("Failed to insert DM expiration_event row", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateConversation})
		return expiration.StagedEvent{}, nil, false
	}
	return expiration.StagedEvent{MessageID: messageID, Payload: payload, Present: true}, respawned, true
}

// respondDMExpirationBackfill runs the post-commit resume batch and writes the
// response. It deliberately uses the REQUEST context, not the mutation context:
// that 3-second budget bounds the write transaction, and the batch runs after
// the commit.
func (h *Handler) respondDMExpirationBackfill(
	ctx context.Context,
	c *gin.Context,
	service *expiration.Service,
	conversationID string,
	policy expiration.Policy,
) {
	resumed, resumeErr := service.ResumeConversation(ctx, conversationID, policy.Revision)
	resumed, status := expiration.NormalizeResume(policy, resumed, resumeErr)
	if status == http.StatusServiceUnavailable && !errors.Is(resumeErr, expiration.ErrBackfillPending) {
		h.log.Error("Failed to resume DM expiration backfill", "error", resumeErr)
	}
	c.JSON(status, resumed)
}

func (h *Handler) writeExpirationStartError(c *gin.Context, err error) {
	status := expiration.StartErrorStatus(err)
	if status == http.StatusInternalServerError {
		h.log.Error("Failed to start DM expiration policy", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateConversation})
		return
	}
	message := err.Error()
	if status == http.StatusNotFound {
		message = errMsgConversationNotFound
	}
	c.JSON(status, gin.H{"error": message})
}

// SetPinnedExpirer wires the terminal that deletes a conversation's
// already-due pinned messages when its policy stops keeping pins (#3459 §8).
// The router's requirePinnedExpiryWired refuses to boot without it.
func (h *Handler) SetPinnedExpirer(e *expiration.ContextExpirer) { h.pinnedExpirer = e }

// HasPinnedExpiryRunner reports whether SetPinnedExpirer was called with a
// non-nil expirer.
func (h *Handler) HasPinnedExpiryRunner() bool { return h != nil && h.pinnedExpirer != nil }

// responseDeadline is when the work after a policy commit must stop so the
// response can still be written: start plus expiration.ResponseBudget, or the
// budget a test set on the handler.
func (h *Handler) responseDeadline(start time.Time) time.Time {
	budget := h.responseBudget
	if budget <= 0 {
		budget = expiration.ResponseBudget
	}
	return start.Add(budget)
}
