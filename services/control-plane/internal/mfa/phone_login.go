package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
)

type phoneChallengeSendRequest struct {
	ChallengeToken string `json:"mfa_challenge_token" binding:"required"`
	Route          string `json:"route" binding:"required"`
}

// PhoneChallengeSend starts a Verify operation bound to the signed MFA
// continuation. Neither operation identity nor provider identifiers are client
// inputs, so an approval cannot be transferred to another ceremony.
func (h *Handler) PhoneChallengeSend(c *gin.Context) {
	var req phoneChallengeSendRequest
	if !bindPhoneJSON(c, &req, false) {
		return
	}
	if req.ChallengeToken == "" || req.Route == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	claims, purpose, _ := h.parseChallengeToken(req.ChallengeToken)
	if claims == nil || (purpose != PurposeLogin && purpose != PurposeRecoveryChallenge) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired MFA challenge token"})
		return
	}
	if purpose == PurposeLogin && !validLoginCompletionKind(claims.CompletionKind) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidMFAChallenge})
		return
	}
	if h.phone == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAVerificationUnavailable})
		return
	}
	used, err := h.redis.Exists(c.Request.Context(), fmt.Sprintf(redisKeyMFAChallengeUsed, claims.ID)).Result()
	if err != nil {
		h.verifyDependencyFailed(c, claims.UserID, fmt.Errorf("check phone MFA challenge use: %w", err))
		return
	}
	if used != 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgMFAChallengeAlreadyUsed})
		return
	}
	if purpose == PurposeLogin && !h.allowDelivery(c, claims, claims.EmailPhoneHardened, true) {
		return
	}
	operation, err := h.phone.StartChallenge(c.Request.Context(), PhoneChallengeStart{
		UserID:          claims.UserID,
		ChallengeJTI:    claims.ID,
		CredentialEpoch: claims.CredentialEpoch,
		Purpose:         phonePurpose(purpose),
		Route:           config.PhoneMFARoute(strings.TrimSpace(req.Route)),
	})
	if err != nil {
		h.writePhoneChallengeStartError(c, err)
		return
	}
	writePhoneChallengeReceipt(c, claims, operation)
}

func writePhoneChallengeReceipt(c *gin.Context, claims *ChallengeClaims, operation PhoneOperation) {
	expiresAt := operation.ExpiresAt
	if claims.ExpiresAt != nil && claims.ExpiresAt.Before(expiresAt) {
		expiresAt = claims.ExpiresAt.Time
	}
	resendExhausted := operation.ResendExhausted || !operation.RetryAfter.Before(expiresAt)
	retryAfter := operation.RetryAfter
	if resendExhausted {
		retryAfter = expiresAt
	}
	c.JSON(http.StatusAccepted, gin.H{
		"sent":             true,
		"retry_after":      retryAfter.UTC(),
		"expires_at":       expiresAt.UTC(),
		"resend_exhausted": resendExhausted,
	})
}

func phonePurpose(purpose ChallengePurpose) PhoneOperationPurpose {
	if purpose == PurposeRecoveryChallenge {
		return PhonePurposeRecovery
	}
	return PhonePurposeLogin
}

func validLoginCompletionKind(kind CompletionKind) bool {
	return kind == "" || kind == CompletionKindLogin || kind == CompletionKindSSOLink
}

func (h *Handler) writePhoneChallengeStartError(c *gin.Context, err error) {
	if writePhoneRejection(c, err) {
		return
	}
	switch {
	case errors.Is(err, ErrPhoneMFACooldown):
		setPhoneRetryAfter(c, err)
		c.JSON(http.StatusTooManyRequests, gin.H{"error": errMsgMFAVerificationUnavailable})
	case errors.Is(err, ErrPhoneMFAConflict):
		c.JSON(http.StatusConflict, gin.H{"error": errMsgMFAVerificationUnavailable})
	case errors.Is(err, ErrPhoneMFAInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAVerificationUnavailable})
	}
}

func (h *Handler) verifyPhoneChallenge(ctx context.Context, c *gin.Context, req verifyRequest, state verifyChallengeState) {
	claims := state.claims
	if req.Code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgCodeRequired})
		return
	}
	if h.phone == nil || (state.purpose != PurposeLogin && state.purpose != PurposeRecoveryChallenge) {
		h.refuseWrongCode(ctx, c, req.Method, claims.UserID, state.lockoutKey, state.attempt)
		return
	}
	if state.purpose == PurposeLogin && !h.allowDelivery(c, claims, claims.EmailPhoneHardened, true) {
		return
	}
	proof, err := h.phone.CheckChallenge(ctx, PhoneChallengeCheck{
		UserID:          claims.UserID,
		ChallengeJTI:    claims.ID,
		CredentialEpoch: claims.CredentialEpoch,
		Purpose:         phonePurpose(state.purpose),
		Code:            strings.TrimSpace(req.Code),
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrPhoneMFAUnavailable), errors.Is(err, ErrPhoneMFAUncertain):
			h.verifyDependencyFailed(c, claims.UserID, err)
		case errors.Is(err, ErrPhoneMFACooldown):
			setPhoneRetryAfter(c, err)
			c.JSON(http.StatusTooManyRequests, gin.H{"error": errMsgTooManyAttempts})
		default:
			h.refuseWrongCode(ctx, c, req.Method, claims.UserID, state.lockoutKey, state.attempt)
		}
		return
	}
	if state.purpose == PurposeRecoveryChallenge {
		h.completeVerifiedRecoveryPhone(ctx, c, claims, proof, req.IncludeRemainingMethods)
		return
	}
	h.completeVerifiedPhoneLogin(ctx, c, claims, proof, state.rememberMe)
}

func (h *Handler) completeVerifiedPhoneLogin(ctx context.Context, c *gin.Context, claims *ChallengeClaims, proof PhoneProof, rememberMe bool) {
	claimed, err := h.redis.SetNX(ctx, fmt.Sprintf(redisKeyMFAChallengeUsed, claims.ID), "1", challengeTTL).Result()
	if err != nil {
		h.verifyDependencyFailed(c, claims.UserID, err)
		return
	}
	if !claimed {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgMFAChallengeAlreadyUsed})
		return
	}
	h.delBestEffort(ctx, "Failed to clear MFA verification attempt counter", claims.UserID, fmt.Sprintf(redisKeyMFAVerifyAttempts, claims.UserID))
	if h.loginCompleter == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAVerificationUnavailable})
		return
	}
	completer, ok := h.loginCompleter.(ProofLoginCompleter)
	if !ok {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAVerificationUnavailable})
		return
	}
	validator := auth.LoginProofValidator(func(txCtx context.Context, tx *sql.Tx) error {
		if err := h.validateDelivery(txCtx, tx, claims, claims.EmailPhoneHardened, true); err != nil {
			return err
		}
		eligible, err := h.phone.FactorEligibleTx(txCtx, tx, claims.UserID)
		if err != nil {
			return phoneProofValidationError(err)
		}
		if !eligible {
			return auth.ErrMFAProofInvalid
		}
		return phoneProofValidationError(h.phone.ValidateProofTx(txCtx, tx, proof))
	})
	var completed bool
	switch claims.CompletionKind {
	case "", CompletionKindLogin:
		primaryAuthMethod, err := normalizePrimaryAuthMethod(claims.PrimaryAuthMethod)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidMFAChallenge})
			return
		}
		completed = completer.CompleteLoginWithProof(c, claims.UserID, rememberMe, claims.CredentialEpoch, primaryAuthMethod, validator)
	case CompletionKindSSOLink:
		completed = completer.CompleteSSOLinkWithProof(c, claims.UserID, claims.ID, claims.CredentialEpoch, "sms", validator)
	default:
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidMFAChallenge})
		return
	}
	if completed {
		method := "sms"
		if claims.EmailPhoneHardened {
			method = "email_phone"
		}
		h.rememberLoginMethod(ctx, claims, method)
		h.emitHTTPEvent(c, mfaChallengeVerifiedEvent("sms"))
	}
}

func (h *Handler) completeVerifiedRecoveryPhone(ctx context.Context, c *gin.Context, claims *ChallengeClaims, proof PhoneProof, includeRemaining bool) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.verifyDependencyFailed(c, claims.UserID, fmt.Errorf("begin phone recovery proof: %w", err))
		return
	}
	defer func() { _ = tx.Rollback() }()
	if err := h.phone.RecordRecoveryPhoneProofTx(ctx, tx, proof); err != nil {
		h.verifyDependencyFailed(c, claims.UserID, err)
		return
	}
	ready, outstanding, err := h.phone.recoveryProofProgressTx(ctx, tx, claims.UserID, claims.ID, claims.CredentialEpoch)
	if err != nil {
		h.verifyDependencyFailed(c, claims.UserID, err)
		return
	}
	if err := tx.Commit(); err != nil {
		h.verifyDependencyFailed(c, claims.UserID, fmt.Errorf("commit phone recovery proof: %w", err))
		return
	}
	if !ready {
		h.writePartialRecovery(ctx, c, claims, includeRemaining, outstanding)
		return
	}
	h.finishCompoundRecovery(c, claims, "sms")
}

func phoneProofValidationError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrPhoneMFAUnavailable) || errors.Is(err, ErrPhoneMFAUncertain) {
		return fmt.Errorf("%w: %w", auth.ErrMFAProofUnavailable, err)
	}
	if errors.Is(err, ErrPhoneMFAInvalid) {
		return fmt.Errorf("%w: %w", auth.ErrMFAProofInvalid, err)
	}
	return fmt.Errorf("%w: %w", auth.ErrMFAProofUnavailable, err)
}
