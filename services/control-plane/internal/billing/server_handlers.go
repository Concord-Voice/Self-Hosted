package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stripe/stripe-go/v87"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

const (
	serverBillingErrForbidden      = "insufficient_permissions"
	serverBillingErrNotMember      = "not_a_member"
	serverBillingErrActiveSub      = "active_subscription_exists"
	serverBillingErrNoSubscription = "no_server_subscription"
	serverBillingErrPayerOnly      = "payer_only"
	serverBillingErrInvalidServer  = "invalid_server_id"
)

type serverBillingMeta struct {
	ownerID                   string
	allowRoleSubscriptionMgmt bool
	isMember                  bool
	effectivePerms            rbac.Permission
	hasLiveSubscription       bool
	hasAnyStripeHistory       bool
	subID                     string
	subTier                   string
	subStatus                 string
	subSource                 string
	subStripeID               sql.NullString
	subCustomerID             sql.NullString
	subPayerID                sql.NullString
	subPeriodStart            sql.NullTime
	subPeriodEnd              sql.NullTime
	subCancelAtPeriodEnd      bool
}

func (s *Service) loadServerBillingMeta(ctx context.Context, serverID, userID string) (serverBillingMeta, error) {
	var meta serverBillingMeta
	err := s.DB.QueryRowContext(ctx, `
		SELECT s.owner_id,
		       s.allow_role_subscription_management,
		       EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id = $2)
		FROM servers s
		WHERE s.id = $1
	`, serverID, userID).Scan(&meta.ownerID, &meta.allowRoleSubscriptionMgmt, &meta.isMember)
	if errors.Is(err, sql.ErrNoRows) {
		return meta, sql.ErrNoRows
	}
	if err != nil {
		return meta, fmt.Errorf("load server billing meta: %w", err)
	}

	if meta.isMember && s.RBAC != nil {
		perms, pErr := s.RBAC.GetEffectivePermissions(ctx, serverID, userID, "")
		if pErr != nil {
			return meta, fmt.Errorf("resolve permissions: %w", pErr)
		}
		meta.effectivePerms = perms
	}

	err = s.DB.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM server_subscriptions
			WHERE server_id = $1 AND source = 'stripe'
		)
	`, serverID).Scan(&meta.hasAnyStripeHistory)
	if err != nil {
		return meta, fmt.Errorf("check server stripe history: %w", err)
	}

	err = s.DB.QueryRowContext(ctx, `
		SELECT id, tier, status, source, stripe_subscription_id, stripe_customer_id,
		       payer_user_id, current_period_start, current_period_end, cancel_at_period_end
		FROM server_subscriptions
		WHERE server_id = $1
		  AND status IN ('active', 'trialing', 'past_due')
		  AND (
			(source = 'stripe' AND current_period_end > NOW() - INTERVAL '6 hours')
			OR (source <> 'stripe' AND (current_period_end IS NULL OR current_period_end > NOW()))
		  )
		ORDER BY CASE tier
			WHEN 'mach3' THEN 3
			WHEN 'mach2' THEN 2
			WHEN 'mach1' THEN 1
			ELSE 0
		END DESC
		LIMIT 1
	`, serverID).Scan(
		&meta.subID, &meta.subTier, &meta.subStatus, &meta.subSource,
		&meta.subStripeID, &meta.subCustomerID, &meta.subPayerID,
		&meta.subPeriodStart, &meta.subPeriodEnd, &meta.subCancelAtPeriodEnd,
	)
	if err == nil {
		meta.hasLiveSubscription = true
	} else if !errors.Is(err, sql.ErrNoRows) {
		return meta, fmt.Errorf("load live server subscription: %w", err)
	}
	return meta, nil
}

func (s *Service) enforceServerBillingMFA(c *gin.Context, serverUUID, userUUID uuid.UUID, mfaCode string) bool {
	if s.MFAVerifier == nil {
		return true
	}
	ctx := c.Request.Context()
	budget := stepup.DangerousActionBudget(s.Redis)
	charged, e := stepup.ChargeAttempt(ctx, budget, userUUID.String(), mfaCode)
	if e != nil {
		mfaenforce.WriteError(c, s.Log, e, nil)
		return false
	}
	store := stepup.NewGraceStore(s.Redis)
	grace := store.Read(ctx, stepup.GraceActorFromContext(c, userUUID),
		stepup.DangerousActionGraceScope(serverUUID, int64(rbac.PermManageServer)))

	var outcome mfaenforce.Outcome
	err := mfaenforce.WithGateTx(ctx, s.DB, mfaenforce.GateSpec{
		ServerID:   serverUUID.String(),
		ActorID:    userUUID.String(),
		UserLock:   stepup.LockForShare,
		ServerLock: mfaenforce.ServerForNoKeyUpdate,
		TokenEpoch: middleware.TokenCredentialEpoch(c),
	}, func(tx *sql.Tx, g mfaenforce.Gate) error {
		var reqErr *stepup.Error
		outcome, reqErr = mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
			Verifier: s.MFAVerifier,
			ActorID:  userUUID.String(),
			Purpose:  stepup.PurposeServerUpdate,
			Code:     mfaCode,
			Grace:    grace,
		}, true)
		if reqErr != nil {
			return reqErr
		}
		return nil
	})
	if err != nil {
		if rErr := stepup.RefundIfBusy(ctx, err, charged); rErr != nil {
			s.Log.Warn("billing: refund busy step-up failed", "error", rErr)
		}
		if mfaenforce.IsGateError(err) {
			mfaenforce.WriteError(c, s.Log, err, func(c *gin.Context) {
				c.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
			})
			return false
		}
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return false
	}
	mfaenforce.Settle(ctx, s.Log, outcome, budget, store, grace, userUUID.String())
	return true
}

type serverSubscriptionDTO struct {
	Tier                 string  `json:"tier"`
	Status               string  `json:"status"`
	Source               string  `json:"source"`
	CurrentPeriodStart   *string `json:"current_period_start,omitempty"`
	CurrentPeriodEnd     *string `json:"current_period_end,omitempty"`
	CancelAtPeriodEnd    bool    `json:"cancel_at_period_end"`
	IsPayer              bool    `json:"is_payer"`
	CanOpenPortal        bool    `json:"can_open_portal"`
	CanCancelAtPeriodEnd bool    `json:"can_cancel_at_period_end"`
}

func buildServerSubscriptionDTO(meta serverBillingMeta, callerID string) *serverSubscriptionDTO {
	if !meta.hasLiveSubscription {
		return nil
	}
	isOwner := meta.ownerID == callerID
	isPayer := meta.subPayerID.Valid && meta.subPayerID.String == callerID
	dto := &serverSubscriptionDTO{
		Tier:                 meta.subTier,
		Status:               meta.subStatus,
		Source:               meta.subSource,
		CancelAtPeriodEnd:    meta.subCancelAtPeriodEnd,
		IsPayer:              isPayer,
		CanOpenPortal:        isPayer && meta.subSource == "stripe",
		CanCancelAtPeriodEnd: (isPayer || isOwner) && meta.subSource == "stripe" && !meta.subCancelAtPeriodEnd,
	}
	if meta.subPeriodStart.Valid {
		v := meta.subPeriodStart.Time.UTC().Format(time.RFC3339)
		dto.CurrentPeriodStart = &v
	}
	if meta.subPeriodEnd.Valid {
		v := meta.subPeriodEnd.Time.UTC().Format(time.RFC3339)
		dto.CurrentPeriodEnd = &v
	}
	return dto
}

// ServerBillingStatus is GET /api/v1/servers/:id/billing/status.
// Returns non-PII server subscription status to authorized server principals.
func (s *Service) ServerBillingStatus(c *gin.Context) {
	serverUUID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, serverBillingErrInvalidServer)
		return
	}
	userUUID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return
	}

	ctx := c.Request.Context()
	meta, err := s.loadServerBillingMeta(ctx, serverUUID.String(), userUUID.String())
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
		return
	}
	if err != nil {
		s.Log.Error("billing: load server billing status failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return
	}
	if !meta.isMember {
		abortWebhook(c, http.StatusForbidden, serverBillingErrNotMember)
		return
	}

	isOwner := meta.ownerID == userUUID.String()
	isPayer := meta.hasLiveSubscription && meta.subPayerID.Valid && meta.subPayerID.String == userUUID.String()
	canSetup := rbac.CanManageServerSubscriptionSetup(isOwner, meta.allowRoleSubscriptionMgmt, meta.effectivePerms)
	if !isOwner && !isPayer && !canSetup {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}

	tier := entitlements.TierGroundspeed
	if meta.hasLiveSubscription {
		tier = meta.subTier
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"server_id":                          serverUUID.String(),
		"tier":                               tier,
		"allow_role_subscription_management": meta.allowRoleSubscriptionMgmt,
		"can_setup_subscription":             canSetup && !meta.hasLiveSubscription,
		"subscription":                       buildServerSubscriptionDTO(meta, userUUID.String()),
	})
}

type serverCheckoutRequest struct {
	Plan     string `json:"plan"`
	Interval string `json:"interval"`
	MFACode  string `json:"mfa_code"`
}

// ServerCheckoutSession is POST /api/v1/servers/:id/billing/checkout-session.
func (s *Service) ServerCheckoutSession(c *gin.Context) {
	serverUUID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, serverBillingErrInvalidServer)
		return
	}
	req, ok := bindStrictJSON(c, checkoutMaxBody, func(r serverCheckoutRequest) bool {
		_, known := findServerOffer(r.Plan, r.Interval)
		return known && len(r.MFACode) <= 256
	})
	if !ok {
		return
	}
	userUUID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return
	}
	if !s.purchaseAllowed(userUUID) {
		abortWebhook(c, http.StatusServiceUnavailable, checkoutErrPurchase)
		return
	}

	ctx := c.Request.Context()
	meta, err := s.loadServerBillingMeta(ctx, serverUUID.String(), userUUID.String())
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
		return
	}
	if err != nil {
		s.Log.Error("billing: server checkout meta load failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return
	}
	if !meta.isMember {
		abortWebhook(c, http.StatusForbidden, serverBillingErrNotMember)
		return
	}

	isOwner := meta.ownerID == userUUID.String()
	if !rbac.CanManageServerSubscriptionSetup(isOwner, meta.allowRoleSubscriptionMgmt, meta.effectivePerms) {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}
	if meta.hasLiveSubscription {
		c.JSON(http.StatusConflict, gin.H{
			"error": "Server already has an active subscription",
			"code":  serverBillingErrActiveSub,
		})
		return
	}
	if !s.enforceServerBillingMFA(c, serverUUID, userUUID, req.MFACode) {
		return
	}

	price, err := s.resolveServerPrice(ctx, req.Plan, req.Interval)
	if err != nil {
		s.logCatalogFailure(err)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	if req.Plan == PlanMach1 && s.foundersActive() {
		if err := s.verifyFoundersCoupon(ctx); err != nil {
			s.logCatalogFailure(err)
			abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
			return
		}
	}

	cus, err := s.ensureCustomer(ctx, userUUID)
	if err != nil {
		s.logCheckoutFailure(err, "")
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	release, ok := acquireCheckoutSlot(ctx)
	if !ok {
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	defer release()

	lockKey := checkoutLockPrefix + "srv:" + serverUUID.String()
	conn, err := s.lockSubscription(ctx, lockKey)
	if err != nil {
		s.logCheckoutFailure(err, cus)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	defer s.unlockSubscription(ctx, conn, lockKey)

	// Re-check live server subscription under the server checkout lock.
	recheck, err := s.loadServerBillingMeta(ctx, serverUUID.String(), userUUID.String())
	if err != nil {
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return
	}
	if recheck.hasLiveSubscription {
		c.JSON(http.StatusConflict, gin.H{
			"error": "Server already has an active subscription",
			"code":  serverBillingErrActiveSub,
		})
		return
	}

	trialEligible := req.Plan == PlanMach1 && !recheck.hasAnyStripeHistory
	params := s.serverSessionParams(serverUUID, userUUID, cus, price, req.Plan, trialEligible)
	session, err := s.Stripe.V1CheckoutSessions.Create(ctx, params)
	if err != nil {
		s.logCheckoutFailure(err, cus)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	if !s.mappingHeld(ctx, userUUID, cus) {
		s.expireUnheldSession(ctx, session.ID, cus)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"url":        session.URL,
		"expires_at": time.Unix(session.ExpiresAt, 0).UTC().Format(time.RFC3339),
	})
}

func (s *Service) serverSessionParams(serverID, userID uuid.UUID, cus string, price *stripe.Price, plan string, trialEligible bool) *stripe.CheckoutSessionCreateParams {
	params := &stripe.CheckoutSessionCreateParams{
		Mode:                      stripe.String(string(stripe.CheckoutSessionModeSubscription)),
		Customer:                  stripe.String(cus),
		ClientReferenceID:         stripe.String(userID.String()),
		LineItems:                 []*stripe.CheckoutSessionCreateLineItemParams{{Price: stripe.String(price.ID), Quantity: stripe.Int64(1)}},
		AllowedPaymentMethodTypes: stripe.StringSlice([]string{"card"}),
		PaymentMethodCollection:   stripe.String("always"),
		AdaptivePricing:           &stripe.CheckoutSessionCreateAdaptivePricingParams{Enabled: stripe.Bool(false)},
		SubscriptionData: &stripe.CheckoutSessionCreateSubscriptionDataParams{
			Metadata: map[string]string{
				metadataKeyServerID: serverID.String(),
				metadataKeyUserID:   userID.String(),
				metadataKeyEnv:      s.Environment,
				PlanMetadataKey:     plan,
			},
		},
		ExpiresAt:  stripe.Int64(s.now().Add(checkoutSessionTTL).Unix()),
		SuccessURL: stripe.String(ReturnURLCheckoutSuccess),
		CancelURL:  stripe.String(ReturnURLCheckoutCancel),
	}
	if trialEligible && plan == PlanMach1 {
		params.SubscriptionData.TrialPeriodDays = stripe.Int64(checkoutTrialDays)
	}
	if plan == PlanMach1 && s.foundersActive() {
		params.Discounts = []*stripe.CheckoutSessionCreateDiscountParams{{Coupon: stripe.String(CouponFoundersID)}}
	}
	if s.Billing.AutomaticTax {
		params.AutomaticTax = &stripe.CheckoutSessionCreateAutomaticTaxParams{Enabled: stripe.Bool(true)}
		params.BillingAddressCollection = stripe.String(string(stripe.CheckoutSessionBillingAddressCollectionRequired))
		params.CustomerUpdate = &stripe.CheckoutSessionCreateCustomerUpdateParams{Address: stripe.String("auto")}
	}
	return params
}

// ServerPortalSession is POST /api/v1/servers/:id/billing/portal-session.
// Restricted strictly to the subscription payer.
func (s *Service) ServerPortalSession(c *gin.Context) {
	serverUUID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, serverBillingErrInvalidServer)
		return
	}
	userUUID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return
	}

	ctx := c.Request.Context()
	meta, err := s.loadServerBillingMeta(ctx, serverUUID.String(), userUUID.String())
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
		return
	}
	if err != nil {
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return
	}
	if !meta.hasLiveSubscription || meta.subSource != "stripe" || !meta.subCustomerID.Valid {
		abortWebhook(c, http.StatusNotFound, serverBillingErrNoSubscription)
		return
	}
	if !meta.subPayerID.Valid || meta.subPayerID.String != userUUID.String() {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "Only the subscription payer can open the billing portal",
			"code":  serverBillingErrPayerOnly,
		})
		return
	}

	cfgID, err := s.portalConfigID(ctx)
	if err != nil {
		s.logPortalConfigFailure(err)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	params := &stripe.BillingPortalSessionCreateParams{
		Customer:      stripe.String(meta.subCustomerID.String),
		Configuration: stripe.String(cfgID),
		ReturnURL:     stripe.String(ReturnURLPortal),
	}
	session, err := s.Stripe.V1BillingPortalSessions.Create(ctx, params)
	if err != nil {
		s.Log.Error("billing: server portal session create failed",
			logKeyCustomerID, meta.subCustomerID.String, logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": session.URL})
}

// ServerCancelSubscription is POST /api/v1/servers/:id/billing/cancel.
// Allowed for the subscription payer OR the server owner (sets cancel_at_period_end).
func (s *Service) ServerCancelSubscription(c *gin.Context) {
	serverUUID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, serverBillingErrInvalidServer)
		return
	}
	userUUID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return
	}
	stepUp, stepUpErr := stepup.ReadOptionalStepUp(c)
	if stepUpErr != nil {
		stepUpErr.Write(c)
		return
	}

	ctx := c.Request.Context()
	meta, err := s.loadServerBillingMeta(ctx, serverUUID.String(), userUUID.String())
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
		return
	}
	if err != nil {
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return
	}
	if !meta.hasLiveSubscription || meta.subSource != "stripe" || !meta.subStripeID.Valid {
		abortWebhook(c, http.StatusNotFound, serverBillingErrNoSubscription)
		return
	}

	isOwner := meta.ownerID == userUUID.String()
	isPayer := meta.subPayerID.Valid && meta.subPayerID.String == userUUID.String()
	if !isOwner && !isPayer {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}
	if !s.enforceServerBillingMFA(c, serverUUID, userUUID, stepUp.MFACode) {
		return
	}

	if !meta.subCancelAtPeriodEnd {
		params := &stripe.SubscriptionUpdateParams{
			CancelAtPeriodEnd: stripe.Bool(true),
		}
		if _, err := s.Stripe.V1Subscriptions.Update(ctx, meta.subStripeID.String, params); err != nil {
			s.Log.Error("billing: cancel server subscription at Stripe failed",
				logKeySubID, meta.subStripeID.String, logKeyErrorClass, errorClass(err))
			abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
			return
		}
		if _, err := s.DB.ExecContext(ctx,
			`UPDATE server_subscriptions SET cancel_at_period_end = TRUE, updated_at = NOW() WHERE id = $1`,
			meta.subID,
		); err != nil {
			s.Log.Error("billing: mark server subscription cancel_at_period_end failed",
				logKeySubID, meta.subStripeID.String, logKeyErrorClass, errorClass(err))
			abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
			return
		}
		meta.subCancelAtPeriodEnd = true
	}

	c.JSON(http.StatusOK, gin.H{
		"server_id":    serverUUID.String(),
		"subscription": buildServerSubscriptionDTO(meta, userUUID.String()),
	})
}
