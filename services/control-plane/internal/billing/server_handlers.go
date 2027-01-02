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
	serverBillingErrActiveSub      = "active_subscription_exists"
	serverBillingErrNoSubscription = "no_server_subscription"
	serverBillingErrPayerOnly      = "payer_only"
	serverBillingErrInvalidServer  = "invalid_server_id"

	serverBillingMsgActiveSub = "Server already has an active subscription"
	serverBillingMsgPayerOnly = "Only the subscription payer can open the billing portal"
)

func parseServerBillingIDs(c *gin.Context) (serverUUID, userUUID uuid.UUID, ok bool) {
	serverUUID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, serverBillingErrInvalidServer)
		return uuid.Nil, uuid.Nil, false
	}
	userUUID, err = uuid.Parse(c.GetString("user_id"))
	if err != nil {
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return uuid.Nil, uuid.Nil, false
	}
	return serverUUID, userUUID, true
}

func writeServerActiveSubConflict(c *gin.Context) {
	c.JSON(http.StatusConflict, gin.H{
		"error": serverBillingMsgActiveSub,
		"code":  serverBillingErrActiveSub,
	})
}

func writePayerOnlyForbidden(c *gin.Context) {
	c.JSON(http.StatusForbidden, gin.H{
		"error": serverBillingMsgPayerOnly,
		"code":  serverBillingErrPayerOnly,
	})
}

func canSetupFromMeta(meta serverBillingMeta, userID string) bool {
	if meta.ownerID == userID {
		return true
	}
	return meta.isMember && rbac.CanManageServerSubscriptionSetup(false, meta.allowRoleSubscriptionMgmt, meta.effectivePerms)
}

var errServerBillingForbidden = errors.New("billing: server billing forbidden")

func (s *Service) canSetupServerBillingTx(ctx context.Context, tx *sql.Tx, serverUUID, userUUID uuid.UUID, ownerID string) (bool, error) {
	if ownerID == userUUID.String() {
		return true, nil
	}
	var allowRole bool
	var isMember bool
	if err := tx.QueryRowContext(ctx, `
		SELECT s.allow_role_subscription_management,
		       EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id = $2)
		FROM servers s
		WHERE s.id = $1
	`, serverUUID.String(), userUUID.String()).Scan(&allowRole, &isMember); err != nil {
		return false, err
	}
	if !isMember || !allowRole || s.RBAC == nil {
		return false, nil
	}
	perms, err := s.RBAC.ResolveServerPermissionsTx(ctx, tx, serverUUID.String(), userUUID.String())
	if err != nil {
		return false, err
	}
	return rbac.CanManageServerSubscriptionSetup(false, allowRole, perms), nil
}

func (s *Service) canCancelServerBillingTx(ctx context.Context, tx *sql.Tx, serverUUID, userUUID uuid.UUID, ownerID string) (bool, error) {
	if ownerID == userUUID.String() {
		return true, nil
	}
	var isPayer bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM server_subscriptions
			WHERE server_id = $1
			  AND source = 'stripe'
			  AND payer_user_id = $2
			  AND status IN ('active', 'trialing', 'past_due')
		)
	`, serverUUID.String(), userUUID.String()).Scan(&isPayer); err != nil {
		return false, err
	}
	return isPayer, nil
}

// requireServerBillingTx turns one of the checks above into the authorization
// step of enforceServerBillingMFA, judged against the owner the gate has locked.
func requireServerBillingTx(
	ctx context.Context, serverUUID, userUUID uuid.UUID,
	can func(ctx context.Context, tx *sql.Tx, serverUUID, userUUID uuid.UUID, ownerID string) (bool, error),
) func(tx *sql.Tx, g mfaenforce.Gate) error {
	return func(tx *sql.Tx, g mfaenforce.Gate) error {
		allowed, err := can(ctx, tx, serverUUID, userUUID, g.OwnerID)
		if err != nil {
			return err
		}
		if !allowed {
			return errServerBillingForbidden
		}
		return nil
	}
}

type serverBillingMeta struct {
	ownerID                   string
	allowRoleSubscriptionMgmt bool
	allowAfterburner          bool
	isMember                  bool
	effectivePerms            rbac.Permission
	hasLiveSubscription       bool
	checkoutSlotReserved      bool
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
		       s.allow_afterburner,
		       EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id = $2)
		FROM servers s
		WHERE s.id = $1
	`, serverID, userID).Scan(&meta.ownerID, &meta.allowRoleSubscriptionMgmt, &meta.allowAfterburner, &meta.isMember)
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
			(source IN ('stripe', 'afterburner') AND current_period_end > NOW() - INTERVAL '6 hours')
			OR (source = 'bundle_slot' AND (current_period_end IS NULL OR current_period_end > NOW() - INTERVAL '6 hours'))
			OR (source = 'code' AND (current_period_end IS NULL OR current_period_end > NOW()))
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
		// A member's bundle boost yields to a paid subscription (upsertServerSubTx
		// displaces it when the payment lands). The owner's or caller's own does
		// not, so neither pays twice for one server by accident.
		meta.checkoutSlotReserved = meta.subSource != "bundle_slot" ||
			meta.subPayerID.String == meta.ownerID || meta.subPayerID.String == userID
	} else if !errors.Is(err, sql.ErrNoRows) {
		return meta, fmt.Errorf("load live server subscription: %w", err)
	}
	return meta, nil
}

func (s *Service) enforceServerBillingMFA(
	c *gin.Context,
	serverUUID, userUUID uuid.UUID,
	purpose stepup.Purpose,
	mfaCode string,
	authorizeTx func(tx *sql.Tx, g mfaenforce.Gate) error,
) bool {
	ctx := c.Request.Context()
	budget := stepup.DangerousActionBudget(s.Redis)
	charged, e := stepup.ChargeAttempt(ctx, budget, userUUID.String(), mfaCode)
	if e != nil {
		mfaenforce.WriteError(c, s.Log, e, nil)
		return false
	}

	var outcome mfaenforce.Outcome
	err := mfaenforce.WithGateTx(ctx, s.DB, mfaenforce.GateSpec{
		ServerID:   serverUUID.String(),
		ActorID:    userUUID.String(),
		UserLock:   stepup.LockForShare,
		ServerLock: mfaenforce.ServerForShare,
		TokenEpoch: middleware.TokenCredentialEpoch(c),
	}, func(tx *sql.Tx, g mfaenforce.Gate) error {
		if authorizeTx != nil {
			if authErr := authorizeTx(tx, g); authErr != nil {
				return authErr
			}
		}
		var reqErr *stepup.Error
		outcome, reqErr = mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
			Verifier: s.MFAVerifier,
			ActorID:  userUUID.String(),
			Purpose:  purpose,
			Code:     mfaCode,
			Grace:    stepup.GraceRead{},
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
		s.writeServerBillingMFAError(c, err)
		return false
	}
	mfaenforce.Settle(ctx, s.Log, outcome, budget, stepup.GraceStore{}, stepup.GraceRead{}, userUUID.String())
	return true
}

// writeServerBillingMFAError answers a failed billing step-up gate: an authorization
// refusal or missing server is 403, a gate error keeps its own status, anything else is 500.
func (s *Service) writeServerBillingMFAError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, errAfterburnerDisabled):
		abortWebhook(c, http.StatusForbidden, afterburnerErrDisabled)
	case errors.Is(err, errServerBillingForbidden) || errors.Is(err, mfaenforce.ErrServerNotFound):
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
	case mfaenforce.IsGateError(err):
		mfaenforce.WriteError(c, s.Log, err, func(c *gin.Context) {
			abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		})
	default:
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
	}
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
	serverUUID, userUUID, ok := parseServerBillingIDs(c)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	meta, err := s.loadServerBillingMeta(ctx, serverUUID.String(), userUUID.String())
	if errors.Is(err, sql.ErrNoRows) {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}
	if err != nil {
		s.Log.Error("billing: load server billing status failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return
	}

	isOwner := meta.ownerID == userUUID.String()
	isPayer := meta.hasLiveSubscription && meta.subPayerID.Valid && meta.subPayerID.String == userUUID.String()
	canSetup := rbac.CanManageServerSubscriptionSetup(isOwner, meta.allowRoleSubscriptionMgmt, meta.effectivePerms)
	if !isOwner && !isPayer && (!meta.isMember || !canSetup) {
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
		"allow_afterburner":                  meta.allowAfterburner,
		"can_setup_subscription":             canSetup && !meta.checkoutSlotReserved,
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
	serverUUID, userUUID, ok := parseServerBillingIDs(c)
	if !ok {
		return
	}
	req, ok := bindStrictJSON(c, checkoutMaxBody, func(r serverCheckoutRequest) bool {
		_, known := findServerOffer(r.Plan, r.Interval)
		return known && len(r.MFACode) <= 256
	})
	if !ok {
		return
	}
	if !s.purchaseAllowed(userUUID) {
		abortWebhook(c, http.StatusServiceUnavailable, checkoutErrPurchase)
		return
	}

	ctx := c.Request.Context()
	meta, ok := s.loadServerMetaOrAbort(c, serverUUID.String(), userUUID.String(), "billing: server checkout meta load failed")
	if !ok {
		return
	}
	if !canSetupFromMeta(meta, userUUID.String()) {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}
	if meta.checkoutSlotReserved {
		writeServerActiveSubConflict(c)
		return
	}
	if !s.enforceServerBillingMFA(c, serverUUID, userUUID, stepup.PurposeServerBillingCheckout, req.MFACode,
		requireServerBillingTx(ctx, serverUUID, userUUID, s.canSetupServerBillingTx)) {
		return
	}

	price, ok := s.resolveCheckoutPriceAndCoupon(c, req.Plan, req.Interval)
	if !ok {
		return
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

	session, ok := s.runLockedServerCheckout(c, serverUUID, userUUID, cus, price, req.Plan)
	if !ok {
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"url":        session.URL,
		"expires_at": time.Unix(session.ExpiresAt, 0).UTC().Format(time.RFC3339),
	})
}

func (s *Service) loadServerMetaOrAbort(c *gin.Context, serverID, userID, errMsg string) (serverBillingMeta, bool) {
	meta, err := s.loadServerBillingMeta(c.Request.Context(), serverID, userID)
	if errors.Is(err, sql.ErrNoRows) {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return serverBillingMeta{}, false
	}
	if err != nil {
		s.Log.Error(errMsg, logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return serverBillingMeta{}, false
	}
	return meta, true
}

func (s *Service) resolveCheckoutPriceAndCoupon(c *gin.Context, plan, interval string) (*stripe.Price, bool) {
	ctx := c.Request.Context()
	price, err := s.resolveServerPrice(ctx, plan, interval)
	if err != nil {
		s.logCatalogFailure(err)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return nil, false
	}
	if s.foundersActive() {
		if err := s.verifyFoundersCoupon(ctx); err != nil {
			s.logCatalogFailure(err)
			abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
			return nil, false
		}
	}
	return price, true
}

func (s *Service) checkLiveServerSubOrRecoverCustomer(ctx context.Context, userUUID, serverUUID uuid.UUID, cus string) (bool, string, error) {
	liveInStripe, err := s.customerHasLiveServerSubscription(ctx, cus, serverUUID.String())
	if err == nil || !isCustomerMissing(err) {
		return liveInStripe, cus, err
	}
	if cErr := s.confirmCustomerDeleted(ctx, cus); cErr != nil {
		return false, cus, fmt.Errorf("billing: server checkout: customer %s missing: %w", cus, cErr)
	}
	fresh, rErr := s.replaceStaleCustomer(ctx, userUUID, cus)
	if rErr != nil {
		return false, cus, rErr
	}
	liveInStripe, err = s.customerHasLiveServerSubscription(ctx, fresh, serverUUID.String())
	return liveInStripe, fresh, err
}

func (s *Service) runLockedServerCheckout(c *gin.Context, serverUUID, userUUID uuid.UUID, cus string, price *stripe.Price, plan string) (*stripe.CheckoutSession, bool) {
	ctx := c.Request.Context()
	lockKey := checkoutLockPrefix + "srv:" + serverUUID.String()
	conn, err := s.lockSubscription(ctx, lockKey)
	if err != nil {
		s.logCheckoutFailure(err, cus)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return nil, false
	}
	defer s.unlockSubscription(ctx, conn, lockKey)

	// Re-verify authorization and live server subscription under the server checkout lock.
	recheck, ok := s.loadServerMetaOrAbort(c, serverUUID.String(), userUUID.String(), "billing: server checkout recheck failed")
	if !ok {
		return nil, false
	}
	if !canSetupFromMeta(recheck, userUUID.String()) {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return nil, false
	}
	if recheck.checkoutSlotReserved {
		writeServerActiveSubConflict(c)
		return nil, false
	}

	// Stripe is the authority: a completed server Checkout whose webhook has not
	// landed yet is not in server_subscriptions.
	liveInStripe, currentCus, err := s.checkLiveServerSubOrRecoverCustomer(ctx, userUUID, serverUUID, cus)
	if err != nil {
		s.logCheckoutFailure(err, currentCus)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return nil, false
	}
	if liveInStripe {
		writeServerActiveSubConflict(c)
		return nil, false
	}
	if !s.invoiceSettled(c, currentCus) {
		return nil, false
	}

	trialEligible := plan == PlanMach1 && !recheck.hasAnyStripeHistory
	session, err := s.openServerSession(ctx, serverUUID, userUUID, currentCus, price, plan, trialEligible)
	if err != nil {
		s.logCheckoutFailure(err, currentCus)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return nil, false
	}
	return session, true
}

func (s *Service) customerHasLiveServerSubscription(ctx context.Context, cus, serverID string) (bool, error) {
	params := &stripe.SubscriptionListParams{Customer: stripe.String(cus)}
	for sub, err := range s.Stripe.V1Subscriptions.List(ctx, params).All(ctx) {
		if err != nil {
			return false, withStage("list_subscriptions", fmt.Errorf("billing: server checkout: list subscriptions: %w", err))
		}
		if isAfterburnerSubscription(sub) || sub.Metadata[metadataKeyServerID] != serverID {
			continue
		}
		if sub.Status != stripe.SubscriptionStatusIncompleteExpired && sub.Status != stripe.SubscriptionStatusCanceled {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) expireOpenServerSessions(ctx context.Context, cus, serverID string) error {
	params := &stripe.CheckoutSessionListParams{
		Customer: stripe.String(cus),
		Status:   stripe.String(string(stripe.CheckoutSessionStatusOpen)),
	}
	for sess, err := range s.Stripe.V1CheckoutSessions.List(ctx, params).All(ctx) {
		if err != nil {
			return withStage("list_checkout_sessions", fmt.Errorf("billing: server checkout: list open sessions: %w", err))
		}
		if sess.Metadata[metadataKeyKind] == kindAfterburner || sess.Metadata[metadataKeyServerID] != serverID {
			continue
		}
		if _, err := s.Stripe.V1CheckoutSessions.Expire(ctx, sess.ID, nil); err != nil {
			return withStage("expire_checkout_session", fmt.Errorf("billing: server checkout: expire open session %s: %w", sess.ID, err))
		}
	}
	return nil
}

func (s *Service) openServerSession(ctx context.Context, serverID, userID uuid.UUID, cus string, price *stripe.Price, plan string, trialEligible bool) (*stripe.CheckoutSession, error) {
	session, err := s.createServerSession(ctx, serverID, userID, cus, price, plan, trialEligible)
	if err == nil || !isCustomerMissing(err) {
		return session, err
	}
	if err := s.confirmCustomerDeleted(ctx, cus); err != nil {
		return nil, fmt.Errorf("billing: server checkout: customer %s missing: %w", cus, err)
	}
	fresh, err := s.replaceStaleCustomer(ctx, userID, cus)
	if err != nil {
		return nil, err
	}
	return s.createServerSession(ctx, serverID, userID, fresh, price, plan, trialEligible)
}

func (s *Service) createServerSession(ctx context.Context, serverID, userID uuid.UUID, cus string, price *stripe.Price, plan string, trialEligible bool) (*stripe.CheckoutSession, error) {
	if err := s.expireOpenServerSessions(ctx, cus, serverID.String()); err != nil {
		return nil, err
	}
	session, err := s.Stripe.V1CheckoutSessions.Create(ctx, s.serverSessionParams(serverID, userID, cus, price, plan, trialEligible))
	if err != nil {
		return nil, withStage("create_checkout_session", fmt.Errorf("billing: server checkout: create session: %w", err))
	}
	if !s.mappingHeld(ctx, userID, cus) {
		s.expireUnheldSession(ctx, session.ID, cus)
		return nil, withStage(stageEnsureCustomer, errMappingChanged)
	}
	return session, nil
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
		Metadata:                  map[string]string{metadataKeyServerID: serverID.String()},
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
	if s.foundersActive() {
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
	serverUUID, userUUID, ok := parseServerBillingIDs(c)
	if !ok {
		return
	}
	cusID, ok := s.verifyServerPortalCustomer(c, serverUUID, userUUID)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	cfgID, err := s.portalConfigID(ctx)
	if err != nil {
		s.logPortalConfigFailure(err)
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	params := &stripe.BillingPortalSessionCreateParams{
		Customer:      stripe.String(cusID),
		Configuration: stripe.String(cfgID),
		ReturnURL:     stripe.String(ReturnURLPortal),
	}
	session, err := s.Stripe.V1BillingPortalSessions.Create(ctx, params)
	if err != nil {
		s.Log.Error("billing: server portal session create failed",
			logKeyCustomerID, cusID, logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": session.URL})
}

func (s *Service) verifyServerPortalCustomer(c *gin.Context, serverUUID, userUUID uuid.UUID) (string, bool) {
	ctx := c.Request.Context()
	meta, err := s.loadServerBillingMeta(ctx, serverUUID.String(), userUUID.String())
	if errors.Is(err, sql.ErrNoRows) {
		writePayerOnlyForbidden(c)
		return "", false
	}
	if err != nil {
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return "", false
	}
	if !meta.hasLiveSubscription || meta.subSource != "stripe" || !meta.subCustomerID.Valid {
		if canSetupFromMeta(meta, userUUID.String()) {
			abortWebhook(c, http.StatusNotFound, serverBillingErrNoSubscription)
			return "", false
		}
		writePayerOnlyForbidden(c)
		return "", false
	}
	if !meta.subPayerID.Valid || meta.subPayerID.String != userUUID.String() {
		writePayerOnlyForbidden(c)
		return "", false
	}

	var ownedCus string
	cusErr := s.DB.QueryRowContext(ctx, `SELECT stripe_customer_id FROM stripe_customers WHERE user_id = $1`, userUUID.String()).Scan(&ownedCus)
	if errors.Is(cusErr, sql.ErrNoRows) || (cusErr == nil && ownedCus != meta.subCustomerID.String) {
		abortWebhook(c, http.StatusNotFound, portalErrNoAccount)
		return "", false
	}
	if cusErr != nil {
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return "", false
	}
	return meta.subCustomerID.String, true
}

// ServerCancelSubscription is POST /api/v1/servers/:id/billing/cancel.
// Allowed for the subscription payer OR the server owner (sets cancel_at_period_end).
func (s *Service) ServerCancelSubscription(c *gin.Context) {
	serverUUID, userUUID, ok := parseServerBillingIDs(c)
	if !ok {
		return
	}
	stepUp, stepUpErr := stepup.ReadOptionalStepUp(c)
	if stepUpErr != nil {
		stepUpErr.Write(c)
		return
	}

	ctx := c.Request.Context()
	meta, ok := s.loadServerMetaOrAbort(c, serverUUID.String(), userUUID.String(), "billing: load server cancel meta failed")
	if !ok {
		return
	}
	isOwner := meta.ownerID == userUUID.String()
	isPayer := meta.subPayerID.Valid && meta.subPayerID.String == userUUID.String()
	if !isOwner && !isPayer {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}
	if !meta.hasLiveSubscription || meta.subSource != "stripe" || !meta.subStripeID.Valid {
		abortWebhook(c, http.StatusNotFound, serverBillingErrNoSubscription)
		return
	}
	if !s.enforceServerBillingMFA(c, serverUUID, userUUID, stepup.PurposeServerBillingCancel, stepUp.MFACode,
		requireServerBillingTx(ctx, serverUUID, userUUID, s.canCancelServerBillingTx)) {
		return
	}

	if !meta.subCancelAtPeriodEnd && !s.cancelServerSubAtStripe(c, &meta) {
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"server_id":    serverUUID.String(),
		"subscription": buildServerSubscriptionDTO(meta, userUUID.String()),
	})
}

func (s *Service) cancelServerSubAtStripe(c *gin.Context, meta *serverBillingMeta) bool {
	ctx := c.Request.Context()
	conn, lockErr := s.lockSubscription(ctx, meta.subStripeID.String)
	if lockErr != nil {
		s.Log.Error("billing: lock server subscription for cancel failed",
			logKeySubID, meta.subStripeID.String, logKeyErrorClass, errorClass(lockErr))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return false
	}
	defer s.unlockSubscription(ctx, conn, meta.subStripeID.String)

	params := &stripe.SubscriptionUpdateParams{
		CancelAtPeriodEnd: stripe.Bool(true),
	}
	if _, err := s.Stripe.V1Subscriptions.Update(ctx, meta.subStripeID.String, params); err != nil {
		s.Log.Error("billing: cancel server subscription at Stripe failed",
			logKeySubID, meta.subStripeID.String, logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return false
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE server_subscriptions SET cancel_at_period_end = TRUE, updated_at = NOW() WHERE stripe_subscription_id = $1`,
		meta.subStripeID.String,
	); err != nil {
		s.Log.Error("billing: mark server subscription cancel_at_period_end failed",
			logKeySubID, meta.subStripeID.String, logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return false
	}
	meta.subCancelAtPeriodEnd = true
	return true
}
