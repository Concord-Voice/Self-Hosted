package billing

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stripe/stripe-go/v87"
)

// Server-boost catalog (Mach 1–3). Founders-50 and the 30-day free trial apply
// exclusively to Mach 1; Mach 2 and Mach 3 always carry standard pricing only.
var serverCatalogPrices = []catalogPrice{
	{lookupKey: LookupKeyMach1Monthly, plan: PlanMach1, unitAmount: 499, interval: stripe.PriceRecurringIntervalMonth},
	{lookupKey: LookupKeyMach1Yearly, plan: PlanMach1, unitAmount: 5489, interval: stripe.PriceRecurringIntervalYear},
	{lookupKey: LookupKeyMach2Monthly, plan: PlanMach2, unitAmount: 1499, interval: stripe.PriceRecurringIntervalMonth},
	{lookupKey: LookupKeyMach2Yearly, plan: PlanMach2, unitAmount: 16489, interval: stripe.PriceRecurringIntervalYear},
	{lookupKey: LookupKeyMach3Monthly, plan: PlanMach3, unitAmount: 3499, interval: stripe.PriceRecurringIntervalMonth},
	{lookupKey: LookupKeyMach3Yearly, plan: PlanMach3, unitAmount: 38489, interval: stripe.PriceRecurringIntervalYear},
}

func isServerPlan(plan string) bool {
	switch plan {
	case PlanMach1, PlanMach2, PlanMach3:
		return true
	default:
		return false
	}
}

func findServerOffer(plan, interval string) (catalogPrice, bool) {
	for _, o := range serverCatalogPrices {
		if o.plan == plan && string(o.interval) == interval {
			return o, true
		}
	}
	return catalogPrice{}, false
}

func (s *Service) resolveServerPrice(ctx context.Context, plan, interval string) (*stripe.Price, error) {
	o, ok := findServerOffer(plan, interval)
	if !ok {
		return nil, errUnknownPlan
	}
	found, err := s.listActivePrices(ctx, []string{o.lookupKey})
	if err != nil {
		return nil, err
	}
	p := found[o.lookupKey]
	if err := verifyPrice(o, p); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Service) serverCatalog(ctx context.Context) ([]sellablePrice, error) {
	if prices, ok := s.serverCatalogCache.get(s.now()); ok {
		return prices, nil
	}
	keys := make([]string, 0, len(serverCatalogPrices))
	for _, o := range serverCatalogPrices {
		keys = append(keys, o.lookupKey)
	}
	found, err := s.listActivePrices(ctx, keys)
	if err != nil {
		return nil, err
	}
	prices := make([]sellablePrice, 0, len(serverCatalogPrices))
	for _, o := range serverCatalogPrices {
		p := found[o.lookupKey]
		if err := verifyPrice(o, p); err != nil {
			return nil, err
		}
		prices = append(prices, sellablePrice{plan: o.plan, interval: string(o.interval), currency: string(p.Currency), unitAmount: p.UnitAmount})
	}
	if s.foundersActive() {
		if err := s.verifyFoundersCoupon(ctx); err != nil {
			return nil, err
		}
	}
	s.serverCatalogCache.set(prices, s.now().Add(catalogCacheTTL))
	return prices, nil
}

type serverPlanEntry struct {
	Plan               string `json:"plan"`
	Interval           string `json:"interval"`
	Currency           string `json:"currency"`
	UnitAmount         int64  `json:"unit_amount"`
	FoundersUnitAmount *int64 `json:"founders_unit_amount,omitempty"`
	TrialDays          int    `json:"trial_days"`
}

type serverPlansResponse struct {
	PurchaseAvailable bool              `json:"purchase_available"`
	Founders          foundersState     `json:"founders"`
	Plans             []serverPlanEntry `json:"plans"`
}

// ServerPlans is the Gin handler for GET /api/v1/billing/server-plans.
func (s *Service) ServerPlans(c *gin.Context) {
	userID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		s.Log.Error("billing: server-plans request has no usable authenticated user id")
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return
	}
	prices, err := s.serverCatalog(c.Request.Context())
	if err != nil {
		s.logCatalogFailure(err)
		abortWebhook(c, http.StatusServiceUnavailable, plansErrCatalog)
		return
	}
	resp := serverPlansResponse{
		PurchaseAvailable: s.purchaseAllowed(userID),
		Plans:             make([]serverPlanEntry, 0, len(prices)),
	}
	founders := s.foundersActive()
	if founders {
		ends := s.Billing.FoundersPricingEndsAt.UTC().Format(time.RFC3339)
		resp.Founders = foundersState{Active: true, EndsAt: &ends}
	}
	for _, p := range prices {
		entry := serverPlanEntry{
			Plan:       p.plan,
			Interval:   p.interval,
			Currency:   p.currency,
			UnitAmount: p.unitAmount,
		}
		if p.plan == PlanMach1 {
			entry.TrialDays = checkoutTrialDays
			if founders {
				amount := foundersUnitAmount(p.unitAmount)
				entry.FoundersUnitAmount = &amount
			}
		}
		resp.Plans = append(resp.Plans, entry)
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, resp)
}
