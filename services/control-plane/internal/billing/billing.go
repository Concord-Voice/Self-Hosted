// Package billing holds Concord's Stripe integration (epic #2033).
//
// It began as the catalog side only (PR-1): the identifiers that Stripe
// objects and later billing code key on, a client constructor, and Bootstrap,
// which the operator tool cmd/stripe-bootstrap runs. It now also holds the
// Service, the subscription classifier and, as this PR lands them, Reconcile,
// the webhook, the Portal session and the background workers. All of it stays
// dormant until Stripe keys are configured: with no keys the control plane
// registers no billing route and starts no billing worker. Design:
// [internal]specs/2026-10-15-2033-stripe-billing-design.md §6, §7.
package billing

// Catalog identifiers. They are constants, not config (spec §11): the same
// values exist in Stripe test mode and live mode.
const (
	// CouponFoundersID is the founders coupon's fixed Stripe ID in both modes.
	CouponFoundersID = "founders-50"
	// PortalMetadataKey and PortalMetadataVersion mark the one Customer
	// Portal configuration this code owns. Configurations without the pair
	// belong to someone else and are never changed.
	PortalMetadataKey     = "concord_portal"
	PortalMetadataVersion = "v1"
	// PlanMetadataKey is the price metadata key that entitlement reads. A
	// price's lookup_key only selects what to sell (spec §6, F11).
	PlanMetadataKey = "concord_plan"
	// ProductMetadataKey identifies a catalog product. Its value is the plan.
	ProductMetadataKey = "concord_product"
	// PlanSupersonic, PlanWing, and the bundled Hypersonic / Wing+Mach SKUs are
	// the user-axis plans.
	PlanSupersonic      = "supersonic"
	PlanWing            = "wing"
	ProductHypersonic   = "hypersonic"
	PlanHypersonicMach1 = "hypersonic_mach1"
	PlanHypersonicMach2 = "hypersonic_mach2"
	PlanHypersonicMach3 = "hypersonic_mach3"
	PlanWingMach1       = "wing_mach1"
	PlanWingMach2       = "wing_mach2"
	PlanWingMach3       = "wing_mach3"
	// PlanMach1, PlanMach2, and PlanMach3 are the three server-boost plans.
	PlanMach1 = "mach1"
	PlanMach2 = "mach2"
	PlanMach3 = "mach3"
	// metadataKeyServerID stamps server-boost subscription metadata with the
	// target server UUID.
	metadataKeyServerID = "concord_server_id"
)

// Price lookup keys (spec §6). Checkout resolves the price to sell by these.
const (
	LookupKeySupersonicMonthly      = "supersonic_monthly"
	LookupKeySupersonicYearly       = "supersonic_yearly"
	LookupKeyWingMonthly            = "wing_monthly"
	LookupKeyWingYearly             = "wing_yearly"
	LookupKeyHypersonicMach1Monthly = "hypersonic_mach1_monthly"
	LookupKeyHypersonicMach1Yearly  = "hypersonic_mach1_yearly"
	LookupKeyHypersonicMach2Monthly = "hypersonic_mach2_monthly"
	LookupKeyHypersonicMach2Yearly  = "hypersonic_mach2_yearly"
	LookupKeyHypersonicMach3Monthly = "hypersonic_mach3_monthly"
	LookupKeyHypersonicMach3Yearly  = "hypersonic_mach3_yearly"
	LookupKeyWingMach1Monthly       = "wing_mach1_monthly"
	LookupKeyWingMach1Yearly        = "wing_mach1_yearly"
	LookupKeyWingMach2Monthly       = "wing_mach2_monthly"
	LookupKeyWingMach2Yearly        = "wing_mach2_yearly"
	LookupKeyWingMach3Monthly       = "wing_mach3_monthly"
	LookupKeyWingMach3Yearly        = "wing_mach3_yearly"
	LookupKeyMach1Monthly           = "mach1_monthly"
	LookupKeyMach1Yearly            = "mach1_yearly"
	LookupKeyMach2Monthly           = "mach2_monthly"
	LookupKeyMach2Yearly            = "mach2_yearly"
	LookupKeyMach3Monthly           = "mach3_monthly"
	LookupKeyMach3Yearly            = "mach3_yearly"
)

func isWingPlan(plan string) bool {
	switch plan {
	case PlanWing, PlanWingMach1, PlanWingMach2, PlanWingMach3:
		return true
	default:
		return false
	}
}

func isUserPlan(plan string) bool {
	switch plan {
	case PlanSupersonic,
		PlanWing, PlanWingMach1, PlanWingMach2, PlanWingMach3,
		PlanHypersonicMach1, PlanHypersonicMach2, PlanHypersonicMach3:
		return true
	default:
		return false
	}
}

func includedMachTier(plan string) string {
	switch plan {
	case PlanHypersonicMach1, PlanWingMach1:
		return PlanMach1
	case PlanHypersonicMach2, PlanWingMach2:
		return PlanMach2
	case PlanHypersonicMach3, PlanWingMach3:
		return PlanMach3
	default:
		return ""
	}
}

func planSeatCapacity(plan string) int {
	if isWingPlan(plan) {
		return 1
	}
	return 0
}

// ReturnURLPortal is where Stripe sends a customer leaving the Customer Portal.
// Like the Checkout return URLs it is a constant, never a request value, so a
// client cannot steer the redirect (spec §11).
const ReturnURLPortal = "https://concordvoice.com/billing/return?result=portal"
