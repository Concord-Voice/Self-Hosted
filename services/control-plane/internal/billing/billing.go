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
	ProductSquadron4    = "squadron4"
	PlanSquadron4Mach1  = "squadron4_mach1"
	PlanSquadron4Mach2  = "squadron4_mach2"
	PlanSquadron4Mach3  = "squadron4_mach3"
	ProductSquadron8    = "squadron8"
	PlanSquadron8Mach1  = "squadron8_mach1"
	PlanSquadron8Mach2  = "squadron8_mach2"
	PlanSquadron8Mach3  = "squadron8_mach3"
	ProductSquadron12   = "squadron12"
	PlanSquadron12Mach1 = "squadron12_mach1"
	PlanSquadron12Mach2 = "squadron12_mach2"
	PlanSquadron12Mach3 = "squadron12_mach3"
	// PlanMach1, PlanMach2, and PlanMach3 are the three server-boost plans.
	PlanMach1               = "mach1"
	PlanMach2               = "mach2"
	PlanMach3               = "mach3"
	ProductAfterburnerMach2 = "afterburner_mach2"
	ProductAfterburnerMach3 = "afterburner_mach3"
	// metadataKeyServerID stamps server-boost subscription metadata with the
	// target server UUID.
	metadataKeyServerID            = "concord_server_id"
	metadataKeyKind                = "concord_kind"
	kindAfterburner                = "afterburner"
	metadataKeyAfterburnerPoolID   = "concord_afterburner_pool_id"
	metadataKeyAfterburnerPledgeID = "concord_afterburner_pledge_id"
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
	LookupKeySquadron4Mach1Monthly  = "squadron4_mach1_monthly"
	LookupKeySquadron4Mach1Yearly   = "squadron4_mach1_yearly"
	LookupKeySquadron4Mach2Monthly  = "squadron4_mach2_monthly"
	LookupKeySquadron4Mach2Yearly   = "squadron4_mach2_yearly"
	LookupKeySquadron4Mach3Monthly  = "squadron4_mach3_monthly"
	LookupKeySquadron4Mach3Yearly   = "squadron4_mach3_yearly"
	LookupKeySquadron8Mach1Monthly  = "squadron8_mach1_monthly"
	LookupKeySquadron8Mach1Yearly   = "squadron8_mach1_yearly"
	LookupKeySquadron8Mach2Monthly  = "squadron8_mach2_monthly"
	LookupKeySquadron8Mach2Yearly   = "squadron8_mach2_yearly"
	LookupKeySquadron8Mach3Monthly  = "squadron8_mach3_monthly"
	LookupKeySquadron8Mach3Yearly   = "squadron8_mach3_yearly"
	LookupKeySquadron12Mach1Monthly = "squadron12_mach1_monthly"
	LookupKeySquadron12Mach1Yearly  = "squadron12_mach1_yearly"
	LookupKeySquadron12Mach2Monthly = "squadron12_mach2_monthly"
	LookupKeySquadron12Mach2Yearly  = "squadron12_mach2_yearly"
	LookupKeySquadron12Mach3Monthly = "squadron12_mach3_monthly"
	LookupKeySquadron12Mach3Yearly  = "squadron12_mach3_yearly"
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

func isSquadronPlan(plan string) bool {
	switch plan {
	case PlanSquadron4Mach1, PlanSquadron4Mach2, PlanSquadron4Mach3,
		PlanSquadron8Mach1, PlanSquadron8Mach2, PlanSquadron8Mach3,
		PlanSquadron12Mach1, PlanSquadron12Mach2, PlanSquadron12Mach3:
		return true
	default:
		return false
	}
}

func isSeatBearingPlan(plan string) bool {
	return isWingPlan(plan) || isSquadronPlan(plan)
}

func isUserPlan(plan string) bool {
	switch plan {
	case PlanSupersonic,
		PlanWing, PlanWingMach1, PlanWingMach2, PlanWingMach3,
		PlanHypersonicMach1, PlanHypersonicMach2, PlanHypersonicMach3,
		PlanSquadron4Mach1, PlanSquadron4Mach2, PlanSquadron4Mach3,
		PlanSquadron8Mach1, PlanSquadron8Mach2, PlanSquadron8Mach3,
		PlanSquadron12Mach1, PlanSquadron12Mach2, PlanSquadron12Mach3:
		return true
	default:
		return false
	}
}

func includedMachTier(plan string) string {
	switch plan {
	case PlanHypersonicMach1, PlanWingMach1, PlanSquadron4Mach1, PlanSquadron8Mach1, PlanSquadron12Mach1:
		return PlanMach1
	case PlanHypersonicMach2, PlanWingMach2, PlanSquadron4Mach2, PlanSquadron8Mach2, PlanSquadron12Mach2:
		return PlanMach2
	case PlanHypersonicMach3, PlanWingMach3, PlanSquadron4Mach3, PlanSquadron8Mach3, PlanSquadron12Mach3:
		return PlanMach3
	default:
		return ""
	}
}

func planSeatCapacity(plan string) int {
	switch plan {
	case PlanWing, PlanWingMach1, PlanWingMach2, PlanWingMach3:
		return 1
	case PlanSquadron4Mach1, PlanSquadron4Mach2, PlanSquadron4Mach3:
		return 3
	case PlanSquadron8Mach1, PlanSquadron8Mach2, PlanSquadron8Mach3:
		return 7
	case PlanSquadron12Mach1, PlanSquadron12Mach2, PlanSquadron12Mach3:
		return 11
	default:
		return 0
	}
}

// ReturnURLPortal is where Stripe sends a customer leaving the Customer Portal.
// Like the Checkout return URLs it is a constant, never a request value, so a
// client cannot steer the redirect (spec §11).
const ReturnURLPortal = "https://concordvoice.com/billing/return?result=portal"
