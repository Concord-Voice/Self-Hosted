package age

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const (
	// PolicyVersion identifies the static jurisdiction obligation policy table.
	PolicyVersion = "2026-12-28.1"
	// ObligationSchemaVersion identifies the wire schema version matching epic #44.
	ObligationSchemaVersion = "v1"
)

// JurisdictionEntry maps a country or ISO 3166-2 subdivision code to a
// jurisdiction obligation level (0, 1, or 2) and statutory effective date.
type JurisdictionEntry struct {
	Code          string `json:"code"`
	Label         string `json:"label"`
	Level         int    `json:"level"`
	EffectiveDate string `json:"effective_date"`
}

// VPNPolicy instructs clients how to treat a client-detected VPN/proxy signal.
// ForcesLevel2 is always false so iCloud Private Relay and corporate VPN users
// are not automatically blocked at Level 2.
type VPNPolicy struct {
	RequiresNegativeCertification bool   `json:"requires_negative_certification"`
	ForcesLevel2                  bool   `json:"forces_level_2"`
	ConfidenceCap                 string `json:"confidence_cap"`
}

// Level2Policy describes the fail-closed action when a client resolves Level 2.
type Level2Policy struct {
	Action      string `json:"action"`
	VerifierURL string `json:"verifier_url,omitempty"`
}

// JurisdictionPolicy is the static, IP-blind, header-blind policy served by
// GET /api/v1/age/policy.
type JurisdictionPolicy struct {
	PolicyVersion           string              `json:"policy_version"`
	ObligationSchemaVersion string              `json:"obligation_schema_version"`
	AgePolicy               string              `json:"age_policy,omitempty"`
	Jurisdictions           []JurisdictionEntry `json:"jurisdictions"`
	VPNPolicy               VPNPolicy           `json:"vpn_policy"`
	Level2Policy            Level2Policy        `json:"level_2_policy"`
}

// BuildPolicy constructs the static jurisdiction policy matching the v1
// cross-implementation parity fixture. Any empty or invalid level2VerifierURL
// fails closed to action "block" with no verifier_url.
func BuildPolicy(level2VerifierURL string) JurisdictionPolicy {
	level2 := Level2Policy{Action: "block"}
	if cleaned, err := config.ValidateAgeLevel2VerifierURL(level2VerifierURL); err == nil && cleaned != "" {
		level2 = Level2Policy{
			Action:      "redirect",
			VerifierURL: cleaned,
		}
	}

	return JurisdictionPolicy{
		PolicyVersion:           PolicyVersion,
		ObligationSchemaVersion: ObligationSchemaVersion,
		// Sorted lexicographically by code for deterministic cross-impl parity.
		Jurisdictions: []JurisdictionEntry{
			{Code: "AU", Label: "Australia", Level: 2, EffectiveDate: "2025-12-10"},
			{Code: "SG", Label: "Singapore", Level: 2, EffectiveDate: "2026-03-31"},
			{Code: "US-LA", Label: "Louisiana, United States", Level: 1, EffectiveDate: "2026-07-01"},
			{Code: "US-TX", Label: "Texas, United States", Level: 1, EffectiveDate: "2026-01-01"},
			{Code: "US-UT", Label: "Utah, United States", Level: 1, EffectiveDate: "2026-05-06"},
		},
		VPNPolicy: VPNPolicy{
			RequiresNegativeCertification: true,
			ForcesLevel2:                  false,
			ConfidenceCap:                 "medium",
		},
		Level2Policy: level2,
	}
}

// BuildPolicyWithMode constructs the static jurisdiction policy with the
// configured deployment age policy ("enabled" or "disabled").
func BuildPolicyWithMode(level2VerifierURL, agePolicy string) JurisdictionPolicy {
	if agePolicy != config.AgePolicyDisabled {
		agePolicy = config.AgePolicyEnabled
	}
	p := BuildPolicy(level2VerifierURL)
	p.AgePolicy = agePolicy
	return p
}

func marshalPolicyJSONWithMode(level2VerifierURL, agePolicy string) []byte {
	b, err := json.Marshal(BuildPolicyWithMode(level2VerifierURL, agePolicy))
	if err != nil {
		// JurisdictionPolicy contains only primitive strings, ints, bools, and slices.
		panic("age: failed to marshal static jurisdiction policy: " + err.Error())
	}
	return b
}

// GetPolicy handles GET /api/v1/age/policy. It is intentionally IP-blind,
// header-blind, user-blind, and performs zero DB or Redis I/O: every caller
// receives the exact same pre-marshaled policy bytes.
func (h *Handler) GetPolicy(c *gin.Context) {
	c.Header("Cache-Control", "public, max-age=3600")
	c.Data(http.StatusOK, "application/json; charset=utf-8", h.policyJSON)
}
