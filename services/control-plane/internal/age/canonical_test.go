package age

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validClaim() Claim {
	return Claim{
		CanonicalVersion: 1, UserID: "11111111-1111-4111-8111-111111111111",
		ValidAge: true, NSFWAuth: false, JurisdictionObligation: 1,
		Nonce:     "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
		Timestamp: 1750000000, KeyVersion: 1, ClientVersion: "0.2.0",
	}
}

func validV2AssuranceClaim() Claim {
	return Claim{
		CanonicalVersion:       CanonicalVersionV2,
		UserID:                 "11111111-1111-4111-8111-111111111111",
		ValidAge:               true,
		NSFWAuth:               true,
		JurisdictionObligation: 1,
		ObligationSources:      []string{"user_declared", "client"},
		Confidence:             ConfidenceMedium,
		ConflictFlag:           false,
		ClaimKind:              ClaimKindAssurance,
		AssuranceProvider:      AssuranceProviderApple,
		AssuredDate:            "2026-12-28T12:00:00Z",
		AssuranceSubHash:       ComputeAssuranceSubHash(AssuranceProviderApple, "apple-sub-123"),
		Nonce:                  "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
		Timestamp:              1750000000,
		KeyVersion:             1,
		ClientVersion:          "0.7.0",
	}
}

func validV2AttestationClaim() Claim {
	return Claim{
		CanonicalVersion:       CanonicalVersionV2,
		UserID:                 "11111111-1111-4111-8111-111111111111",
		ValidAge:               true,
		NSFWAuth:               false,
		JurisdictionObligation: 0,
		ObligationSources:      []string{"user_declared"},
		Confidence:             ConfidenceLow,
		ConflictFlag:           false,
		ClaimKind:              ClaimKindAttestation,
		AttestationDate:        "2026-12-28T12:00:00Z",
		Nonce:                  "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
		Timestamp:              1750000000,
		KeyVersion:             1,
		ClientVersion:          "0.7.0",
	}
}

func TestCanonicalBytes_ExactFormat(t *testing.T) {
	got, err := validClaim().CanonicalBytes()
	require.NoError(t, err)
	want := "age-claim/v1\ncanonical_version=1\nuser_id=11111111-1111-4111-8111-111111111111\n" +
		"valid_age=true\nnsfw_auth=false\njurisdiction_obligation=1\n" +
		"nonce=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n" +
		"timestamp=1750000000\nkey_version=1\nclient_version=0.2.0"
	assert.Equal(t, want, string(got))
}

func TestCanonicalBytesV2_ExactFormatAndSortedSources(t *testing.T) {
	c := validV2AssuranceClaim()
	got, err := c.CanonicalBytes()
	require.NoError(t, err)
	want := "age-claim/v2\ncanonical_version=2\nuser_id=11111111-1111-4111-8111-111111111111\n" +
		"valid_age=true\nnsfw_auth=true\njurisdiction_obligation=1\n" +
		"obligation_sources=client,user_declared\nconfidence=medium\nconflict_flag=false\n" +
		"claim_kind=assurance\nassurance_provider=apple\nassured_date=2026-12-28T12:00:00Z\n" +
		"assurance_sub_hash=" + c.AssuranceSubHash + "\nattestation_date=\n" +
		"nonce=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n" +
		"timestamp=1750000000\nkey_version=1\nclient_version=0.7.0"
	assert.Equal(t, want, string(got))
	assert.NotEqual(t, byte('\n'), got[len(got)-1])
}

func TestCanonicalBytes_NoTrailingNewline(t *testing.T) {
	got, err := validClaim().CanonicalBytes()
	require.NoError(t, err)
	require.NotEmpty(t, got)
	assert.NotEqual(t, byte('\n'), got[len(got)-1])
}

func TestCanonicalBytes_RejectsBadCanonicalVersion(t *testing.T) {
	c := validClaim()
	c.CanonicalVersion = 3
	_, err := c.CanonicalBytes()
	assert.ErrorIs(t, err, ErrBadCanonicalVer)
}

func TestComputeAssuranceSubHash_MatchesDesktop50Vector(t *testing.T) {
	// Pinned domain-separated hash contract shared with Desktop#50 subjectHash.ts:
	// SHA-256("concord-age-assurance-sub/v1:apple:sub-123").
	const want = "2b9df44d6247cd5b958fdf52089a68bc824e6bc03acce3f8b2adb69cdba58b1a" // pragma: allowlist secret -- fake test value
	got := ComputeAssuranceSubHash("apple", "sub-123")
	assert.Equal(t, want, got)
	assert.NotEqual(t, got, ComputeAssuranceSubHash("google", "sub-123"))
}

func TestCheckClaimDates_RejectsFutureDate(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	c := validV2AssuranceClaim()
	c.AssuredDate = "2026-12-28T12:00:00Z"
	assert.NoError(t, CheckClaimDates(now, c))

	c.AssuredDate = "2026-12-28T12:00:31Z"
	assert.ErrorIs(t, CheckClaimDates(now, c), ErrStaleTimestamp)

	att := validV2AttestationClaim()
	att.AttestationDate = "2027-01-01T00:00:00Z"
	assert.ErrorIs(t, CheckClaimDates(now, att), ErrStaleTimestamp)

	assert.NoError(t, CheckClaimDates(now, validClaim()), "v1 claims skip v2 date check")
}

func TestValidate_RejectsBadFields(t *testing.T) {
	cases := map[string]func(*Claim){
		"newline in client_version": func(c *Claim) { c.ClientVersion = "0.2\n0" },
		"equals in client_version":  func(c *Claim) { c.ClientVersion = "0=2" },
		"empty client_version":      func(c *Claim) { c.ClientVersion = "" },
		"oversize client_version":   func(c *Claim) { c.ClientVersion = string(make([]byte, 33)) },
		"obligation out of range":   func(c *Claim) { c.JurisdictionObligation = 3 },
		"negative obligation":       func(c *Claim) { c.JurisdictionObligation = -1 },
		"short nonce":               func(c *Claim) { c.Nonce = "abc" },
		"uppercase nonce":           func(c *Claim) { c.Nonce = "AA112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" },
		"non-hex nonce":             func(c *Claim) { c.Nonce = "zz112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" },
		"bad uuid":                  func(c *Claim) { c.UserID = "not-a-uuid" },
		"uppercase uuid":            func(c *Claim) { c.UserID = "11111111-1111-4111-8111-11111111111A" },
		"nonpositive timestamp":     func(c *Claim) { c.Timestamp = 0 },
		"nonpositive key_version":   func(c *Claim) { c.KeyVersion = 0 },
		"bad canonical_version":     func(c *Claim) { c.CanonicalVersion = 0 },
		"inconsistent flags":        func(c *Claim) { c.ValidAge = false; c.NSFWAuth = true },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := validClaim()
			mut(&c)
			assert.Error(t, c.Validate())
		})
	}
}

func TestValidateV2_RejectsBadFields(t *testing.T) {
	cases := map[string]func(*Claim){
		"unknown source":           func(c *Claim) { c.ObligationSources = []string{"gps"} },
		"duplicate source":         func(c *Claim) { c.ObligationSources = []string{"sso", "sso"} },
		"too many sources":         func(c *Claim) { c.ObligationSources = []string{"a", "b", "c", "d", "e", "f", "g", "h"} },
		"bad confidence":           func(c *Claim) { c.Confidence = "extreme" },
		"bad claim_kind":           func(c *Claim) { c.ClaimKind = "magic" },
		"bad provider":             func(c *Claim) { c.AssuranceProvider = "meta" },
		"bad assured_date format":  func(c *Claim) { c.AssuredDate = "2026-12-28T12:00:00+00:00" },
		"impossible calendar date": func(c *Claim) { c.AssuredDate = "2026-02-30T00:00:00Z" },
		"bad sub_hash":             func(c *Claim) { c.AssuranceSubHash = "not-hex" },
		"attestation_date leaked":  func(c *Claim) { c.AttestationDate = "2026-12-28T12:00:00Z" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := validV2AssuranceClaim()
			mut(&c)
			assert.Error(t, c.Validate())
		})
	}

	attLeak := validV2AttestationClaim()
	attLeak.AssuranceProvider = AssuranceProviderApple
	assert.ErrorIs(t, attLeak.Validate(), ErrBadAttestationFields)

	attBadDate := validV2AttestationClaim()
	attBadDate.AttestationDate = "2026-12-28"
	assert.ErrorIs(t, attBadDate.Validate(), ErrBadAttestationFields)
}

func TestValidate_AcceptsValid(t *testing.T) {
	assert.NoError(t, validClaim().Validate())
	assert.NoError(t, validV2AssuranceClaim().Validate())
	assert.NoError(t, validV2AttestationClaim().Validate())
}
