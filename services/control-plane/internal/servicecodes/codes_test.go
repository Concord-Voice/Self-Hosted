package servicecodes

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

var (
	svcA = uuid.MustParse("11111111-1111-4111-8111-111111111111")
	svcB = uuid.MustParse("22222222-2222-4222-8222-222222222222")
)

func TestFormatAndParseCommunityInvite(t *testing.T) {
	code, err := FormatCommunityInvite(svcA, "AbCdEf23")
	if err != nil {
		t.Fatalf("FormatCommunityInvite failed: %v", err)
	}
	if !strings.HasPrefix(code, "cvci1."+svcA.String()+".") {
		t.Fatalf("unexpected formatted code: %q", code)
	}

	secret, structured, err := ParseCommunityInvite(" "+code+" ", svcA)
	if err != nil || !structured || secret != "AbCdEf23" {
		t.Fatalf("ParseCommunityInvite = (%q, %v, %v), want (AbCdEf23, true, nil)", secret, structured, err)
	}

	// Vanity slug round-trip.
	vanity, err := FormatCommunityInvite(svcA, "my-guild")
	if err != nil {
		t.Fatalf("FormatCommunityInvite vanity failed: %v", err)
	}
	secret, structured, err = ParseCommunityInvite(vanity, svcA)
	if err != nil || !structured || secret != "my-guild" {
		t.Fatalf("ParseCommunityInvite vanity = (%q, %v, %v)", secret, structured, err)
	}

	// Legacy bare code.
	secret, structured, err = ParseCommunityInvite("AbCdEf23", svcA)
	if err != nil || structured || secret != "AbCdEf23" {
		t.Fatalf("legacy ParseCommunityInvite = (%q, %v, %v)", secret, structured, err)
	}
}

func TestFormatAndParseFriendCode(t *testing.T) {
	code, err := FormatFriendCode(svcA, "XyZ23456")
	if err != nil {
		t.Fatalf("FormatFriendCode failed: %v", err)
	}
	secret, structured, err := ParseFriendCode(code, svcA)
	if err != nil || !structured || secret != "XyZ23456" {
		t.Fatalf("ParseFriendCode = (%q, %v, %v)", secret, structured, err)
	}

	// Legacy bare 8-char code.
	secret, structured, err = ParseFriendCode("XyZ23456", svcA)
	if err != nil || structured || secret != "XyZ23456" {
		t.Fatalf("legacy ParseFriendCode = (%q, %v, %v)", secret, structured, err)
	}

	// Vanity slug is never a valid friend code.
	if _, err := FormatFriendCode(svcA, "my-guild"); !errors.Is(err, ErrMalformedCode) {
		t.Fatalf("expected ErrMalformedCode for vanity friend code, got %v", err)
	}
}

func TestKindConfusionAndIssuerMismatch(t *testing.T) {
	ciA, _ := FormatCommunityInvite(svcA, "AbCdEf23")
	ciB, _ := FormatCommunityInvite(svcB, "AbCdEf23")
	fcA, _ := FormatFriendCode(svcA, "AbCdEf23")
	fcB, _ := FormatFriendCode(svcB, "AbCdEf23")
	siA := "cvsi1.m." + svcA.String() + ".aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Community parser rejects service invite and friend code.
	for _, wrong := range []string{siA, fcA} {
		if _, _, err := ParseCommunityInvite(wrong, svcA); !errors.Is(err, ErrKindMismatch) {
			t.Fatalf("ParseCommunityInvite(%q) = %v, want ErrKindMismatch", wrong, err)
		}
	}
	// Friend parser rejects service invite and community invite.
	for _, wrong := range []string{siA, ciA} {
		if _, _, err := ParseFriendCode(wrong, svcA); !errors.Is(err, ErrKindMismatch) {
			t.Fatalf("ParseFriendCode(%q) = %v, want ErrKindMismatch", wrong, err)
		}
	}
	// Issuer mismatch.
	if _, _, err := ParseCommunityInvite(ciB, svcA); !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("expected ErrIssuerMismatch for community invite, got %v", err)
	}
	if _, _, err := ParseFriendCode(fcB, svcA); !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("expected ErrIssuerMismatch for friend code, got %v", err)
	}
	if _, _, err := ParseCommunityInvite(ciA, uuid.Nil); !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("expected ErrIssuerMismatch when expectedServiceID is nil, got %v", err)
	}
}

func TestMalformedAndUnknownPrefixes(t *testing.T) {
	cases := []string{
		"",
		"   ",
		strings.Repeat("a", 129),
		"cvxx1." + svcA.String() + ".AbCdEf23",
		"cvfc1.not-a-uuid.AbCdEf23",
	}
	for _, tc := range cases {
		if _, _, err := ParseCommunityInvite(tc, svcA); !errors.Is(err, ErrMalformedCode) && !errors.Is(err, ErrKindMismatch) {
			t.Fatalf("ParseCommunityInvite(%q) = %v, want ErrMalformedCode", tc, err)
		}
		if _, _, err := ParseFriendCode(tc, svcA); !errors.Is(err, ErrMalformedCode) && !errors.Is(err, ErrKindMismatch) {
			t.Fatalf("ParseFriendCode(%q) = %v, want ErrMalformedCode", tc, err)
		}
	}
	for _, tc := range []string{
		"cvci1.11111111-AAAA-4BBB-8CCC-111111111111.AbCdEf23",
		"cvci1." + uuid.Nil.String() + ".AbCdEf23",
		"cvci1." + svcA.String() + ".AbCdEf23.extra",
	} {
		if _, _, err := ParseCommunityInvite(tc, svcA); !errors.Is(err, ErrMalformedCode) {
			t.Fatalf("ParseCommunityInvite(%q) = %v, want ErrMalformedCode", tc, err)
		}
	}
	for _, tc := range []string{
		"cvfc1.11111111-AAAA-4BBB-8CCC-111111111111.AbCdEf23",
		"cvfc1." + uuid.Nil.String() + ".AbCdEf23",
		"cvfc1." + svcA.String() + ".AbCdEf23.extra",
	} {
		if _, _, err := ParseFriendCode(tc, svcA); !errors.Is(err, ErrMalformedCode) {
			t.Fatalf("ParseFriendCode(%q) = %v, want ErrMalformedCode", tc, err)
		}
	}
}

func TestInspectKind(t *testing.T) {
	if k, ok := InspectKind("cvsi1.m." + svcA.String() + ".abc"); k != KindServiceInvite || !ok {
		t.Fatalf("InspectKind(cvsi1) = (%q, %v)", k, ok)
	}
	if k, ok := InspectKind("cvci1." + svcA.String() + ".AbCdEf23"); k != KindCommunityInvite || !ok {
		t.Fatalf("InspectKind(cvci1) = (%q, %v)", k, ok)
	}
	if k, ok := InspectKind("cvfc1." + svcA.String() + ".AbCdEf23"); k != KindFriendCode || !ok {
		t.Fatalf("InspectKind(cvfc1) = (%q, %v)", k, ok)
	}
	if k, ok := InspectKind("AbCdEf23"); k != "" || ok {
		t.Fatalf("InspectKind(bare) = (%q, %v)", k, ok)
	}
}
