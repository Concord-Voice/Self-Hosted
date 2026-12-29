package serviceinvites

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestGenerateAndParseCode(t *testing.T) {
	serviceID := uuid.New()
	otherServiceID := uuid.New()

	code, digest, err := GenerateCode(serviceID, KindMember)
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	if len(digest) != 32 {
		t.Fatalf("expected 32-byte digest, got %d", len(digest))
	}
	if !strings.HasPrefix(code, CodePrefix+".m."+serviceID.String()+".") {
		t.Fatalf("unexpected code prefix/format: %q", code)
	}

	parsed, err := ParseCode(code, serviceID)
	if err != nil {
		t.Fatalf("ParseCode failed: %v", err)
	}
	if parsed.Kind != KindMember || parsed.ServiceID != serviceID {
		t.Fatalf("unexpected parsed metadata: %+v", parsed)
	}
	if !VerifyDigest(digest, parsed.Digest) {
		t.Fatal("VerifyDigest returned false for valid code")
	}

	// Wrong service must fail closed.
	if _, err := ParseCode(code, otherServiceID); err != ErrInvalidInvite {
		t.Fatalf("expected ErrInvalidInvite for wrong service, got %v", err)
	}

	// Mutating kind tag changes digest and kind binding.
	mutatedKind := strings.Replace(code, ".m.", ".o.", 1)
	parsedMutated, err := ParseCode(mutatedKind, serviceID)
	if err != nil {
		t.Fatalf("expected syntactically valid mutated kind envelope: %v", err)
	}
	if VerifyDigest(digest, parsedMutated.Digest) {
		t.Fatal("digest must be domain-separated by invite kind")
	}

	// Empty fails with ErrInviteRequired.
	if _, err := ParseCode("   ", serviceID); err != ErrInviteRequired {
		t.Fatalf("expected ErrInviteRequired for blank input, got %v", err)
	}

	// Community/random strings fail closed.
	for _, bad := range []string{
		"discord-like-code",
		"cvsi1.x." + serviceID.String() + "." + base64.RawURLEncoding.EncodeToString(make([]byte, SecretBytes)),
		"cvsi1.m." + strings.ToUpper(serviceID.String()) + "." + base64.RawURLEncoding.EncodeToString(make([]byte, SecretBytes)),
		"cvsi1.m." + serviceID.String() + ".too-short",
	} {
		if _, err := ParseCode(bad, serviceID); err != ErrInvalidInvite {
			t.Fatalf("expected ErrInvalidInvite for %q, got %v", bad, err)
		}
	}

	// Padded base64url must be rejected (canonical unpadded encoding required).
	if _, err := ParseCode(code+"=", serviceID); err != ErrInvalidInvite {
		t.Fatalf("expected padded base64url rejection, got %v", err)
	}
}

func TestGenerateCodeHintAndOwnerDigest(t *testing.T) {
	h1, err := GenerateCodeHint()
	if err != nil || len(h1) != hintLength {
		t.Fatalf("unexpected hint: %q err=%v", h1, err)
	}
	h2, err := GenerateCodeHint()
	if err != nil || len(h2) != hintLength {
		t.Fatalf("unexpected hint: %q err=%v", h2, err)
	}
	if h1 == h2 {
		t.Fatalf("expected random independent hints, got collision %q", h1)
	}
	d1 := OwnerDigest("local-pending-v1", "abc")
	d2 := OwnerDigest("sso-ceremony-v1", "abc")
	if bytes.Equal(d1, d2) {
		t.Fatal("OwnerDigest must be namespace-separated")
	}
}

func TestOwnerBootstrapRefusedOutsideCLI(t *testing.T) {
	svc := NewService(nil, uuid.New())
	for _, via := range []IssuedVia{ViaAdminUser, ViaServiceRole} {
		if _, err := svc.Issue(t.Context(), IssueRequest{
			Kind:  KindOwnerBootstrap,
			TTL:   DefaultTTL,
			Actor: Actor{Via: via},
		}); err != ErrForbidden {
			t.Fatalf("expected ErrForbidden for via=%s, got %v", via, err)
		}
	}
}

func TestCode_RemainingEdgeBranches(t *testing.T) {
	serviceID := uuid.New()
	if _, _, err := GenerateCode(uuid.Nil, KindMember); err == nil {
		t.Fatal("expected error for nil serviceID")
	}
	if _, _, err := GenerateCode(serviceID, InviteKind("bogus")); err == nil {
		t.Fatal("expected error for unknown kind")
	}
	if _, err := ParseCode(strings.Repeat("a", 512), serviceID); err != ErrInvalidInvite {
		t.Fatalf("expected ErrInvalidInvite for oversized code, got %v", err)
	}
	validSecret := base64.RawURLEncoding.EncodeToString(make([]byte, SecretBytes))
	for _, bad := range []string{
		"badprefix.m." + serviceID.String() + "." + validSecret,
		CodePrefix + ".m.not-a-uuid." + validSecret,
		CodePrefix + ".m." + serviceID.String() + "." + strings.Repeat("!", 32),
		CodePrefix + ".m." + serviceID.String() + ".short",
		CodePrefix + ".o." + serviceID.String() + ".a.b",
	} {
		if _, err := ParseCode(bad, serviceID); err != ErrInvalidInvite {
			t.Fatalf("expected ErrInvalidInvite for %q, got %v", bad, err)
		}
	}
	if _, err := ParseCode("cvsi1.o."+serviceID.String()+"."+validSecret, serviceID); err != nil {
		t.Fatalf("expected valid owner_bootstrap code, got %v", err)
	}
	if VerifyDigest([]byte{1, 2}, []byte{1, 2, 3}) {
		t.Fatal("expected VerifyDigest false on mismatched length")
	}
	svc := NewService(nil, serviceID)
	if _, err := svc.ValidateEnvelope(""); err != ErrInviteRequired {
		t.Fatalf("expected ErrInviteRequired from ValidateEnvelope, got %v", err)
	}
	if _, err := svc.Reserve(t.Context(), ReserveInput{Code: ""}); err != ErrInviteRequired {
		t.Fatalf("expected ErrInviteRequired from Reserve, got %v", err)
	}
	if _, err := svc.ReserveTx(t.Context(), nil, ReserveInput{Code: ""}); err != ErrInviteRequired {
		t.Fatalf("expected ErrInviteRequired from ReserveTx, got %v", err)
	}
}
