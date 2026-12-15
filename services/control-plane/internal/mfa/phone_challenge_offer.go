package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
)

// PhoneChallengeOffer projects only a server mask and currently consented routes.
// The caller has already selected sms for this challenge. Sending independently
// rechecks the selected route under the operation lock.
func (h *Handler) PhoneChallengeOffer(ctx context.Context, userID, jti string, recovery bool) (*auth.PhoneMFAOffer, error) {
	p := h.phone
	if !p.PhoneAvailable() || jti == "" {
		return nil, nil
	}
	// Read the ciphertext and grants in one snapshot. A replacement must never
	// pair the new number with consent for its predecessor.
	var factorID string
	var destinationDigest string
	var ciphertext, nonce []byte
	var version int
	var grants []string
	err := p.db.QueryRowContext(ctx, `SELECT f.factor_id::text, f.destination_digest, f.phone_ciphertext,
  f.phone_nonce, f.encryption_key_version, ARRAY(
   SELECT DISTINCT c.route FROM phone_mfa_consent_events c
   WHERE c.factor_id=f.factor_id AND c.user_id=f.user_id
    AND c.action='grant' AND c.retained_until IS NULL AND c.consent_version=f.consent_version)
  FROM user_mfa_phone_factors f JOIN users u ON u.id=f.user_id
  WHERE f.user_id=$1 AND f.enabled AND f.consent_version=$2
   AND EXISTS (SELECT 1 FROM phone_mfa_deployment_state s
    JOIN phone_mfa_provider_generations g ON g.generation_id=s.generation_id
    WHERE s.singleton AND g.generation_id=$3::uuid AND g.provider_service_sid=$4 AND g.state='active')
   AND ((NOT $5::boolean AND NOT ('sms'=ANY(COALESCE(u.recovery_only_methods,'{}'))))
    OR ($5 AND EXISTS (SELECT 1 FROM mfa_recovery_phone_proofs e
     WHERE e.user_id=f.user_id AND e.recovery_jti=$6 AND e.factor_id=f.factor_id
      AND e.factor_revision=f.factor_revision AND e.email_proved_at IS NOT NULL
      AND e.credential_epoch=COALESCE(u.credential_epoch,'') AND e.expires_at>clock_timestamp()
      AND e.consumed_at IS NULL AND e.phone_proved_at IS NULL)))`,
		userID, p.phone.ConsentVersion, p.generationID, p.phone.ServiceSID, recovery, jti).
		Scan(&factorID, &destinationDigest, &ciphertext, &nonce, &version, pq.Array(&grants))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read phone challenge offer: %w", err)
	}

	var routes []string
	purpose := PhonePurposeLogin
	if recovery {
		purpose = PhonePurposeRecovery
	}
	for _, route := range p.phone.Routes {
		name := string(route)
		if slices.Contains(grants, name) && !slices.Contains(routes, name) &&
			p.allowsPhoneOffer(ctx, userID, purpose, destinationDigest, route) {
			routes = append(routes, name)
		}
	}
	if len(routes) == 0 {
		return nil, nil
	}
	phone, err := p.keyring.openPhone(userID, factorID, false, ciphertext, nonce, version)
	if err != nil {
		return nil, fmt.Errorf("read phone challenge mask: %w", err)
	}
	mask := phoneMaskE164(phone)
	if mask == "" {
		return nil, ErrPhoneMFAUnavailable
	}
	return &auth.PhoneMFAOffer{MaskedDestination: mask, Routes: routes}, nil
}

// writePartialRecovery runs after the proof transaction commits. Older clients
// require the exact three-field response. The original signed challenge remains
// the only continuation in either case.
func (h *Handler) writePartialRecovery(ctx context.Context, c *gin.Context, claims *ChallengeClaims, includeRemaining bool, outstanding []string) {
	body := gin.H{"verified": true, "purpose": string(PurposeRecoveryChallenge), "mfa_required": true}
	if includeRemaining {
		methods, err := h.remainingRecoveryMethods(ctx, claims, outstanding)
		if err != nil {
			h.verifyDependencyFailed(c, claims.UserID, err)
			return
		}
		body["methods"] = methods
		if containsStr(methods, "sms") {
			offer, err := h.PhoneChallengeOffer(ctx, claims.UserID, claims.ID, true)
			if err == nil && offer == nil {
				err = auth.ErrRecoveryPolicyUnavailable
			}
			if err != nil {
				h.verifyDependencyFailed(c, claims.UserID, err)
				return
			}
			body["phone_mfa"] = offer
		}
	}
	c.JSON(http.StatusOK, body)
}

// Filter the unproved group from the locked record against current policy.
// A WebAuthn assertion also needs the options issued for this very challenge.
func (h *Handler) remainingRecoveryMethods(ctx context.Context, claims *ChallengeClaims, outstanding []string) ([]string, error) {
	current, epoch, err := h.readRecoveryPolicy(ctx, claims.UserID)
	if err != nil {
		return nil, err
	}
	if !sameRecoveryEpoch(epoch, claims.CredentialEpoch) {
		return nil, auth.ErrRecoveryProofInvalid
	}
	var methods []string
	for _, method := range outstanding {
		if !containsStr(current, method) {
			continue
		}
		if method == "webauthn" {
			exists, err := h.redis.Exists(ctx, fmt.Sprintf("mfa_webauthn_session:%s", claims.ID)).Result()
			if err != nil {
				return nil, fmt.Errorf("read recovery WebAuthn availability: %w", err)
			}
			if exists == 0 {
				continue
			}
		}
		methods = append(methods, method)
	}
	if len(methods) == 0 {
		return nil, auth.ErrRecoveryPolicyUnavailable
	}
	return methods, nil
}
