package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const (
	// ErrCodeSSODisabledSelfHosted is returned when unauthenticated SSO
	// recovery re-auth is attempted on a self-hosted instance.
	ErrCodeSSODisabledSelfHosted = "sso_disabled_self_hosted"
	errCodeInvalidProvider       = "invalid_provider"
	errCodePKCEMismatch          = "pkce_mismatch"
	errCodeInvalidNonce          = "invalid_nonce"
	errCodeInvalidIDToken        = "invalid_id_token"
	errCodeOAuthEmailUnverified  = "oauth_email_unverified"
	errCodeReauthNotFresh        = "reauth_not_fresh"
	errCodeSSOIdentityMismatch   = "sso_identity_mismatch"
)

var (
	// ErrSSODisabledSelfHosted indicates SSO recovery re-auth is disabled on self-hosted instances.
	ErrSSODisabledSelfHosted = errors.New(ErrCodeSSODisabledSelfHosted)
	// ErrRecoverySSOProviderMismatch indicates the provider is unsupported or does not match the expected provider.
	ErrRecoverySSOProviderMismatch = errors.New(errCodeInvalidProvider)
	// ErrRecoverySSOPKCEFailed indicates the PKCE S256 challenge/verifier binding failed.
	ErrRecoverySSOPKCEFailed = errors.New(errCodePKCEMismatch)
	// ErrRecoverySSONonceMismatch indicates the nonce was missing or did not match.
	ErrRecoverySSONonceMismatch = errors.New(errCodeInvalidNonce)
	// ErrRecoverySSOInvalidToken indicates OIDC ID token verification failed.
	ErrRecoverySSOInvalidToken = errors.New(errCodeInvalidIDToken)
	// ErrRecoverySSOEmailUnverified indicates the provider did not assert a verified email.
	ErrRecoverySSOEmailUnverified = errors.New(errCodeOAuthEmailUnverified)
	// ErrRecoverySSONotFresh indicates the ID token iat was missing, too old (>5m), or too far in the future.
	ErrRecoverySSONotFresh = errors.New(errCodeReauthNotFresh)
	// ErrRecoverySSOIdentityMismatch indicates the verified (provider, sub) did not match any snapshot identity tuple.
	ErrRecoverySSOIdentityMismatch = errors.New(errCodeSSOIdentityMismatch)
)

// RecoverySSOIdentityTuple represents an immutable (id, provider, provider_user_id)
// entry decoded from account_recovery_snapshots.sso_identities_snapshot.
type RecoverySSOIdentityTuple struct {
	ID             string
	Provider       string
	ProviderUserID string
}

// RecoverySSOReauthInput holds the inputs for unauthenticated fresh OIDC
// verification during Step 1 containment or Step 3 crucible for password-disabled
// SaaS SSO accounts. There is intentionally NO trust_sso_security bypass field.
type RecoverySSOReauthInput struct {
	InstanceType       string
	ProviderName       string
	ExpectedProvider   string
	Provider           Provider
	IDToken            string
	Nonce              string
	ExpectedNonce      string
	CodeChallenge      string
	CodeVerifier       string
	SnapshotIdentities []RecoverySSOIdentityTuple
}

// VerifiedRecoverySSO carries the snapshot tuple matched by fresh OIDC re-auth.
type VerifiedRecoverySSO struct {
	IdentityID     string
	Provider       string
	ProviderUserID string
}

// RecoverySSOErrorCode maps a verifier error to its stable wire error_code.
func RecoverySSOErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrSSODisabledSelfHosted):
		return ErrCodeSSODisabledSelfHosted
	case errors.Is(err, ErrRecoverySSOProviderMismatch):
		return errCodeInvalidProvider
	case errors.Is(err, ErrRecoverySSOPKCEFailed):
		return errCodePKCEMismatch
	case errors.Is(err, ErrRecoverySSONonceMismatch):
		return errCodeInvalidNonce
	case errors.Is(err, ErrRecoverySSOEmailUnverified):
		return errCodeOAuthEmailUnverified
	case errors.Is(err, ErrRecoverySSONotFresh):
		return errCodeReauthNotFresh
	case errors.Is(err, ErrRecoverySSOIdentityMismatch):
		return errCodeSSOIdentityMismatch
	default:
		return errCodeInvalidIDToken
	}
}

// VerifyRecoverySSOReauth performs unauthenticated fresh OIDC re-authentication
// against pre-change snapshot SSO identity tuples.
//
// It enforces:
//  1. Self-hosted guard (sso_disabled_self_hosted)
//  2. Provider match (apple|google only)
//  3. Nonce match and PKCE S256 challenge/verifier match
//  4. ID token signature/issuer/audience/nonce verification via the provider
//  5. Verified email claim and fresh iat (<= 5m, <= 1m future skew) with zero
//     trust_sso_security bypass
//  6. Exact constant-time (provider, sub) match against SnapshotIdentities
//     (never auto-links by email)
func VerifyRecoverySSOReauth(ctx context.Context, in RecoverySSOReauthInput) (VerifiedRecoverySSO, error) {
	if config.IsSelfHostedInstance(in.InstanceType) {
		return VerifiedRecoverySSO{}, ErrSSODisabledSelfHosted
	}

	providerName := strings.TrimSpace(strings.ToLower(in.ProviderName))
	expectedProvider := strings.TrimSpace(strings.ToLower(in.ExpectedProvider))
	if !isSupportedRecoverySSOProvider(providerName) || providerName != expectedProvider || in.Provider == nil {
		return VerifiedRecoverySSO{}, ErrRecoverySSOProviderMismatch
	}
	if !verifyRecoveryNonce(in.Nonce, in.ExpectedNonce) {
		return VerifiedRecoverySSO{}, ErrRecoverySSONonceMismatch
	}
	if !verifyPKCES256(in.CodeChallenge, in.CodeVerifier) {
		return VerifiedRecoverySSO{}, ErrRecoverySSOPKCEFailed
	}

	claims, known, err := validateReauthIDToken(ctx, in.Provider, in.IDToken, in.ExpectedNonce)
	switch {
	case !known:
		return VerifiedRecoverySSO{}, ErrRecoverySSOProviderMismatch
	case err != nil:
		return VerifiedRecoverySSO{}, ErrRecoverySSOInvalidToken
	case !claims.emailVerified:
		return VerifiedRecoverySSO{}, ErrRecoverySSOEmailUnverified
	case claims.issuedAt == nil || !isFreshIssuedAt(&claims.issuedAt.Time, claims.now):
		return VerifiedRecoverySSO{}, ErrRecoverySSONotFresh
	}

	return matchSnapshotSSOIdentity(providerName, claims.subject, in.SnapshotIdentities)
}

func isSupportedRecoverySSOProvider(providerName string) bool {
	return providerName == "apple" || providerName == "google"
}

func verifyRecoveryNonce(actual, expected string) bool {
	if actual == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1
}

func verifyPKCES256(challenge, verifier string) bool {
	if !codeChallengePattern.MatchString(challenge) || len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func matchSnapshotSSOIdentity(providerName, subject string, snapshot []RecoverySSOIdentityTuple) (VerifiedRecoverySSO, error) {
	if subject == "" {
		return VerifiedRecoverySSO{}, ErrRecoverySSOIdentityMismatch
	}
	for _, tuple := range snapshot {
		if !strings.EqualFold(tuple.Provider, providerName) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(tuple.ProviderUserID), []byte(subject)) == 1 {
			return VerifiedRecoverySSO{
				IdentityID:     tuple.ID,
				Provider:       providerName,
				ProviderUserID: tuple.ProviderUserID,
			}, nil
		}
	}
	return VerifiedRecoverySSO{}, ErrRecoverySSOIdentityMismatch
}
