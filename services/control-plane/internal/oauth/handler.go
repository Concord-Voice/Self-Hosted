package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// HandlerDeps wires the SSO endpoints. Consumed by api/routes wiring.
type HandlerDeps struct {
	Registry *Registry
	Redis    redis.Cmdable
	DB       *sql.DB
	// AuthHandler grants the SSO flow access to token issuance,
	// password verification (link path), and MFA challenge issuance.
	// Typed as an interface (AuthAdapter) so tests can stub it without
	// pulling in the full *auth.Handler dependency graph.
	AuthHandler AuthAdapter
	// CFKV publishes state→loopback-port mappings to the apple-sso-bridge
	// Workers KV namespace (#973). Nil when the bridge is disabled; Apple
	// initiation FAILS CLOSED on a nil bridge (#2306) — apple authorization
	// URLs carry the Worker callback, which cannot relay without the KV
	// mapping. Google never uses the bridge.
	CFKV StatePortPutter
	// Log receives structured SSO audit and fixed guard-diagnostic records.
	// Nil-safe: emissions are skipped when unset (test rigs); production
	// wiring (buildOAuthHandler) always sets it.
	Log                *logger.Logger
	RequireMFAAtSignup bool
	// AuthorityConfigured makes SSO sign-up write the registration marker, so
	// the new account may later enroll its key with the account authority.
	// True only while the authority client is configured.
	AuthorityConfigured bool
	// ServiceInvites enforces one-time admission invites on self-hosted SSO
	// creation ceremonies (Self-Hosted#115). Nil on SaaS deployments.
	ServiceInvites *serviceinvites.Service
	// SelfHosted marks self-hosted deployments for CVNet SSO registration policy.
	SelfHosted bool
	// EmailPolicy is the effective EMAIL_POLICY ("required", "optional", "disabled").
	EmailPolicy string
	// AgePolicy is the effective AGE_POLICY ("enabled", "disabled").
	AgePolicy string
}

// AuthAdapter is the subset of internal/auth.Handler methods this package needs.
// Defined here as an interface so tests can stub it without instantiating the
// full *auth.Handler (database, Redis, MFA checker, etc.). The contract lives
// in internal/oauth alongside its consumers.
//
// Note on import direction: internal/oauth DOES import internal/auth (for
// auth.SetRefreshCookie + auth.ErrAccountLocked — see Task 13 follow-ups in
// CompleteLink and respondExistingSSO). The interface is not a cycle defense
// but a test-stubbing convenience; the concrete binding lives in
// internal/auth/oauth_adapter.go.
type AuthAdapter interface {
	// IssueAccessAndRefresh mints the access token, refresh token, and refresh-row
	// session ID for the given userID. The caller owns the response cookie/body.
	IssueAccessAndRefresh(ctx context.Context, userID string) (accessToken, refreshToken, sessionID string, err error)
	// IssueAccessAndRefreshWithoutMFA is IssueAccessAndRefresh for a sign-in that
	// owed no MFA when users.mfa_enabled_at read mfaSeen; it returns
	// auth.ErrMFARequired if MFA was turned on since.
	IssueAccessAndRefreshWithoutMFA(ctx context.Context, userID string, mfaSeen sql.NullTime) (accessToken, refreshToken, sessionID string, err error)
	// IssueAccessAndRefreshBound refuses a changed credential epoch, effective
	// password disable, or newly enrolled login MFA at the locked final read.
	IssueAccessAndRefreshBound(ctx context.Context, userID, expectedEpoch string, identity auth.SSOIdentityLink) (accessToken, refreshToken, sessionID string, err error)
	// PrepareSSOLink returns a signed MFA challenge when the password-authorized
	// target has a login-eligible factor; nil permits the locked no-proof mint.
	PrepareSSOLink(ctx context.Context, userID, expectedEpoch string, identity auth.SSOIdentityLink) (*auth.SSOLinkChallenge, error)
	// IssueMFAChallenge mints a short-lived MFA challenge token for users with
	// MFA enabled. Returns:
	//   - challengeToken: short-lived JWT the renderer presents to the modal
	//   - methods: login-eligible methods (e.g. ["totp","webauthn"]) — drives modal layout
	//   - recoveryOnlyMethods: methods present but disqualified for login (e.g. backup_code)
	//   - webauthnOptions: PublicKeyCredentialRequestOptions when "webauthn" is in methods, else nil
	//   - phoneOffer: account-specific masked delivery choices when "sms" is in methods, else nil
	//   - mfaEnabled: false when the user has no MFA enrolled — caller must skip the
	//     challenge step and issue tokens directly. The password path checks IsEnabled
	//     before calling handleMFAChallenge; the SSO path's only entry point is here, so
	//     surfacing it on this method keeps behavior parallel.
	IssueMFAChallenge(ctx context.Context, userID string) (challengeToken string, methods []string, recoveryOnlyMethods []string, webauthnOptions interface{}, phoneOffer *auth.PhoneMFAOffer, mfaEnabled bool, err error)
	// ChallengeDefaultMethod is the advisory default_method for an MFA
	// challenge offering these methods, or "" to omit the field (MFA picker
	// spec §2). It never fails a challenge; the adapter logs a failed read.
	ChallengeDefaultMethod(ctx context.Context, userID string, offered []string) string
	// VerifyPassword performs a constant-time password check against the user's
	// stored Argon2id hash and returns the epoch it verified, used by the
	// link-existing-account flow.
	VerifyPassword(ctx context.Context, userID, password string) (credentialEpoch string, err error)
	// HashPassword computes an Argon2id hash of the supplied passphrase, used
	// by the new-user SSO registration path to populate users.password_hash.
	// The hash remains a valid step-up credential when SaaS password login is
	// disabled. Native login also uses it after the user enables password login
	// or deployment policy requires it on a self-hosted instance.
	HashPassword(ctx context.Context, password string) (string, error)
	// ValidateUsername delegates to internal/auth/username.ValidateUsername:
	// charset (alphanumeric + . _ -), length bounds, no consecutive specials,
	// reserved/blocked words, and de-leetspeak profanity check. Defined here
	// to keep the SSO path's username gating identical to the password-path
	// registration without creating an internal/auth import cycle.
	ValidateUsername(username string) error
	// NormalizeUsername delegates to internal/auth/username.NormalizeUsername
	// (lowercase fold). The SSO path stores the normalized value so usernames
	// are stored identically to the password path (#1931) — identity is
	// case-insensitive everywhere (LOWER() lookups), and a mixed-case stored
	// username otherwise breaks the profile-edit no-op guard and friend-add.
	NormalizeUsername(username string) string
	// ValidatePasswordStrength delegates to internal/auth/password.ValidatePasswordStrength:
	// length bounds and char-class diversity (≥3 of upper/lower/digit/special).
	// The 128-char max is the critical DoS defense — Argon2id hashing scales
	// linearly with input length, so an unbounded password is a CPU-burn vector.
	ValidatePasswordStrength(password string) error
}

// Handler serves the SSO endpoints (Initiate, ProviderSession, Link, Complete).
type Handler struct {
	deps HandlerDeps
}

// NewHandler constructs a Handler from its dependencies.
func NewHandler(deps HandlerDeps) *Handler { return &Handler{deps: deps} }

// Registry returns the provider registry configured for this handler.
func (h *Handler) Registry() *Registry {
	if h == nil {
		return nil
	}
	return h.deps.Registry
}

const (
	// stateKeyPrefix namespaces the per-attempt OAuth state record in Redis.
	stateKeyPrefix = "sso_state:"
	// ssoTokenKeyPrefix namespaces the short-lived sso_token issued after
	// successful provider exchange (consumed by the link-or-complete step).
	ssoTokenKeyPrefix = "sso_token:" // #nosec G101 -- key prefix, not a credential
	// stateTTL bounds how long an in-flight Initiate->Session can take.
	stateTTL = 10 * time.Minute
	// ssoTokenTTL bounds the link-or-complete window after callback. It must
	// outlast the HUMAN step it gates — choosing a username and creating an E2EE
	// passphrase — so it matches auth.PendingRegistrationTTL (15m), the
	// email-verification analogue, NOT the machine-speed stateTTL (10m). 5m was
	// too tight and dead-ended slow registrants with 401 sso_token_invalid
	// (#2045). Guarded by TestSSOTokenTTL_HumanePassphraseWindow.
	ssoTokenTTL = 15 * time.Minute
	// entropyBytes is 256 bits — exceeds OAuth state/nonce minimums and the
	// PKCE RFC 7636 recommendation (32 bytes after base64url encoding).
	entropyBytes = 32
)

// StatePortPutter is the seam to the Cloudflare KV bridge client; satisfied
// by *cfkv.Client. Interface lives here so tests stub it without importing
// the real client.
type StatePortPutter interface {
	Put(ctx context.Context, key, value string, ttlSeconds int) error
}

// bridgeStateTTLSeconds keeps the KV entry's lifetime aligned with the Redis
// sso_state record (spec F1 — the user may spend minutes at Apple's login).
var bridgeStateTTLSeconds = int(stateTTL / time.Second)

// sso_token "branch" discriminator values — the JSON field that distinguishes
// new-user-registration tokens from account-link tokens. Centralized here so
// the producer (respondNewUser / respondAccountLink) and the consumer
// (CompleteRegistration / CompleteLink) cannot drift apart on the literal.
// A drift would silently break the sso_token branch gate, which is the
// security boundary that prevents a stolen link-flow token from being pivoted
// into a new-user registration in the targeted user's name.
const (
	ssoBranchNewUser     = "new_user"
	ssoBranchAccountLink = "account_link"
)

// maxAppleUserDataBytes caps the apple_user_data field on both Callback and
// AppleSession — mirrors the renderer loopback's body cap (ssoLoopback.ts
// MAX_POST_BODY_BYTES). Oversize input silently truncates to "", which is the
// same legitimate state as Apple's subsequent-auth flow (no name).
const maxAppleUserDataBytes = 64 * 1024

// ssoStateRecord is the JSON payload stored in Redis under sso_state:<state>.
// All fields are required for the callback handler to validate the response
// and complete the code exchange.
type ssoStateRecord struct {
	Provider string `json:"provider"`
	// State duplicates the record's own key suffix so the client-secret
	// broker (#972) can constant-time-compare a request-supplied state
	// against a server-held copy instead of trusting key-lookup semantics.
	// Records written before this field existed decode as "" and fail the
	// broker's comparison closed.
	State                  string    `json:"state"`
	Nonce                  string    `json:"nonce"`
	ClientBindingDigest    []byte    `json:"client_binding_digest"`
	CodeVerifier           string    `json:"code_verifier"`
	RedirectURI            string    `json:"redirect_uri"`
	CreatedAt              time.Time `json:"created_at"`
	Intent                 string    `json:"intent,omitempty"`
	ReservationID          string    `json:"reservation_id,omitempty"`
	ReservationOwnerDigest []byte    `json:"reservation_owner_digest,omitempty"`
	ReauthUserID           string    `json:"reauth_user_id,omitempty"`
	ReauthPurpose          string    `json:"reauth_purpose,omitempty"`
	ReauthEpoch            string    `json:"reauth_epoch,omitempty"`
	ReauthFamilyID         string    `json:"reauth_family_id,omitempty"`
}

const clientBindingHeader = "X-Concord-SSO-Client-Binding"

func clientBindingDigest(c *gin.Context) ([32]byte, bool) {
	values := c.Request.Header.Values(clientBindingHeader)
	if len(values) != 1 || len(values[0]) != 43 {
		return [32]byte{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(values[0])
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != values[0] {
		return [32]byte{}, false
	}
	return sha256.Sum256(append([]byte("concord-sso-client-binding-v1\x00"), raw...)), true
}

// ssoTokenPayload is the JSON payload stored in Redis under sso_token:<token>.
// Shared by both the new-user-registration branch (CompleteRegistration) and
// the account-link branch (CompleteLink) — Go's zero-value semantics mean a
// new-user token's missing TargetUserID decodes as "", which is exactly what
// the account-link branch validates against.
//
// This type is the single source of truth for the producer/consumer schema:
// respondNewUser / respondAccountLink build it via map literal, and
// consumeSSOToken decodes it on the consume side. The branch field is the
// security boundary that prevents a stolen link-flow token from being pivoted
// into a new-user registration in the targeted user's name (and vice versa).
type ssoTokenPayload struct {
	Provider               string `json:"provider"`
	ProviderIssuer         string `json:"provider_issuer,omitempty"`
	ProviderUserID         string `json:"provider_user_id"`
	ProviderEmail          string `json:"provider_email"`
	IsRelayEmail           bool   `json:"is_relay_email"`
	TargetUserID           string `json:"target_user_id"`
	Branch                 string `json:"branch"`
	ReservationOwnerDigest []byte `json:"reservation_owner_digest,omitempty"`
}

// consumeSSOToken performs the atomic GET+DEL single-use Redis consume,
// unmarshals the payload, and validates that the branch matches the caller's
// expectation.
//
// Returns sentinel error errSSOTokenInvalid for any of the four failure modes
// (Redis miss, JSON unmarshal failure, branch mismatch, missing TargetUserID
// when the account-link branch is expected). The caller translates that into
// HTTP 401 sso_token_invalid.
//
// Get-then-Del is not atomic; see Callback's same-pattern note. Acceptable for
// Phase A — a concurrent duplicate-consume could only race on a token never
// seen by an attacker.
func (h *Handler) consumeSSOToken(ctx context.Context, token, expectedBranch string) (*ssoTokenPayload, error) {
	tokenKey := ssoTokenKeyPrefix + token
	// Atomic GET+DEL consume so two concurrent requests cannot both observe the
	// token before it is deleted (CV-CAN-016). GetDel is a single round-trip; a
	// missing key (already consumed or expired) returns an error → invalid.
	raw, err := h.deps.Redis.GetDel(ctx, tokenKey).Bytes()
	if err != nil {
		return nil, errSSOTokenInvalid
	}

	var info ssoTokenPayload
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, errSSOTokenInvalid
	}
	if info.Branch != expectedBranch {
		return nil, errSSOTokenInvalid
	}
	// For the account-link branch, the target_user_id is load-bearing — refuse
	// malformed records that would let an attacker without a target pivot an
	// SSO link.
	if expectedBranch == ssoBranchAccountLink && info.TargetUserID == "" {
		return nil, errSSOTokenInvalid
	}
	return &info, nil
}

// errSSOTokenInvalid collapses all sso_token consume failures into a single
// sentinel — the response body never echoes detail (which would leak whether
// the token was missing vs malformed vs branch-wrong), so the caller doesn't
// need to discriminate.
var errSSOTokenInvalid = errors.New("oauth: sso_token invalid")

// decodeSSOPublicKey keeps public-key parsing after the single-use SSO token
// gate. Opaque wrapped-key and salt bounds are checked earlier without RSA work.
func decodeSSOPublicKey(publicKey string) ([]byte, error) {
	pubKey, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return nil, err
	}
	if err := auth.ValidateE2EEPublicKey(pubKey); err != nil {
		return nil, err
	}
	return pubKey, nil
}

// createSSOUserParams bundles the non-context inputs to createSSOUser so the
// function stays under the project's 7-parameter ceiling (SonarQube S107).
// All fields but Descriptor are required.
type createSSOUserParams struct {
	Info     *ssoTokenPayload
	Hash     string
	Username string
	Wrapped  []byte
	Salt     []byte
	PubKey   []byte
	// Descriptor is empty for a legacy sign-up.
	Descriptor string
}

// createSSOUser performs the four-INSERT atomic block that finalizes a new
// SSO-registered user: users → user_keys → public_keys → user_sso_identities.
// Returns the new user_id plus a stable errCode string the caller maps to an
// HTTP status. errCode is "" on success.
//
// errCode values:
//   - "email_taken"                 → 409
//   - "username_taken"              → 409
//   - "user_create_failed"          → 500
//   - "key_insert_failed"           → 500
//   - "pubkey_insert_failed"        → 500
//   - "binding_insert_failed"       → 500
//   - "sso_identity_insert_failed"  → 500
func (h *Handler) createSSOUser(ctx context.Context, tx *sql.Tx, p *createSSOUserParams) (userID, errCode string, err error) {
	emailPolicy := h.effectiveEmailPolicy()
	email := strings.TrimSpace(p.Info.ProviderEmail)
	if emailPolicy == config.EmailPolicyDisabled {
		email = ""
	}
	if email != "" {
		if err = auth.AcquireEmailAddressLockTx(ctx, tx, email); err != nil {
			return "", "user_create_failed", err
		}
		if err = auth.CheckAddressAvailableTx(ctx, tx, email, "", ""); err != nil {
			if errors.Is(err, auth.ErrEmailAddressTaken) {
				return "", "email_taken", err
			}
			return "", "user_create_failed", err
		}
	}
	var setupCompletedAt any
	if !h.deps.RequireMFAAtSignup {
		setupCompletedAt = time.Now().UTC()
	}
	var ageAckAt any
	if h.effectiveAgePolicy() == config.AgePolicyEnabled && h.deps.SelfHosted {
		ageAckAt = time.Now().UTC()
	}
	emailVerified := email != ""
	passwordLoginDisabled := !h.deps.SelfHosted
	now := time.Now().UTC()
	credential, alg := splitcredential.New(p.Descriptor), splitcredential.LegacyAlg
	if p.Descriptor != "" {
		alg = splitcredential.Protocol
	}
	err = tx.QueryRowContext(ctx,
		`INSERT INTO users (email, username, password_hash, email_verified,
		                    password_login_disabled, trust_sso_security,
		                    setup_completed_at, terms_accepted_at, privacy_accepted_at,
		                    age_acknowledged_at,
		                    credential_protocol, credential_descriptor, credential_generation)
		 VALUES (NULLIF($1, ''), $2, $3, $4, $5, FALSE, $6, $7, $7, $8, $9, NULLIF($10, ''), $11)
		 RETURNING id::text`,
		email, p.Username, p.Hash, emailVerified, passwordLoginDisabled, setupCompletedAt, now,
		ageAckAt, credential.Protocol, p.Descriptor, credential.Generation,
	).Scan(&userID)
	if err != nil {
		// Translate UNIQUE violations to a stable error_code so the caller can
		// surface the right field-level error. Constraint names are Postgres-
		// auto-generated from the inline UNIQUE columns in migration 000001
		// (users_email_key, users_username_key).
		if strings.Contains(err.Error(), "users_email_key") {
			return "", "email_taken", err
		}
		// Two unique indexes can fire on a duplicate username: the original raw
		// users_username_key (000001) and the case-insensitive users_username_lower_key
		// (000079, #1931). The username is normalized to lowercase before this INSERT,
		// so a duplicate normally trips the raw index first — but matching BOTH names
		// keeps the 409 mapping order-independent and robust if a raw value ever reaches
		// here (otherwise it would mis-map to a 500). Note: "users_username_lower_key"
		// does NOT contain "users_username_key" as a substring, so the explicit OR is required.
		if strings.Contains(err.Error(), "users_username_key") ||
			strings.Contains(err.Error(), "users_username_lower_key") {
			return "", "username_taken", err
		}
		return "", "user_create_failed", err
	}

	// Stamp key_derivation_alg, so this row does not get the old 'pbkdf2' default.
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_keys (user_id, wrapped_private_key, key_derivation_salt, key_derivation_alg, key_version)
		 VALUES ($1, $2, $3, $4, 1)`,
		userID, p.Wrapped, p.Salt, alg,
	); err != nil {
		return "", "key_insert_failed", err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 1)`,
		userID, p.PubKey,
	); err != nil {
		return "", "pubkey_insert_failed", err
	}
	// The registration marker, after the key row. A failed marker fails the
	// sign-up, so no account exists half-marked.
	if h.deps.AuthorityConfigured {
		if err := keystatus.MarkRegisteredTx(ctx, tx, userID); err != nil {
			return "", "binding_insert_failed", err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_sso_identities (user_id, provider, provider_issuer, provider_user_id, provider_email, is_relay_email)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		userID, p.Info.Provider, p.Info.ProviderIssuer, p.Info.ProviderUserID, email, p.Info.IsRelayEmail,
	); err != nil {
		return "", "sso_identity_insert_failed", err
	}
	return userID, "", nil
}

func (h *Handler) effectiveEmailPolicy() string {
	if !h.deps.SelfHosted {
		return config.EmailPolicyRequired
	}
	return config.EffectiveEmailPolicy("self-hosted", h.deps.EmailPolicy)
}

func (h *Handler) effectiveAgePolicy() string {
	if !h.deps.SelfHosted {
		return config.AgePolicyEnabled
	}
	return config.EffectiveAgePolicy("self-hosted", h.deps.AgePolicy)
}

// Initiate handles GET /api/v1/auth/sso/:provider?redirect_uri=...
// It generates state, nonce, and a PKCE verifier, stores them in Redis with a
// 10-minute TTL, and returns the provider authorization URL plus the state value.
func (h *Handler) Initiate(c *gin.Context) {
	providerName := c.Param("provider")
	if providerName == "" {
		// Fallback for hard-coded route /sso/google (in case routes are wired
		// without a path parameter during incremental rollout).
		providerName = "google"
	}
	provider, err := h.deps.Registry.Get(providerName)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return
	}

	redirectURI := c.Query("redirect_uri")
	if err := validateLoopbackRedirect(redirectURI); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error_code": "invalid_redirect_uri",
			"detail":     err.Error(),
		})
		return
	}

	clientChallenge, ok := h.initiateClientChallenge(c, providerName)
	if !ok {
		return
	}

	bridgePort, ok := h.initiateBridgePort(c, providerName, redirectURI)
	if !ok {
		return
	}
	bindingDigest, ok := clientBindingDigest(c)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}
	// Keep the fail-closed initiation budget per caller bucket: a provider-wide key
	// would let distributed anonymous callers deny SSO to everyone.
	allowed, err := middleware.AllowUserAction(c.Request.Context(), h.deps.Redis,
		"ratelimit:sso:initiate:"+providerName+":"+middleware.ClientIPBucket(c), 10, 15*time.Minute)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error_code": "redis_unavailable"})
		return
	}
	if !allowed {
		c.JSON(http.StatusTooManyRequests, gin.H{"error_code": "rate_limited"})
		return
	}

	state := randomString(entropyBytes)
	nonce := randomString(entropyBytes)
	// Both apple and google are client-driven after #974/#975: the desktop
	// generates the verifier and supplies only the S256 challenge. The server
	// never sees the verifier (CodeVerifier stored as "").
	verifier := ""
	challenge := clientChallenge

	// Provider-facing authorization redirect (#2306): Apple uses the fixed
	// Worker-bridge callback already embedded by AppleProvider.AuthorizationURL —
	// Apple's Services ID accepts only the registered HTTPS Return URL, and the
	// Worker relays the form_post back to the desktop loopback via the
	// state→port KV mapping (#973). Every other provider keeps the RFC 8252
	// request-time loopback override so concurrent attempts on different
	// ephemeral ports coexist.
	var authURL string
	if providerName == "apple" {
		authURL = provider.AuthorizationURL(state, nonce, challenge)
	} else {
		authURL = buildAuthURLWithRedirect(provider, state, nonce, challenge, redirectURI)
	}

	rec := ssoStateRecord{
		Provider:            providerName,
		State:               state,
		Nonce:               nonce,
		ClientBindingDigest: bindingDigest[:],
		CodeVerifier:        verifier,
		RedirectURI:         redirectURI,
		CreatedAt:           time.Now().UTC(),
	}
	h.persistAndRespondAuthStart(c, rec, bridgePort, authURL)
}

// persistAndRespondAuthStart marshals rec into Redis under stateKeyPrefix,
// publishes the Apple Worker-bridge state→port mapping when needed, and
// writes the standard {auth_url, state, nonce} 200 response.
func (h *Handler) persistAndRespondAuthStart(c *gin.Context, rec ssoStateRecord, bridgePort, authURL string) {
	payload, err := json.Marshal(rec)
	if err != nil {
		// Marshalling a known-shape struct of strings + time.Time cannot fail
		// in practice; if it does, it's a programmer error and unrecoverable.
		panic(fmt.Errorf("oauth: marshal state record: %w", err))
	}
	if err := h.deps.Redis.Set(c.Request.Context(), stateKeyPrefix+rec.State, payload, stateTTL).Err(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "redis_unavailable"})
		return
	}

	// Publish state→loopback-port for the apple-sso-bridge Worker (#973).
	// Apple-only: Google's loopback redirect works without a bridge.
	if rec.Provider == "apple" && !h.publishAppleBridgeMapping(c, rec.State, bridgePort) {
		return
	}

	// All client-driven providers (apple, google after #974/#975) return the
	// nonce so the desktop can bind the id_token locally before POSTing
	// /session. The server re-verifies against rec.Nonce regardless
	// (CWE-345 defense in depth), so exposing the nonce grants nothing an
	// attacker could use without also holding the state record.
	c.JSON(http.StatusOK, gin.H{"auth_url": authURL, "state": rec.State, "nonce": rec.Nonce})
}

// initiateClientChallenge enforces the client-driven PKCE ownership contract
// (#974/#975): ALL providers are client-driven — the DESKTOP generates the
// verifier and supplies only the S256 challenge; the server never sees the
// verifier (CodeVerifier stored as ""). On a missing/malformed challenge it
// writes the 400 response and returns ok=false.
func (h *Handler) initiateClientChallenge(c *gin.Context, _ string) (string, bool) {
	clientChallenge := c.Query("code_challenge")
	if !codeChallengePattern.MatchString(clientChallenge) {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "code_challenge_required"})
		return "", false
	}
	return clientChallenge, true
}

// publishAppleBridgeMapping writes the state→loopback-port mapping the
// apple-sso-bridge Worker relays through (#973). The port was validated and
// captured before the state record was written (see initiateBridgePort).
// Fail loud — a missing mapping would otherwise surface minutes later as a
// dead "session expired" page after the user typed their Apple credentials
// (spec F3). CFKV non-nil is guaranteed by the initiateBridgePort fail-closed
// precondition (#2306); the nil check here is defense in depth only.
// On a write failure it writes the 500 response and returns false.
func (h *Handler) publishAppleBridgeMapping(c *gin.Context, state, bridgePort string) bool {
	if h.deps.CFKV == nil {
		return true
	}
	if err := h.deps.CFKV.Put(c.Request.Context(), state, bridgePort, bridgeStateTTLSeconds); err != nil {
		// #2306: the state record was already written by Initiate — delete
		// it so a failed initiation leaves no orphaned sso_state entry.
		// Best-effort: on a Del failure the 10-minute stateTTL bounds the
		// residue. Mirrors the broker's one-shot-key cleanup pattern
		// (apple_secret_broker.go). Never log the state value.
		// WithoutCancel is load-bearing: a client abort mid-KV-write is
		// itself a likely CAUSE of the Put failure, and a Del on the
		// canceled request context would fail in exactly the case this
		// cleanup exists for (same discipline as purge/engine.go).
		cleanupCtx := context.WithoutCancel(c.Request.Context())
		if delErr := h.deps.Redis.Del(cleanupCtx, stateKeyPrefix+state).Err(); delErr != nil && h.deps.Log != nil {
			h.deps.Log.Warn("SSO initiation cleanup failed")
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "bridge_unavailable"})
		return false
	}
	return true
}

// initiateBridgePort validates the bridge precondition (#973):
// validateLoopbackRedirect guarantees scheme/host/path but not an explicit
// port, and the apple-sso-bridge cannot relay without one. Initiate calls this
// BEFORE the state record is written so a rejected redirect leaves no orphan
// sso_state entry in Redis. Non-apple providers pass through with an empty
// port; apple with a nil bridge FAILS CLOSED (#2306). On violation it writes
// the error response and returns ok=false.
func (h *Handler) initiateBridgePort(c *gin.Context, providerName, redirectURI string) (string, bool) {
	if providerName != "apple" {
		return "", true
	}
	// #2306 fail-closed: Apple's authorization URL carries the Worker-bridge
	// callback, which can only relay Apple's form_post back to the desktop
	// via the state→port KV mapping. Without a bridge client there is no
	// mapping and every Apple login dead-ends after credential entry —
	// refuse initiation instead of returning a doomed authorization URL.
	if h.deps.CFKV == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "bridge_unavailable"})
		return "", false
	}
	parsed, err := url.Parse(redirectURI)
	if err != nil || parsed.Port() == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error_code": "invalid_redirect_uri",
			"detail":     "explicit loopback port required for apple",
		})
		return "", false
	}
	// #2306 review: mirror the Worker's relay-side port validation
	// (apple-sso-bridge stub.ts isValidPort, 1024–65535). An out-of-range
	// port would pass initiation but the Worker would refuse the relay —
	// reject at initiate rather than after the user typed their credentials.
	port, convErr := strconv.Atoi(parsed.Port())
	if convErr != nil || port < 1024 || port > 65535 {
		c.JSON(http.StatusBadRequest, gin.H{
			"error_code": "invalid_redirect_uri",
			"detail":     "loopback port must be in 1024-65535",
		})
		return "", false
	}
	return parsed.Port(), true
}

// validateLoopbackRedirect enforces RFC 8252 §7.3 — desktop app SSO must use a
// loopback IP redirect with the well-known /oauth/callback path. This blocks
// open-redirect attacks via attacker-controlled hosts.
func validateLoopbackRedirect(rawURL string) error {
	if rawURL == "" {
		return fmt.Errorf("redirect_uri required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("redirect_uri parse: %w", err)
	}
	if u.Scheme != "http" {
		return fmt.Errorf("redirect_uri scheme must be http (loopback)")
	}
	host := u.Hostname()
	if host != "127.0.0.1" {
		return fmt.Errorf("redirect_uri host must be 127.0.0.1")
	}
	if u.Path != "/oauth/callback" {
		return fmt.Errorf("redirect_uri path must be /oauth/callback")
	}
	return nil
}

// randomString returns nBytes of CSPRNG output, base64url-encoded without
// padding. crypto/rand failure is treated as unrecoverable: if the OS RNG is
// broken, no auth flow can proceed safely.
func randomString(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Errorf("oauth: crypto/rand failure: %w", err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// codeChallengePattern bounds the client-supplied PKCE S256 code_challenge
// (#974, RFC 7636 §4.2): base64url charset, 43–128 chars. An S256 challenge
// is exactly 43 chars (SHA-256, base64url-unpadded); the upper bound
// tolerates future hash agility without admitting unbounded input.
var codeChallengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)

// buildAuthURLWithRedirect overrides redirect_uri at request time so that
// concurrent OAuth attempts from different ephemeral loopback ports do not
// share a single provider-config value. The provider builds the canonical
// authorization URL; we mutate only redirect_uri.
// Not used for Apple (#2306): its provider-facing redirect is the fixed
// Worker-bridge callback emitted by AppleProvider.AuthorizationURL.
func buildAuthURLWithRedirect(p Provider, state, nonce, challenge, redirectURI string) string {
	base := p.AuthorizationURL(state, nonce, challenge)
	parsed, err := url.Parse(base)
	if err != nil {
		// Provider URLs are constructed from package constants + url.Values;
		// they cannot fail to parse. If they do, that's a programmer bug.
		panic(fmt.Errorf("oauth: parse provider auth URL: %w", err))
	}
	q := parsed.Query()
	q.Set("redirect_uri", redirectURI)
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

// callbackBranch identifies which scenario the user fell into after a
// successful provider exchange. The three-way classification is documented in
// the design spec's §4.4 / §7.
type callbackBranch int

const (
	branchNewUser     callbackBranch = iota // No matching SSO identity, no matching email.
	branchExistingSSO                       // (provider, sub) is already linked.
	branchAccountLink                       // No SSO link, but verified email matches a user.
)

// classifyCallback decides which scenario applies to the resolved UserInfo.
// Order matters: an existing SSO link wins over an email match (a previously
// linked user may have rotated their email).
func (h *Handler) classifyCallback(ctx context.Context, info *UserInfo) callbackBranch {
	// Existing SSO identity?
	var dummy string
	err := h.deps.DB.QueryRowContext(ctx,
		`SELECT user_id::text FROM user_sso_identities WHERE provider = $1 AND provider_issuer = $2 AND provider_user_id = $3`,
		info.Provider, info.ProviderIssuer, info.ProviderUserID,
	).Scan(&dummy)
	if err == nil {
		return branchExistingSSO
	}

	// Email match (case-insensitive, verified-on-both-sides, non-relay)?
	// Relay emails (Apple privaterelay) MUST NOT auto-link to existing accounts.
	if !info.IsRelayEmail && strings.TrimSpace(info.Email) != "" {
		err = h.deps.DB.QueryRowContext(ctx,
			`SELECT id::text FROM users WHERE LOWER(email) = LOWER($1) AND email_verified = TRUE`,
			info.Email,
		).Scan(&dummy)
		if err == nil {
			return branchAccountLink
		}
	}
	return branchNewUser
}

// respondNewUser issues an opaque sso_token bound to the provider info and
// returns sso_registration_required. The renderer will POST the token plus
// the user's chosen passphrase + wrapped key to CompleteRegistration.
func (h *Handler) respondNewUser(c *gin.Context, info *UserInfo) {
	ssoToken := randomString(32)
	payload, err := json.Marshal(map[string]any{
		"provider":         info.Provider,
		"provider_issuer":  info.ProviderIssuer,
		"provider_user_id": info.ProviderUserID,
		"provider_email":   info.Email,
		"is_relay_email":   info.IsRelayEmail,
		"name":             info.Name,
		"avatar_url":       info.AvatarURL,
		"created_at":       time.Now().UTC().Format(time.RFC3339),
		"target_user_id":   "", // empty for new-user; populated for link
		"branch":           ssoBranchNewUser,
	})
	if err != nil {
		// Marshalling a map of strings + bool + time-string cannot fail.
		// If it does, the runtime is broken — fail loud rather than silently
		// hand the renderer a half-baked sso_token.
		panic(fmt.Errorf("oauth: marshal new-user sso_token payload: %w", err))
	}
	if err := h.deps.Redis.Set(c.Request.Context(), ssoTokenKeyPrefix+ssoToken, payload, ssoTokenTTL).Err(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "redis_unavailable"})
		return
	}
	// Best-effort: clear any stale pending_registration row for this email so
	// the user can complete SSO registration without a uniqueness conflict.
	// Errcheck-suppressed via _, _ — the worst case is a duplicate-email
	// constraint violation downstream that the user can self-resolve.
	if strings.TrimSpace(info.Email) != "" {
		if _, delErr := h.deps.DB.ExecContext(c.Request.Context(),
			`DELETE FROM pending_registrations WHERE LOWER(email) = LOWER($1)`, info.Email); delErr != nil && h.deps.Log != nil {
			h.deps.Log.Warn("oauth: best-effort pending_registrations cleanup failed", "error", delErr)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"sso_registration_required": true,
		"sso_token":                 ssoToken,
		"email":                     info.Email,
		"name":                      info.Name,
	})
}

// handleSSOIssueError maps an IssueAccessAndRefresh error to the correct HTTP
// response and reports whether it wrote one. Every SSO token-mint site shares
// this mapping, so it lives in one place: a terminally-disabled account
// (auth.ErrAccountDisabled, #1623) becomes 403 account_disabled; any other
// error becomes a generic 500 token_issuance_failed with no SQL/internal detail
// echoed to the client. Callers MUST return when it reports true; on false the
// mint succeeded and the caller writes its own (site-specific) success body.
func handleSSOIssueError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, auth.ErrAccountDisabled) {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_disabled"})
		return true
	}
	if errors.Is(err, auth.ErrSSOPasswordDisabled) {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_uses_sso"})
		return true
	}
	if errors.Is(err, auth.ErrMFARequired) {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "mfa_required"})
		return true
	}
	if errors.Is(err, auth.ErrSSOIdentityInsert) {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "sso_identity_insert_failed"})
		return true
	}
	if errors.Is(err, loginfamily.ErrUnavailable) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Authentication temporarily unavailable"})
		return true
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error_code": "token_issuance_failed"})
	return true
}

// respondExistingSSO issues either a full session (access + refresh cookie)
// or an MFA challenge token, depending on trust_sso_security. last_used_at
// is bumped best-effort regardless.
func (h *Handler) respondExistingSSO(c *gin.Context, info *UserInfo) {
	ctx := c.Request.Context()
	var userID string
	var trustSSO, disabled bool
	var mfaSeen sql.NullTime
	err := h.deps.DB.QueryRowContext(ctx,
		`SELECT u.id::text, u.trust_sso_security, u.mfa_enabled_at, u.disabled
		 FROM users u
		 JOIN user_sso_identities s ON s.user_id = u.id
		 WHERE s.provider = $1 AND s.provider_issuer = $2 AND s.provider_user_id = $3`,
		info.Provider, info.ProviderIssuer, info.ProviderUserID,
	).Scan(&userID, &trustSSO, &mfaSeen, &disabled)
	if err != nil {
		// Race: the row was present at classify time but vanished by now.
		// Generic error — do not echo SQL detail to the response.
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "user_lookup_failed"})
		return
	}
	if disabled {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_disabled"})
		return
	}

	// Best-effort: stamp last_used_at for analytics + key-rotation hints.
	_, _ = h.deps.DB.ExecContext(ctx,
		`UPDATE user_sso_identities SET last_used_at = NOW() WHERE provider = $1 AND provider_issuer = $2 AND provider_user_id = $3`,
		info.Provider, info.ProviderIssuer, info.ProviderUserID)

	if !trustSSO {
		// Issue an MFA challenge and surface the same fields as the password
		// path (/auth/login when mfa_required=true): methods, recovery-only
		// methods, and WebAuthn options when applicable. The renderer's
		// MFAChallengeModal reads these to render the right UI.
		//
		// If the user has trust_sso_security=FALSE but no MFA enrolled at all,
		// the adapter returns mfaEnabled=false. Mint tokens directly in that
		// case — the SSO link itself is the second factor, the trust flag
		// merely signals "MFA when available", and falling through here would
		// deadlock the user with a challenge they cannot complete.
		challenge, methods, recoveryOnly, webauthnOptions, phoneOffer, mfaEnabled, err := h.deps.AuthHandler.IssueMFAChallenge(ctx, userID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error_code": "mfa_challenge_failed"})
			return
		}
		if !mfaEnabled {
			// Same trust posture as the trustSSO branch below — fall through,
			// unless MFA was turned on since it was read.
			access, refresh, sessionID, err := h.deps.AuthHandler.IssueAccessAndRefreshWithoutMFA(ctx, userID, mfaSeen)
			if handleSSOIssueError(c, err) {
				return
			}
			auth.SetRefreshCookie(c, refresh, 60*60*24*30)
			c.Header(middleware.SessionIDHeader, sessionID)
			c.JSON(http.StatusOK, gin.H{
				"access_token":  access,
				"refresh_token": refresh,
				"session_id":    sessionID,
				"remember_me":   true,
			})
			return
		}
		resp := gin.H{
			"mfa_challenge_token": challenge,
			"methods":             methods,
		}
		if len(recoveryOnly) > 0 {
			resp["recovery_only_methods"] = recoveryOnly
		}
		addMFAChallengeOptions(resp, webauthnOptions, phoneOffer)
		if method := h.deps.AuthHandler.ChallengeDefaultMethod(ctx, userID, methods); method != "" {
			resp["default_method"] = method
		}
		c.JSON(http.StatusOK, resp)
		return
	}

	access, refresh, sessionID, err := h.deps.AuthHandler.IssueAccessAndRefresh(ctx, userID)
	if handleSSOIssueError(c, err) {
		return
	}
	// 30-day rolling refresh-token cookie matches the project-wide auth
	// invariant in [internal]: HttpOnly + Secure + SameSite=Lax + 30d max-age.
	// Routed through auth.SetRefreshCookie so cookie attributes stay aligned
	// with /auth/login and /auth/refresh — the SSO sign-in path is just
	// another way to mint a session and must not diverge.
	auth.SetRefreshCookie(c, refresh, 60*60*24*30)
	c.Header(middleware.SessionIDHeader, sessionID)
	c.JSON(http.StatusOK, gin.H{
		"access_token":  access,
		"refresh_token": refresh,
		"session_id":    sessionID,
		"remember_me":   true,
	})
}

// respondAccountLink offers the user a chance to prove ownership of the
// matched account by entering its password. The opaque sso_token carries the
// targeted user_id forward to the Link endpoint.
func (h *Handler) respondAccountLink(c *gin.Context, info *UserInfo) {
	ctx := c.Request.Context()
	var targetUserID, email string
	err := h.deps.DB.QueryRowContext(ctx,
		`SELECT id::text, email FROM users WHERE LOWER(email) = LOWER($1) AND email_verified = TRUE`,
		info.Email,
	).Scan(&targetUserID, &email)
	if errors.Is(err, sql.ErrNoRows) {
		// Genuine race: classifyCallback saw a row but it vanished before
		// respondAccountLink ran (e.g., concurrent account deletion). Falling
		// through to the new-user path is correct — the user can register
		// fresh; we will not silently link an empty target.
		h.respondNewUser(c, info)
		return
	}
	if err != nil {
		// Real DB error (connectivity, permission, etc.) — must NOT silently
		// fall through to the new-user path, which would let a transient
		// outage downgrade an existing-account scenario to a fresh
		// registration with the same email and a stolen password.
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "user_lookup_failed"})
		return
	}

	ssoToken := randomString(32)
	payload, err := json.Marshal(map[string]any{
		"provider":         info.Provider,
		"provider_user_id": info.ProviderUserID,
		"provider_email":   info.Email,
		"target_user_id":   targetUserID,
		"branch":           ssoBranchAccountLink,
		"created_at":       time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		panic(fmt.Errorf("oauth: marshal account-link sso_token payload: %w", err))
	}
	if err := h.deps.Redis.Set(ctx, ssoTokenKeyPrefix+ssoToken, payload, ssoTokenTTL).Err(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "redis_unavailable"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"account_link_available": true,
		"sso_token":              ssoToken,
		"masked_email":           maskEmail(email),
	})
}

// maskEmail returns a partially-redacted form of the email so the renderer
// can confirm "yes, this is the address you expect" without echoing it back
// in full. Examples:
//
//	"carol@example.test"  → "c***@example.test"
//	"a@example.com"       → "***@example.com"   (1-char local part)
//	"@example.com"        → "***@example.com"   (degenerate; defensive)
//
// The redaction is non-cryptographic; the @ + domain are still revealed
// because the user must recognize their own address.
func maskEmail(email string) string {
	at := strings.IndexByte(email, '@')
	if at < 2 {
		// Includes both at == -1 (malformed; just stamp ***) and at < 2
		// (1-char or empty local part — nothing to preview).
		if at < 0 {
			return "***"
		}
		return "***" + email[at:]
	}
	return email[:1] + "***" + email[at:]
}

// completeRegistrationRequest is the JSON body for finalizing a new SSO user.
// All key material is base64-StdEncoding (NOT base64url) for symmetry with the
// existing registration endpoints — see internal/auth.PendingHandler.
//
// Binding tags are the FIRST line of defense (cheap, fail-fast):
//   - Username: 3..50 chars matches users.username VARCHAR(50) and the
//     password-path validator. AuthAdapter.ValidateUsername runs after binding
//     to enforce charset, reserved words, and profanity.
//   - Password: 12..128 chars. The min=12 mirrors the password-path policy;
//     the max=128 closes the Argon2id-DoS surface (linear CPU scaling on
//     input length). AuthAdapter.ValidatePasswordStrength runs after binding
//     to enforce char-class diversity.
type completeRegistrationRequest struct {
	SSOToken          string `json:"sso_token" binding:"required"`
	Username          string `json:"username" binding:"required,min=3,max=50"`
	Password          string `json:"password" binding:"required,min=12,max=128"` // #nosec G117 -- False positive: request field, not stored secret
	WrappedPrivateKey string `json:"wrapped_private_key" binding:"required"`     // base64
	KeyDerivationSalt string `json:"key_derivation_salt" binding:"required"`     // base64
	PublicKey         string `json:"public_key" binding:"required"`              // base64
	TermsAccepted     bool   `json:"terms_accepted"`
	PrivacyAccepted   bool   `json:"privacy_accepted"`
	AgeAcknowledged   bool   `json:"age_acknowledged"`

	// With a descriptor, Password is the auth text for it.
	CredentialDescriptor string `json:"credential_descriptor"`
	KeyDerivationAlg     string `json:"key_derivation_alg"`
}

// CompleteRegistration finalizes a new SSO-registered user.
// POST /api/v1/auth/sso/:provider/complete-registration
//
// Flow:
//  1. Bind + validate the request body (passphrase ≥ 12 chars, base64 fields).
//  2. Consume the sso_token from Redis (single-use: GET then DEL).
//  3. Validate the token's branch == "new_user" — rejects tokens issued for
//     the account-link path, even if the attacker harvests one.
//  4. Hash the passphrase with Argon2id (delegated to internal/auth).
//  5. Single transaction: INSERT users → user_keys → public_keys → SSO link.
//     password_login_disabled=TRUE is the SSO default (per spec §1.5); // pragma: allowlist secret
//     trust_sso_security=FALSE forces a one-time MFA challenge on first
//     subsequent SSO login until the user explicitly opts in.
//  6. Issue access + refresh tokens via AuthAdapter and return 201 Created.
//
// Errors are stable error_code strings; underlying SQL/Redis detail does not
// leak to the response body.
func (h *Handler) CompleteRegistration(c *gin.Context) {
	req, wrapped, salt, ok := h.validateCompleteRegistrationInput(c)
	if !ok {
		return
	}

	ctx := c.Request.Context()

	switch err := splitcredential.CheckNew(ctx, h.deps.DB, req.CredentialDescriptor, req.KeyDerivationAlg, salt); {
	case errors.Is(err, splitcredential.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_credential"})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "db_unavailable"})
		return
	}

	// Consume sso_token (single-use defense) + branch gate: a token issued for
	// the account-link path must NOT be usable here — it would let an attacker
	// who steals a link-flow token register a brand-new account in the
	// targeted user's name.
	info, err := h.consumeSSOToken(ctx, req.SSOToken, ssoBranchNewUser)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "sso_token_invalid"})
		return
	}
	if providerParam := c.Param("provider"); providerParam != "" && info.Provider != providerParam {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "sso_token_invalid"})
		return
	}
	if h.deps.ServiceInvites != nil && len(info.ReservationOwnerDigest) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error_code": errCodeServiceInviteInvalid})
		return
	}
	committed := false
	if h.deps.ServiceInvites != nil && len(info.ReservationOwnerDigest) > 0 {
		defer func() {
			if !committed {
				h.releaseOwnerDigest(ctx, info.ReservationOwnerDigest)
			}
		}()
	}

	// Argon2id hash via the existing internal/auth path. Hashing happens
	// outside the DB transaction (CPU-bound; we want it before BeginTx so
	// the tx window stays short).
	hash, err := h.deps.AuthHandler.HashPassword(ctx, req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "hash_failed"})
		return
	}
	pubKey, err := decodeSSOPublicKey(req.PublicKey)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_key_material"})
		return
	}

	userID, access, refresh, sessionID, useInviteTx, ok := h.createAndFinalizeSSOUser(ctx, c, info, &req, ssoUserMaterial{
		hash:    hash,
		wrapped: wrapped,
		salt:    salt,
		pubKey:  pubKey,
	})
	if !ok {
		return
	}
	committed = true

	if !useInviteTx {
		access, refresh, sessionID, err = h.deps.AuthHandler.IssueAccessAndRefresh(ctx, userID)
		if handleSSOIssueError(c, err) {
			return
		}
	}
	// 30-day rolling refresh-token cookie matches the project-wide auth
	// invariant in [internal]: HttpOnly + Secure + SameSite=Lax + 30d max-age.
	// Routed through auth.SetRefreshCookie so cookie attributes stay aligned
	// with /auth/login and /auth/refresh.
	auth.SetRefreshCookie(c, refresh, 60*60*24*30)
	c.Header(middleware.SessionIDHeader, sessionID)
	c.JSON(http.StatusCreated, gin.H{
		"access_token":       access,
		"refresh_token":      refresh,
		"session_id":         sessionID,
		"remember_me":        true,
		"mfa_setup_required": h.deps.RequireMFAAtSignup,
	})
}

func (h *Handler) validateCompleteRegistrationInput(c *gin.Context) (completeRegistrationRequest, []byte, []byte, bool) {
	var req completeRegistrationRequest
	if err := bindSSORequest(c, &req); err != nil {
		if errors.Is(err, errSSORequestTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error_code": "request_too_large"})
			return req, nil, nil, false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return req, nil, nil, false
	}
	if !req.TermsAccepted || !req.PrivacyAccepted {
		c.JSON(http.StatusBadRequest, gin.H{
			"error_code": "terms_required",
			"detail":     "You must accept the Terms of Service and Privacy Policy to create an account.",
		})
		return req, nil, nil, false
	}
	if h.deps.SelfHosted && h.effectiveAgePolicy() == config.AgePolicyEnabled && !req.AgeAcknowledged {
		c.JSON(http.StatusBadRequest, gin.H{
			"error_code": "age_acknowledgement_required",
			"detail":     "You must confirm you meet the service's age requirement to create an account.",
		})
		return req, nil, nil, false
	}
	if err := h.deps.AuthHandler.ValidateUsername(req.Username); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_username", "detail": err.Error()})
		return req, nil, nil, false
	}
	if req.CredentialDescriptor != "" {
		if !splitcredential.ValidAuth(req.Password) {
			c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_credential"})
			return req, nil, nil, false
		}
	} else if err := h.deps.AuthHandler.ValidatePasswordStrength(req.Password); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_password", "detail": err.Error()})
		return req, nil, nil, false
	}
	wrapped, salt, err := auth.DecodeRegistrationPrivateMaterial(req.WrappedPrivateKey, req.KeyDerivationSalt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_key_material"})
		return req, nil, nil, false
	}
	return req, wrapped, salt, true
}

type ssoUserMaterial struct {
	hash    string
	wrapped []byte
	salt    []byte
	pubKey  []byte
}

func (h *Handler) createAndFinalizeSSOUser(
	ctx context.Context,
	c *gin.Context,
	info *ssoTokenPayload,
	req *completeRegistrationRequest,
	material ssoUserMaterial,
) (userID, access, refresh, sessionID string, useInviteTx, ok bool) {
	var tier string
	useInviteTx = h.deps.ServiceInvites != nil && len(info.ReservationOwnerDigest) > 0
	if useInviteTx {
		if txAdapter, adapterOK := h.deps.AuthHandler.(ServiceInviteAuthAdapter); adapterOK {
			tier = txAdapter.ResolveTier(ctx, "")
		}
	}

	tx, err := h.deps.DB.BeginTx(ctx, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "db_unavailable"})
		return "", "", "", "", false, false
	}
	defer func() { _ = tx.Rollback() }()

	userID, errCode, err := h.createSSOUser(ctx, tx, &createSSOUserParams{
		Info:     info,
		Hash:     material.hash,
		Username: h.deps.AuthHandler.NormalizeUsername(req.Username),
		Wrapped:  material.wrapped,
		Salt:     material.salt,
		PubKey:   material.pubKey,

		Descriptor: req.CredentialDescriptor,
	})
	if err != nil {
		c.JSON(httpStatusForCreateUserError(errCode), gin.H{"error_code": errCode})
		return "", "", "", "", false, false
	}

	if useInviteTx {
		access, refresh, sessionID, err = h.finalizeSSOInviteRegistrationTx(ctx, tx, info.ReservationOwnerDigest, userID, tier)
		if err != nil {
			if errors.Is(err, serviceinvites.ErrInvalidInvite) || errors.Is(err, serviceinvites.ErrOwnerExists) {
				c.JSON(http.StatusForbidden, gin.H{"error_code": errCodeServiceInviteInvalid})
				return "", "", "", "", false, false
			}
			handleSSOIssueError(c, err)
			return "", "", "", "", false, false
		}
	}

	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "commit_failed"})
		return "", "", "", "", false, false
	}
	return userID, access, refresh, sessionID, useInviteTx, true
}

// httpStatusForCreateUserError maps the stable errCode strings returned by
// createSSOUser to their HTTP status. UNIQUE-violation errors surface as 409
// (renderer can highlight the offending field); everything else is 500.
func httpStatusForCreateUserError(errCode string) int {
	switch errCode {
	case "email_taken", "username_taken":
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

// completeLinkRequest is the JSON body for the email-match account-linking
// flow. The user proves ownership of the target Concord account by entering
// its existing password; the SSO identity row is then attached.
//
// Note: unlike completeRegistrationRequest, Password is NOT capped here.
// The user is verifying an EXISTING password against an EXISTING Argon2id
// hash, so strength validation is irrelevant. The DoS surface is upper-
// bounded by the production AuthAdapter, which enforces its own length
// gate before invoking Argon2id. Tracked as a follow-up for binding-tag
// parallelism with the registration path.
type completeLinkRequest struct {
	SSOToken string `json:"sso_token" binding:"required"`
	Password string `json:"password" binding:"required"` // #nosec G117 -- False positive: request field, not stored secret
}

// CompleteLink finalizes the email-match account-linking flow.
// POST /api/v1/auth/sso/:provider/complete-link
//
// Flow:
//  1. Bind + validate the request body.
//  2. Consume the sso_token from Redis (single-use: GET then DEL).
//  3. Validate the token's branch == "account_link" AND TargetUserID is
//     non-empty — rejects tokens issued for the new-user path (symmetric
//     to CompleteRegistration's branch=="new_user" check) and defends
//     against malformed token records that lack a target.
//  4. VerifyPassword via the AuthAdapter, which shares /login's lockout
//     counter — repeated wrong-password attempts on this endpoint feed
//     the SAME counter that gates /login. The adapter returns the
//     auth.ErrAccountLocked sentinel when the threshold is reached
//     (matched via errors.Is); the handler translates that to 423 Locked.
//  5. If login MFA is enrolled, return a signed sso_link challenge and store
//     only pending provider identity; the verifier performs the final mint.
//  6. Otherwise atomically insert identity and issue access + refresh under
//     the users row lock, rechecking current policy. The stored password
//     preference is not modified.
//
// The password proof is authorized under the epoch returned by VerifyPassword.
// The bound mint compares it and persists both the identity and refresh row in
// one transaction, so a reset that advances the epoch leaves neither behind.
func (h *Handler) CompleteLink(c *gin.Context) {
	var req completeLinkRequest
	if err := bindSSORequest(c, &req); err != nil {
		if errors.Is(err, errSSORequestTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error_code": "request_too_large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}

	ctx := c.Request.Context()

	// Consume sso_token (single-use defense) + branch + target_user_id gates.
	// consumeSSOToken returns errSSOTokenInvalid for: Redis miss, JSON
	// unmarshal failure, branch != "account_link" (rejects new-user tokens),
	// or empty TargetUserID (defends against malformed records that would let
	// an attacker without a target pivot an SSO link).
	info, err := h.consumeSSOToken(ctx, req.SSOToken, ssoBranchAccountLink)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "sso_token_invalid"})
		return
	}

	// Verify password — shares /login's lockout counter via the AuthAdapter.
	// The production adapter increments the failure counter on
	// invalid_credentials and returns auth.ErrAccountLocked once threshold is
	// reached. We translate to 423 Locked for the locked path and 401 for a
	// wrong password. Anything else (Redis or database down) is a 500, so an
	// outage never looks like a wrong password.
	expectedEpoch, err := h.deps.AuthHandler.VerifyPassword(ctx, info.TargetUserID, req.Password)
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrAccountLocked):
		c.JSON(http.StatusLocked, gin.H{"error_code": "account_locked"})
		return
	case errors.Is(err, splitcredential.ErrUpgradeRequired):
		// The auth text of a new app, for an account that is still legacy. The
		// app signs in, upgrades the account and repeats the link.
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_credentials", "credential_upgrade_required": true})
		return
	case errors.Is(err, auth.ErrInvalidCredentials):
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_credentials"})
		return
	default:
		if h.deps.Log != nil {
			h.deps.Log.Error("sso complete-link: password verification failed", "failure_class", "verify_password_error")
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "password_verify_failed"})
		return
	}

	// The password proof alone cannot complete a link when current login MFA is
	// enabled. Keep provider identity server-side until the signed challenge is
	// verified; the response carries no credential or session cookie.
	identity := auth.SSOIdentityLink{
		Provider:       info.Provider,
		ProviderUserID: info.ProviderUserID,
		ProviderEmail:  info.ProviderEmail,
		IsRelayEmail:   info.IsRelayEmail,
	}
	challenge, err := h.deps.AuthHandler.PrepareSSOLink(ctx, info.TargetUserID, expectedEpoch, identity)
	if handleSSOIssueError(c, err) {
		return
	}
	if challenge != nil {
		body := gin.H{
			"mfa_required":        true,
			"mfa_challenge_token": challenge.Token,
			"methods":             challenge.Methods,
		}
		if len(challenge.RecoveryOnlyMethods) > 0 {
			body["recovery_only_methods"] = challenge.RecoveryOnlyMethods
		}
		if method := h.deps.AuthHandler.ChallengeDefaultMethod(ctx, info.TargetUserID, challenge.Methods); method != "" {
			body["default_method"] = method
		}
		addMFAChallengeOptions(body, challenge.WebAuthnOptions, challenge.Phone)
		c.JSON(http.StatusOK, body)
		return
	}
	// Do not modify password_login_disabled. The final locked transaction
	// independently refuses policy or MFA enrollment changes before any insert.
	access, refresh, sessionID, err := h.deps.AuthHandler.IssueAccessAndRefreshBound(ctx, info.TargetUserID, expectedEpoch, identity)
	if handleSSOIssueError(c, err) {
		return
	}
	// 30-day rolling refresh-token cookie — same invariant as Callback /
	// CompleteRegistration. auth.SetRefreshCookie keeps cookie attributes
	// aligned with /auth/login and /auth/refresh.
	auth.SetRefreshCookie(c, refresh, 60*60*24*30)
	c.Header(middleware.SessionIDHeader, sessionID)
	c.JSON(http.StatusOK, gin.H{
		"access_token":  access,
		"refresh_token": refresh,
		"session_id":    sessionID,
		"remember_me":   true,
	})
}

func addMFAChallengeOptions(body gin.H, webauthnOptions any, phone *auth.PhoneMFAOffer) {
	if webauthnOptions != nil {
		body["webauthn_options"] = webauthnOptions
	}
	if phone != nil {
		body["phone_mfa"] = phone
	}
}
