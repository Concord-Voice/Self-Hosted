package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
)

// AuthAdapter wrappers on *Handler — production binding for the
// internal/oauth.AuthAdapter interface.
//
// Why a separate file: keeps the SSO-only entry points (which exist purely to
// satisfy a downstream interface) visually distinct from the primary
// /api/v1/auth/* handlers in handlers.go. The adapter methods deliberately
// take a context.Context (not *gin.Context) — they're called from
// internal/oauth.Handler, which doesn't expose its Gin context to keep
// internal/auth from being the wrong place to import gin types.
//
// One consequence: the SSO refresh-token row is stored without device_name,
// IP, or user-agent. Those columns are nullable; the missing metadata is the
// trade-off for the cleaner adapter signature.
//
// An earlier version of this comment claimed "/auth/refresh stamps them on
// first use". BOTH halves of that were false and it cost every SSO user their
// session (#3290). Refresh must READ the row before it could stamp anything,
// and the read is exactly what the NULLs broke — the recovery path was
// circular. No writer anywhere UPDATEs these columns on an existing row;
// rotation INSERTs a NEW row carrying real ip_address / user_agent /
// machine_id taken from the refresh request, while device_name is copied
// forward and therefore stays "" for the life of the lineage.
//
// Every reader coalesces these to "" — see signalMatch in signal.go for the
// equality convention that governs comparing them. Closing the divergence at
// the source (stamping real metadata here) is tracked separately.

// SSOIdentityLink is the provider identity CompleteLink must persist with its
// epoch-bound session mint.
type SSOIdentityLink struct {
	Provider       string
	ProviderIssuer string
	ProviderUserID string
	ProviderEmail  string
	IsRelayEmail   bool
}

type ssoMintUserState struct {
	noEmail         bool
	emailVerified   bool
	credentialEpoch sql.NullString
}

// ssoLinkProof can only be constructed after MFA.Verify has claimed a signed
// sso_link challenge and CompleteSSOLink has consumed its matching pending JTI.
type ssoLinkProof struct{ verifiedMethod string }

// IssueAccessAndRefresh mints an access token and a refresh token for the
// given userID, persisting the refresh-token hash and returning its session ID.
// Used by internal/oauth.Handler when an SSO sign-in succeeds.
//
// Reads users.email_verified so the access-token claim reflects current
// state — SSO users are always email-verified at INSERT time (provider
// asserts email_verified=true; the Callback handler refuses otherwise),
// but we re-read in case the user later flips a flag via a recovery flow.
// #2450: the locked read and the refresh INSERT run in ONE transaction holding
// the users row FOR NO KEY UPDATE — the same lock the four destructive resets
// (ChangePassword / ReplaceMyKeys / RecoveryResetPassword /
// RecoveryResetAccount) and a primary email change take. The unbound
// provider-assertion path relies on that lock to order itself with resets.
// CompleteLink captures the password's verified epoch and uses
// IssueAccessAndRefreshBound to compare it inside this same transaction before
// minting.
//
// Scope boundary: a lock only orders actors that take it. The standalone bulk
// revocation flows in #2457 and #2460 now take this same user-row lock through
// RevokeAllRefreshTokens; destructive flows already holding it retain atomic
// sweeps. Provider-assertion SSO carries no separately-authorized epoch, while
// CompleteLink compares its separately-authorized password epoch under this lock.
//
// Before this the epoch SELECT and the INSERT were two unfenced statements with
// a Redis round trip between them, so a reset could bulk-revoke, commit, and
// still leave this row un-swept and live — rotateAndRespond would then rotate it
// into a fully valid post-reset session derived from pre-reset authorization
// (CWE-367 -> CWE-613). handlers.go's generateTokenPair comment already named
// SSO as a flow that must not mint unfenced; this is that fix. The unlocked
// `disabled` read had the identical shape and is closed by the same change.
func (h *Handler) IssueAccessAndRefresh(ctx context.Context, userID string) (accessToken, refreshToken, sessionID string, err error) {
	return h.issueAccessAndRefresh(ctx, userID, nil, nil, nil, nil)
}

// IssueAccessAndRefreshWithoutMFA mints a session for a sign-in that owed no MFA
// when users.mfa_enabled_at read mfaSeen. It returns ErrMFARequired if MFA was
// turned on since.
func (h *Handler) IssueAccessAndRefreshWithoutMFA(ctx context.Context, userID string, mfaSeen sql.NullTime) (accessToken, refreshToken, sessionID string, err error) {
	return h.issueAccessAndRefresh(ctx, userID, nil, nil, nil, h.noMFAEnabledSince(userID, mfaSeen))
}

// IssueAccessAndRefreshBound mints a session only when the credential epoch
// remains the one under which the caller authorized the request.
func (h *Handler) IssueAccessAndRefreshBound(ctx context.Context, userID, expectedEpoch string, identity SSOIdentityLink) (accessToken, refreshToken, sessionID string, err error) {
	return h.issueAccessAndRefresh(ctx, userID, &expectedEpoch, &identity, nil, nil)
}

// ResolveTier resolves the user's entitlement tier outside a DB transaction.
func (h *Handler) ResolveTier(ctx context.Context, userID string) string {
	return h.entCache.GetTier(ctx, userID)
}

// IssueAccessAndRefreshWithHook mints an SSO session while running txHook
// inside the same transaction after lockMintUserTx confirms the user is active,
// not disabled, and has trust_sso_security enabled (Self-Hosted#115
// existing-account SSO fallback consumption).
func (h *Handler) IssueAccessAndRefreshWithHook(ctx context.Context, userID string, txHook func(ctx context.Context, tx *sql.Tx) error) (accessToken, refreshToken, sessionID string, err error) {
	validator := func(txCtx context.Context, tx *sql.Tx) error {
		var trustSSO bool
		if err := tx.QueryRowContext(txCtx, `SELECT trust_sso_security FROM users WHERE id = $1`, userID).Scan(&trustSSO); err != nil {
			return ErrMFAProofUnavailable
		}
		if !trustSSO {
			return ErrMFARequired
		}
		if txHook != nil {
			return txHook(txCtx, tx)
		}
		return nil
	}
	return h.issueAccessAndRefresh(ctx, userID, nil, nil, nil, validator)
}

// IssueAccessAndRefreshWithoutMFAWithHook mints an SSO session that owed no MFA
// when users.mfa_enabled_at read mfaSeen, then runs txHook inside the same
// locked transaction (Self-Hosted#115 existing-account SSO fallback when
// trust_sso_security is false and no MFA factor is enrolled).
func (h *Handler) IssueAccessAndRefreshWithoutMFAWithHook(ctx context.Context, userID string, mfaSeen sql.NullTime, txHook func(ctx context.Context, tx *sql.Tx) error) (accessToken, refreshToken, sessionID string, err error) {
	noMFA := h.noMFAEnabledSince(userID, mfaSeen)
	validator := func(txCtx context.Context, tx *sql.Tx) error {
		if err := noMFA(txCtx, tx); err != nil {
			return err
		}
		if txHook != nil {
			return txHook(txCtx, tx)
		}
		return nil
	}
	return h.issueAccessAndRefresh(ctx, userID, nil, nil, nil, validator)
}

// IssueAccessAndRefreshTx mints an SSO session inside an existing transaction
// so new-account creation, invite consumption, and session creation commit or
// roll back together (Self-Hosted#115).
func (h *Handler) IssueAccessAndRefreshTx(ctx context.Context, tx *sql.Tx, userID, tier string) (accessToken, refreshToken, sessionID string, err error) {
	userAuthority, err := lockMintUserTx(ctx, tx, userID)
	if err != nil {
		return "", "", "", err
	}
	userState, err := h.lockSSOMintUser(ctx, tx, userID, nil, false, nil, false)
	if err != nil {
		return "", "", "", err
	}
	family, err := loginfamily.CreateFamilyTx(ctx, tx, userAuthority, userState.credentialEpoch.String)
	if err != nil {
		return "", "", "", err
	}
	return h.mintSSOSessionTx(ctx, tx, family, userID, tier, userState)
}

// mintSSOSessionTx signs the access token and stores the refresh token of a new
// SSO session. The caller has locked the user and created the family in tx.
func (h *Handler) mintSSOSessionTx(ctx context.Context, tx *sql.Tx, family loginfamily.LiveFamily, userID, tier string, userState ssoMintUserState) (accessToken, refreshToken, sessionID string, err error) {
	// tokenID first so the access token carries it as the sid claim (#2201).
	tokenID := uuid.New().String()
	prepared, err := prepareFamilyAccessTxWithOpts(ctx, tx, family, familyAccessOpts{
		sid: tokenID, emailVerified: userState.emailVerified, noEmail: userState.noEmail, tier: tier, primaryAuth: true,
	})
	if err != nil {
		return "", "", "", err
	}
	accessToken, err = prepared.Sign(h.jwtSecret)
	if err != nil {
		return "", "", "", fmt.Errorf("access: %w", err)
	}
	refreshToken, err = GenerateRefreshToken()
	if err != nil {
		return "", "", "", fmt.Errorf("refresh: %w", err)
	}

	tokenHash := HashRefreshToken(refreshToken)
	expiresAt := time.Now().Add(30 * 24 * time.Hour)

	// device_name / ip_address / user_agent / machine_id deliberately omitted —
	// the adapter signature is ctx-only, so there is no *gin.Context here to
	// read them from. They are stored NULL and are NEVER stamped onto this row
	// later; see the package comment above for why the previous claim that
	// /auth/refresh would stamp them was false in both halves (#3290).
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, remember_me)
		 VALUES ($1, $2, $3, $4, $5)`,
		tokenID, userID, tokenHash, expiresAt, true,
	); err != nil {
		return "", "", "", fmt.Errorf("store refresh token: %w", err)
	}

	return accessToken, refreshToken, tokenID, nil
}

func (h *Handler) issueAccessAndRefresh(ctx context.Context, userID string, expectedEpoch *string, identity *SSOIdentityLink, proof *ssoLinkProof, validator LoginProofValidator) (accessToken, refreshToken, sessionID string, err error) {
	// Resolve the tier BEFORE opening the transaction. GetTier is a Redis GET
	// that reads through to the subscriptions table on a miss, so calling it
	// under the row lock would acquire a second pool connection while this
	// handler already holds one — a pool-exhaustion hazard under load, and it
	// would extend the hold on a lock destructive resets need. The tier is only
	// a JWT claim; it needs no consistent snapshot with the locked read.
	tier := h.entCache.GetTier(ctx, userID)

	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", "", "", fmt.Errorf("begin: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback: %w", rollbackErr))
		}
	}()

	userAuthority, err := lockMintUserTx(ctx, tx, userID)
	if err != nil {
		return "", "", "", err
	}
	userState, err := h.lockSSOMintUser(ctx, tx, userID, expectedEpoch, identity != nil, proof, validator != nil)
	if err != nil {
		return "", "", "", err
	}
	if validator != nil {
		if err := validator(ctx, tx); err != nil {
			return "", "", "", err
		}
	}
	family, err := loginfamily.CreateFamilyTx(ctx, tx, userAuthority, userState.credentialEpoch.String)
	if err != nil {
		return "", "", "", err
	}
	if identity != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_sso_identities (user_id, provider, provider_issuer, provider_user_id, provider_email, is_relay_email)
			 VALUES ($1, $2, $3, $4, $5, $6)`,
			userID, identity.Provider, identity.ProviderIssuer, identity.ProviderUserID, identity.ProviderEmail, identity.IsRelayEmail,
		); err != nil {
			return "", "", "", fmt.Errorf("%w: %w", ErrSSOIdentityInsert, err)
		}
	}

	accessToken, refreshToken, sessionID, err = h.mintSSOSessionTx(ctx, tx, family, userID, tier, userState)
	if err != nil {
		return "", "", "", err
	}

	if err := tx.Commit(); err != nil {
		return "", "", "", loginfamily.NewError(loginfamily.ReasonCommitUnknown, err)
	}
	h.emitSecurityEvent(ctx, securityevent.Event{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonAuthenticationSucceeded, AuthMethod: securityevent.AuthSSO})

	return accessToken, refreshToken, sessionID, nil
}

// lockSSOMintUser reads SSO state after lockMintUserTx has acquired authority.
// Keeping this read separate gives it a fresh snapshot after the user-lock wait.
func (h *Handler) lockSSOMintUser(ctx context.Context, tx *sql.Tx, userID string, expectedEpoch *string, linking bool, proof *ssoLinkProof, phoneProof bool) (ssoMintUserState, error) {
	var state ssoMintUserState
	var disabled, passwordDisabled bool
	var methods, recoveryOnly []string
	if err := tx.QueryRowContext(ctx,
		`SELECT email_verified, COALESCE(email, '') = '', disabled, credential_epoch, password_login_disabled, mfa_methods, recovery_only_methods FROM users WHERE id = $1`, userID,
	).Scan(&state.emailVerified, &state.noEmail, &disabled, &state.credentialEpoch, &passwordDisabled, pq.Array(&methods), pq.Array(&recoveryOnly)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ssoMintUserState{}, fmt.Errorf("user %s not found", userID)
		}
		return ssoMintUserState{}, fmt.Errorf("lookup user state: %w", err)
	}
	if disabled {
		return ssoMintUserState{}, ErrAccountDisabled
	}
	if expectedEpoch == nil {
		return state, nil
	}
	if err := credepoch.MatchEpoch(state.credentialEpoch, *expectedEpoch); err != nil {
		return ssoMintUserState{}, fmt.Errorf("credential epoch: %w", err)
	}
	if !linking {
		return state, nil
	}
	if EffectivePasswordLoginDisabled(h.instanceType, passwordDisabled) {
		return ssoMintUserState{}, ErrSSOPasswordDisabled
	}
	loginMethods := ssoLoginMethods(methods, recoveryOnly)
	phoneRequired, err := h.phoneSignInRequiredTx(ctx, tx, userID)
	if err != nil {
		return ssoMintUserState{}, fmt.Errorf("read SSO phone MFA policy: %w", err)
	}
	// An explicitly recovery-only phone remains unavailable for sign-in. A
	// durable sign-in phone, however, must force a proof even though raw SMS is
	// intentionally excluded from the legacy users.mfa_methods mirror.
	phoneRequired = phoneRequired && !ssoHasMethod(recoveryOnly, "sms")
	if (len(loginMethods) > 0 || phoneRequired) && proof == nil {
		return ssoMintUserState{}, ErrMFARequired
	}
	if proof == nil {
		return state, nil
	}
	method := proof.verifiedMethod
	if method == "backup_code" {
		method = "totp"
	}
	// Raw users.mfa_methods SMS state is legacy metadata, never authority. A
	// phone proof reaches here only with a transaction-bound validator; that
	// validator verifies the durable factor, route, generation and policy.
	if method == "sms" && phoneProof {
		return state, nil
	}
	if !ssoHasMethod(loginMethods, method) {
		return ssoMintUserState{}, ErrSSOLinkProofInvalid
	}
	return state, nil
}

// Mirror mfa.GetLoginMethods on the already-locked users row. The recovery-only
// restriction lapses when it would leave the user without a sign-in factor.
func ssoLoginMethods(methods, recoveryOnly []string) []string {
	// users.mfa_methods.sms is legacy metadata. It cannot authorize an SSO
	// link; a verified durable factor reaches this path only through the
	// transaction-bound phone proof validator.
	methods = ssoWithoutMethod(methods, "sms")
	hasOtherSignInFactor := false
	for _, method := range methods {
		if (method == "totp" || method == "webauthn" || method == "email") && !ssoHasMethod(recoveryOnly, method) {
			hasOtherSignInFactor = true
			break
		}
	}
	if !hasOtherSignInFactor {
		return methods
	}
	var eligible []string
	for _, method := range methods {
		if !ssoHasMethod(recoveryOnly, method) {
			eligible = append(eligible, method)
		}
	}
	return eligible
}

func ssoWithoutMethod(methods []string, excluded string) []string {
	filtered := make([]string, 0, len(methods))
	for _, method := range methods {
		if method != excluded {
			filtered = append(filtered, method)
		}
	}
	return filtered
}

func ssoHasMethod(methods []string, candidate string) bool {
	for _, method := range methods {
		if method == candidate {
			return true
		}
	}
	return false
}

// IssueMFAChallenge mints a short-lived MFA challenge token for users with
// MFA enabled or with trust_sso_security=false. Used by
// internal/oauth.Handler.respondExistingSSO when a returning SSO user has not
// opted into "trust SSO" — they must verify a second factor before tokens
// are issued.
//
// remember_me defaults to true here — the SSO flow has no separate
// remember-me toggle (the existence of the SSO link itself implies a
// long-lived trust posture).
//
// Returns mfaEnabled=false (with all other return values zero-valued) when the
// user has trust_sso_security=FALSE but no MFA factors enrolled. The caller
// (respondExistingSSO) treats this as "fall through to direct token issuance"
// rather than "issue an unverifiable challenge token". This matches the
// password path's enrollment gate in handlers.go before handleMFAChallenge.
func (h *Handler) IssueMFAChallenge(ctx context.Context, userID string) (
	challengeToken string,
	loginMethods []string,
	recoveryOnlyMethods []string,
	webauthnOptions interface{},
	phoneOffer *PhoneMFAOffer,
	mfaEnabled bool,
	err error,
) {
	if h.mfaChecker == nil {
		return "", nil, nil, nil, nil, false, errors.New("mfa checker not wired")
	}
	// Use the error-returning login-method lookup as the enrollment gate.
	// Recovery-only methods cannot satisfy an SSO challenge and must not turn
	// an already-authorized SSO login into an unanswerable methods:[] response.
	loginMethods, err = h.primaryLoginMethods(ctx, userID)
	if err != nil {
		return "", nil, nil, nil, nil, false, fmt.Errorf("get login methods: %w", err)
	}
	if len(loginMethods) == 0 {
		return "", nil, nil, nil, nil, false, nil
	}
	allMethods, err := h.mfaChecker.GetEnabledMethods(ctx, userID)
	if err != nil {
		return "", nil, nil, nil, nil, false, fmt.Errorf("get enabled methods: %w", err)
	}
	recoveryOnlyMethods = computeRecoveryOnlyMethods(allMethods, loginMethods)

	// #2418: stamp the epoch the SSO sign-in was authorized under, so CompleteLogin
	// can refuse a completion that races a destructive reset. Fails closed — never
	// substitute "" here; CompleteLogin rejects a claimless challenge for a rotated
	// user, which would surface as a 401 at the end of the MFA flow instead of here.
	ssoEpoch, epochErr := h.readCredentialEpoch(ctx, userID)
	if epochErr != nil {
		return "", nil, nil, nil, nil, false, fmt.Errorf("read credential epoch for SSO MFA challenge: %w", epochErr)
	}

	token, jti, err := h.mfaChecker.GenerateLoginChallenge(ctx, userID, true, ssoEpoch, securityevent.AuthSSO)
	if err != nil {
		return "", nil, nil, nil, nil, false, fmt.Errorf("generate login challenge: %w", err)
	}

	// Same posture as the password login: WebAuthn is offered only with the
	// options to answer it, and a challenge nothing can answer is an error.
	offered, webauthnOptions, err := h.webAuthnLoginOffer(ctx, userID, jti, loginMethods)
	if err != nil {
		h.discardLoginChallenge(ctx, jti)
		return "", nil, nil, nil, nil, false, fmt.Errorf("offer SSO MFA methods: %w", err)
	}
	phoneOffer, offered, err = h.phoneChallengeOffer(ctx, userID, jti, offered, false)
	if err != nil {
		h.discardLoginChallenge(ctx, jti)
		return "", nil, nil, nil, nil, false, fmt.Errorf("offer SSO phone MFA: %w", err)
	}
	h.emitSecurityEvent(ctx, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonChallengeRequired, AuthMethod: securityevent.AuthSSO})

	return token, offered, recoveryOnlyMethods, webauthnOptions, phoneOffer, true, nil
}

// VerifyPassword is the production binding for oauth.AuthAdapter.VerifyPassword.
// It is used by internal/oauth.Handler.CompleteLink to confirm the user owns
// the existing Concord account they're attaching an SSO identity to.
//
// Sharing /login's lockout counter is a security requirement — a brute-force
// attacker who fails CompleteLink five times must be rate-limited the same
// way they would be at /auth/login (and a /auth/login attacker who fails
// five times must be locked out of CompleteLink). The shared counter is
// keyed by email, so we look up email-by-userID before consulting it.
//
// Returns ErrAccountLocked when the lockout threshold is reached, which
// CompleteLink translates to HTTP 423 Locked. A wrong value in the form of an
// auth text for a legacy account also matches splitcredential.ErrUpgradeRequired.
func (h *Handler) VerifyPassword(ctx context.Context, userID, password string) (string, error) {
	var passwordHash string
	var credentialEpoch sql.NullString
	var split bool
	if err := h.db.QueryRowContext(ctx,
		`SELECT password_hash, credential_epoch, credential_protocol = $2 FROM users WHERE id = $1`, userID, splitcredential.Protocol,
	).Scan(&passwordHash, &credentialEpoch, &split); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrInvalidCredentials
		}
		return "", fmt.Errorf("lookup user: %w", err)
	}

	err := h.guessUnderLockout(ctx, userID, func() (bool, error) { return VerifyPassword(password, passwordHash) })
	if errors.Is(err, ErrInvalidCredentials) && !split && splitcredential.ValidAuth(password) {
		err = errors.Join(err, splitcredential.ErrUpgradeRequired)
	}
	if err != nil {
		return "", err
	}
	return credentialEpoch.String, nil
}

// guessUnderLockout runs one check of a signed-in account's secret under the
// lockout that /auth/login uses.
func (h *Handler) guessUnderLockout(ctx context.Context, userID string, check func() (bool, error)) error {
	// Count the guess before the (relatively expensive) Argon2id check, in
	// one atomic step with the lockout check. A locked account short-circuits
	// here, and a burst of concurrent guesses cannot all pass before any
	// failure is recorded.
	allowed, err := h.reserveLoginAttempt(ctx, CanonicalUserLockoutKey(userID))
	if err != nil {
		return fmt.Errorf("reserve login attempt: %w", err)
	}
	if !allowed {
		return ErrAccountLocked
	}

	valid, err := check()
	if err != nil {
		return fmt.Errorf("verify password: %w", err)
	}
	if !valid {
		// The guess was counted above; lock if it reached the threshold. The
		// threshold-reaching request still gets invalid credentials and the
		// FOLLOWING request sees ErrAccountLocked, matching /auth/login.
		if err := h.recordCheckedFailure(ctx, CanonicalUserLockoutKey(userID)); err != nil {
			h.emitSecurityEvent(ctx, securityevent.Event{
				EventType:  securityevent.EventDependency,
				Outcome:    securityevent.OutcomeDegraded,
				Severity:   securityevent.SeverityMedium,
				ReasonCode: securityevent.ReasonDependencyUnavailable,
			})
		}
		return ErrInvalidCredentials
	}

	// Successful verify clears the counter — same posture as /auth/login.
	if err := h.clearLoginAttempts(ctx, CanonicalUserLockoutKey(userID)); err != nil {
		h.emitSecurityEvent(ctx, securityevent.Event{
			EventType:  securityevent.EventDependency,
			Outcome:    securityevent.OutcomeDegraded,
			Severity:   securityevent.SeverityMedium,
			ReasonCode: securityevent.ReasonDependencyUnavailable,
		})
	}
	return nil
}

// HashPassword adapts the package-level HashPassword to the
// oauth.AuthAdapter signature. Argon2id is a CPU-bound operation with no
// I/O, so the ctx is unused.
func (h *Handler) HashPassword(_ context.Context, password string) (string, error) {
	return HashPassword(password)
}

// ValidateUsername delegates to the package-level ValidateUsername — the
// charset / reserved-word / profanity gate that's shared with the password-
// path registration. Exposed on *Handler so internal/oauth can call through
// the AuthAdapter without importing internal/auth's free functions.
func (h *Handler) ValidateUsername(username string) error {
	return ValidateUsername(username)
}

// NormalizeUsername delegates to the package-level NormalizeUsername (lowercase
// fold) so the SSO registration path stores usernames identically to the
// password path (#1931). Exposed on *Handler for the same import-cycle-avoidance
// reason as ValidateUsername.
func (h *Handler) NormalizeUsername(username string) string {
	return NormalizeUsername(username)
}

// ValidatePasswordStrength delegates to the package-level
// ValidatePasswordStrength — length bounds (≥12, ≤128) and char-class
// diversity (≥3 of upper/lower/digit/special). Same delegation rationale as
// ValidateUsername.
func (h *Handler) ValidatePasswordStrength(password string) error {
	return ValidatePasswordStrength(password)
}
