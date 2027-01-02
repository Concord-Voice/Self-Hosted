// Package auth provides authentication and authorization functionality including user registration and login.
package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/attestation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/devicerecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/managedredis"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// refreshTokenHeader carries the refresh token for non-cookie clients.
const refreshTokenHeader = "X-Refresh-Token" //nolint:gosec // G101: header name, not a credential

// SessionDisconnector allows forcefully disconnecting WebSocket connections.
// Defined as an interface to avoid an import cycle (websocket imports auth).
// DisconnectUser is the user-wide kill for theft, where no family is terminal
// yet; DisconnectFamilyContext is the exact post-commit revocation fence.
type SessionDisconnector interface {
	DisconnectUser(userID uuid.UUID)
	loginfamily.FamilyCloser
}

// RecoveryClaims contains the user_id extracted from a validated recovery token.
type RecoveryClaims struct {
	RecoveryFactor string // Set only from a verified recovery-purpose JWT.
	// RecoveryProofID identifies a compound email-and-phone recovery ceremony.
	// Empty retains the established email or inline-factor recovery token shape.
	RecoveryProofID string
	// RecoveryPhoneFactorID and RecoveryPhoneFactorRevision are signed
	// provenance from the phone proof that the MFA policy checks again under the
	// users lock before every recovery-token consumer acts.
	RecoveryPhoneFactorID       string
	RecoveryPhoneFactorRevision string
	UserID                      string
	JTI                         string
	ExpiresAt                   time.Time // Verified JWT expiry; only the device ceremony uses this lifetime.
	// CredentialEpoch is the users.credential_epoch the token was issued
	// against; empty means the account had never rotated.
	CredentialEpoch string
	// EpochBound is set only by ValidateRecoveryToken after it verified a
	// recovery_v3 token. ValidateRecoveryClaimsTx refuses claims without it, so
	// a hand-built or zero-value RecoveryClaims authorizes nothing.
	EpochBound bool
}

// ErrRecoveryPolicyUnavailable means current recovery policy could not be evaluated.
var ErrRecoveryPolicyUnavailable = errors.New("recovery policy unavailable")

// ErrRecoveryProofInvalid rejects a verified factor that no longer meets current policy.
var ErrRecoveryProofInvalid = errors.New("recovery proof does not satisfy policy")

// ErrMFAProofUnavailable means the terminal MFA proof cannot be revalidated.
// A caller must not mint a session while it cannot establish the proof's current
// authority, including a disabled phone provider generation.
var ErrMFAProofUnavailable = errors.New("mfa proof unavailable")

// ErrMFAProofInvalid rejects a terminal MFA proof that no longer belongs to the
// requested user, challenge, factor revision, or credential epoch.
var ErrMFAProofInvalid = errors.New("mfa proof invalid")

// LoginProofValidator is invoked inside the authoritative session-mint
// transaction after the users-row lock and credential-epoch fence. It is the
// only place an external-factor approval may become session authority.
type LoginProofValidator func(context.Context, *sql.Tx) error

// MFAChecker checks if a user has MFA enabled and returns their methods.
// Defined as an interface to avoid circular imports (mfa imports auth).
type MFAChecker interface {
	IsEnabled(ctx context.Context, userID string) bool
	GetEnabledMethods(ctx context.Context, userID string) ([]string, error)
	// GetLoginMethods returns methods eligible for login (excludes recovery-only methods).
	GetLoginMethods(ctx context.Context, userID string) ([]string, error)
	// GetRecoveryMethods returns additional reserved factors after email proof.
	GetRecoveryMethods(ctx context.Context, userID string) ([]string, error)
	GenerateRecoveryChallenge(ctx context.Context, userID, verifiedEmail string) (token string, jti string, err error)
	// GenerateLoginChallenge creates a challenge token for the two-step login flow.
	// Returns the signed JWT and the JTI. Stores remember_me in Redis keyed by JTI.
	// credEpoch is the user's durable credential epoch at authorization time (#2418);
	// CompleteLogin re-checks it before minting, so an unstamped challenge is refused
	// for any user who has rotated. primaryAuthMethod is the server-authenticated
	// password, SSO, or session path whose provenance must survive MFA completion.
	GenerateLoginChallenge(ctx context.Context, userID string, rememberMe bool, credEpoch string, primaryAuthMethod securityevent.AuthMethod) (token string, jti string, err error)
	// GenerateSSOLinkChallenge signs a login-purpose MFA challenge whose only
	// completion authority is the pending SSO identity bound to its JTI.
	GenerateSSOLinkChallenge(ctx context.Context, userID, credEpoch string) (token string, jti string, err error)
	// GenerateUpgradeChallenge creates a challenge token for pre-MFA sessions that
	// need to verify MFA before continuing. The signed challenge is bound to the
	// refresh session that requested it.
	GenerateUpgradeChallenge(ctx context.Context, userID, refreshSessionID string) (token string, jti string, err error)
	// BeginWebAuthnLogin starts a WebAuthn assertion ceremony and stores session data
	// in Redis keyed by the challenge JTI. Returns credential request options for the client.
	// Returns nil options if user has no WebAuthn credentials.
	BeginWebAuthnLogin(ctx context.Context, userID, jti string) (options interface{}, err error)
	// IssueRecoveryTokenTx locks the users row, re-evaluates recovery policy for
	// verifiedFactor and mints a RecoveryTokenTTL token stamped with the
	// credential epoch read under that lock. Errors wrap ErrRecoveryProofInvalid
	// or ErrRecoveryPolicyUnavailable when policy refused or could not be read.
	IssueRecoveryTokenTx(ctx context.Context, tx *sql.Tx, userID, verifiedFactor string) (token string, jti string, err error)
	// ValidateRecoveryToken validates a recovery-purpose JWT and returns the claims.
	ValidateRecoveryToken(ctx context.Context, tokenString string) (*RecoveryClaims, error)
	ValidateRecoveryClaimsTx(ctx context.Context, tx *sql.Tx, claims *RecoveryClaims) error
}

// PhoneMFAOffer is the account-specific, non-secret phone delivery choice for
// a single MFA challenge. The MFA service derives it from the durable factor
// and current route consent. It never contains a phone number or provider
// state.
type PhoneMFAOffer struct {
	MaskedDestination string   `json:"masked_destination"`
	Routes            []string `json:"routes"`
}

// primaryLoginMethodsReader is intentionally optional so existing MFAChecker
// implementations and test doubles retain the conservative legacy surface.
// The production MFA handler uses it to offer a durable, provider-enabled SMS
// factor on primary login and SSO flows only; refresh and upgrade continue to
// call GetLoginMethods and can never accept phone proof.
type primaryLoginMethodsReader interface {
	GetPrimaryLoginMethods(ctx context.Context, userID string) ([]string, error)
}

// nonPrimaryLoginMethodsReader reports factors usable by refresh and upgrade
// ceremonies. A durable sign-in phone factor deliberately has no such
// ceremony: it must produce an error rather than be silently treated as no MFA.
type nonPrimaryLoginMethodsReader interface {
	GetNonPrimaryLoginMethods(ctx context.Context, userID string) ([]string, error)
}

// phoneSignInPolicyReader checks a durable phone factor under the caller's
// already-held users-row lock. It is optional so legacy test doubles remain
// valid; the production MFA handler provides it.
type phoneSignInPolicyReader interface {
	PhoneSignInRequiredTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error)
}

// phoneChallengeOfferReader is optional so existing MFAChecker implementations
// and test doubles retain their conservative legacy behavior. The production
// MFA handler supplies an offer only for an already-offered SMS factor.
type phoneChallengeOfferReader interface {
	PhoneChallengeOffer(ctx context.Context, userID, jti string, recovery bool) (*PhoneMFAOffer, error)
}

func (h *Handler) phoneChallengeOffer(ctx context.Context, userID, jti string, offered []string, recovery bool) (*PhoneMFAOffer, []string, error) {
	if !containsMethod(offered, "sms") && !containsMethod(offered, "email_phone") {
		return nil, offered, nil
	}
	reader, ok := h.mfaChecker.(phoneChallengeOfferReader)
	if !ok {
		return nil, offered, nil
	}
	offer, err := reader.PhoneChallengeOffer(ctx, userID, jti, recovery)
	if err != nil {
		return nil, nil, fmt.Errorf("read phone MFA challenge offer: %w", err)
	}
	if offer != nil && offer.MaskedDestination != "" && len(offer.Routes) > 0 {
		return offer, offered, nil
	}

	withoutPhone := make([]string, 0, len(offered)-1)
	for _, method := range offered {
		if method != "sms" && method != "email_phone" {
			withoutPhone = append(withoutPhone, method)
		}
	}
	if recovery || len(withoutPhone) == 0 {
		return nil, nil, errors.New("phone MFA offer unavailable")
	}
	return nil, withoutPhone, nil
}

func (h *Handler) primaryLoginMethods(ctx context.Context, userID string) ([]string, error) {
	if reader, ok := h.mfaChecker.(primaryLoginMethodsReader); ok {
		return reader.GetPrimaryLoginMethods(ctx, userID)
	}
	return h.mfaChecker.GetLoginMethods(ctx, userID)
}

func (h *Handler) nonPrimaryLoginMethods(ctx context.Context, userID string) ([]string, error) {
	if reader, ok := h.mfaChecker.(nonPrimaryLoginMethodsReader); ok {
		return reader.GetNonPrimaryLoginMethods(ctx, userID)
	}
	return h.mfaChecker.GetLoginMethods(ctx, userID)
}

func (h *Handler) phoneSignInRequiredTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	reader, ok := h.mfaChecker.(phoneSignInPolicyReader)
	if !ok {
		return false, nil
	}
	return reader.PhoneSignInRequiredTx(ctx, tx, userID)
}

const (
	// maxUserAgentLength limits User-Agent storage to reduce metadata footprint.
	maxUserAgentLength = 256

	errMsgInvalidRequestBody     = "Invalid request body"
	errMsgFailedStartTransaction = "Failed to start transaction"
	errMsgFailedRollbackTx       = "Failed to rollback transaction"
	errMsgFailedCreateAccount    = "Failed to create account"
	errMsgVerificationSendFailed = "Failed to send verification code; please retry"
	errMsgLoginFailed            = "Login failed"
	errMsgMFAUnavailable         = "Two-factor verification is unavailable right now. Try again."
	errMsgInvalidCredentials     = "Invalid credentials"   //nolint:gosec // G101 false positive: error message text, not a credential
	errMsgInvalidRefreshToken    = "Invalid refresh token" //nolint:gosec // G101 false positive: error message text, not a credential

	errFailedCommitTransaction           = "Failed to commit transaction"
	errInvalidExpiredRecoveryCode        = "Invalid or expired recovery code"
	errRecoveryVerificationFailed        = "Recovery verification failed"
	errRecoveryNotConfigured             = "Recovery not configured"
	errInvalidExpiredRecoveryToken       = "Invalid or expired recovery token" //nolint:gosec // G101 false positive: error message, not a credential
	errFailedResetPwd                    = "Failed to reset password"          //nolint:gosec // G101 false positive: error message, not a credential
	errFailedResetAccount                = "Failed to reset account"
	errFailedCreateRecoveryRequest       = "Failed to create recovery request"
	errFailedCreateSocialRecoveryRequest = "Failed to create social recovery request"
	bearerPrefix                         = "Bearer "

	// HTTP header names
	headerMachineID  = "X-Machine-Id"
	headerUserAgent  = "User-Agent"
	headerDeviceName = "X-Device-Name"

	// Additional error messages
	errMsgRefreshFailed      = "Refresh failed"
	errMsgFailedAccessToken  = "Failed to generate access token"
	errMsgFailedRefreshToken = "Failed to generate refresh token"

	// Redis key patterns
	redisKeyLoginLockout = "login_lockout:%s"
)

// truncateUserAgent limits the User-Agent string to maxUserAgentLength.
func truncateUserAgent(ua string) string {
	if len(ua) > maxUserAgentLength {
		return ua[:maxUserAgentLength]
	}
	return ua
}

// nilIfEmpty returns nil for empty strings (maps to SQL NULL) or the string pointer.
func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// SetRefreshCookie sets a refresh_token cookie with secure defaults
// (HttpOnly + SameSite=Lax + Secure when TLS is detected). Exported so
// internal/oauth's SSO handlers can attach the same cookie attributes when
// they issue a session via the AuthAdapter — keeping cookie semantics
// uniform across both /auth/login and /auth/sso/* code paths.
func SetRefreshCookie(c *gin.Context, value string, maxAge int) {
	secure := c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https"
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("refresh_token", value, maxAge, "/", "", secure, true)
}

// Handler handles authentication-related requests including registration and login.
type Handler struct {
	db                  *sql.DB
	redis               *redis.Client
	recoveryWatchClient func(context.Context) (*redis.Client, error)
	log                 *logger.Logger
	jwtSecret           string
	instanceType        string
	hub                 SessionDisconnector
	presenceHistory     *presencehistory.Service
	mfaChecker          MFAChecker
	defaultMethodReader DefaultMethodReader
	emailSvc            *email.Service
	recoveryMail        recoveryMailer
	// recoveryLegacyCodeOff: every recovery email carries a key (RECOVERY_LEGACY_CODE=false).
	// The zero value keeps the code, so a hand-built Handler cannot strand old clients.
	recoveryLegacyCodeOff     bool
	pending                   *PendingRepo
	serviceInvites            *serviceinvites.Service
	entCache                  *entitlements.Cache
	credFence                 *credepoch.Fence
	keyBroadcaster            keyrotation.Broadcaster
	initialDistributorChecker keyrotation.InitialDistributorChecker
	securityEvents            securityevent.Emitter
	requireMFAAtSignup        bool
	emailPolicy               string
	agePolicy                 string
	theftRetryMu              sync.Mutex
	theftRetries              map[string][]*tokenTheftRetryTask
	recoveryQueue             chan recoveryJob
	recoveryQueueMu           sync.RWMutex
	recoveryWorkers           sync.WaitGroup
	recoveryDeliveries        sync.WaitGroup
	recoveryAbort             chan struct{}
	recoveryAbortOnce         sync.Once
	recoveryInflightMu        sync.Mutex
	recoveryInflight          map[*recoveryDelivery]struct{}
	recoveryDrainTimeout      time.Duration
	recoveryWorkersOnce       sync.Once
	recoveryQueueClosed       bool
	recoveryProcess           func(recoveryJob)
}

type tokenTheftRetryTask struct {
	needsEnqueue bool
	releaseDeny  func()
}

// SetManagedRedisRecovery gives sticky recovery operations a fresh authenticated
// client per attempt; go-redis's pinned streaming sticky transaction path panics.
// Call once during router setup, before requests start.
func (h *Handler) SetManagedRedisRecovery(runtime *managedredis.Runtime, endpoint string, tlsConfig *tls.Config) {
	h.recoveryWatchClient = database.NewRecoveryWatchClientFactory(runtime, endpoint, tlsConfig)
}

// SetServiceInvites attaches the service-admission invite service for
// self-hosted deployments (Self-Hosted#115). Call once during router setup.
func (h *Handler) SetServiceInvites(svc *serviceinvites.Service) {
	h.serviceInvites = svc
	if h.pending != nil {
		h.pending.SetServiceInvites(svc)
	}
}

// SetAuthorityConfigured makes sign-up write the registration marker, so an
// account created while the authority client is configured may enroll its key
// with the account authority after sign-in. Call once during router setup.
func (h *Handler) SetAuthorityConfigured(on bool) {
	h.pending.authorityConfigured = on
}

// SetSecurityEvents injects bounded Nightwatch telemetry without widening this
// high-fanout constructor. Telemetry never changes the authentication result.
func (h *Handler) SetSecurityEvents(events securityevent.Emitter) {
	if events == nil {
		events = securityevent.Discard
	}
	h.securityEvents = events
}

func (h *Handler) emitSecurityEvent(ctx context.Context, event securityevent.Event) {
	if h.securityEvents != nil {
		h.securityEvents.Emit(ctx, event)
	}
}

func (h *Handler) emitHTTPEvent(c *gin.Context, event securityevent.Event) {
	h.emitSecurityEvent(c.Request.Context(), event)
	middleware.MarkNightwatchHandled(c)
}

// loginInvalidCredentialsEvent is deliberately shared by the unknown-user and
// wrong-password branches. Their serialized telemetry must remain identical so
// the event stream cannot become an account-enumeration oracle.
func loginInvalidCredentialsEvent() securityevent.Event {
	return securityevent.Event{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonInvalidCredentials, AuthMethod: securityevent.AuthPassword, RouteTemplate: securityevent.RouteAuthLogin}
}

func recoveryInvalidCredentialsEvent() securityevent.Event {
	return securityevent.Event{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonInvalidCredentials, AuthMethod: securityevent.AuthRecovery, RouteTemplate: securityevent.RouteRecoveryVerifyCode}
}

func accountDisabledEvent() securityevent.Event {
	return securityevent.Event{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonAccountDisabled, AuthMethod: securityevent.AuthPassword, RouteTemplate: securityevent.RouteAuthLogin}
}

func accountLockedEvent() securityevent.Event {
	return securityevent.Event{EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonAccountLocked, AuthMethod: securityevent.AuthPassword, RouteTemplate: securityevent.RouteAuthLogin}
}

// SetCredentialFence injects the per-user credential-epoch fence (#2201).
// The recovery reset flows FAIL CLOSED (503) when it is absent — a destructive
// credential flow must never silently skip epoch rotation.
func (h *Handler) SetCredentialFence(f *credepoch.Fence) {
	h.credFence = f
}

// SetKeyRevocationBroadcaster wires committed theft rotations to WebSocket clients.
func (h *Handler) SetKeyRevocationBroadcaster(broadcaster keyrotation.Broadcaster) {
	h.keyBroadcaster = broadcaster
}

// SetInitialDistributorChecker wires fresh channel-VIEW checks into theft-triggered rotations.
func (h *Handler) SetInitialDistributorChecker(checker keyrotation.InitialDistributorChecker) {
	h.initialDistributorChecker = checker
}

// ErrContinuationEpochAdvanced signals that a concurrent destructive credential
// flow advanced the user's epoch between the caller's committed rotation and
// this best-effort continuation mint — so no pair is issued (#2201). The caller
// drops the continuation pair and the client re-authenticates.
var ErrContinuationEpochAdvanced = errors.New("continuation epoch advanced")

// IssueTokenPair mints an access+refresh pair for the post-rotation continuation
// contract (#2201), BOUND to expectedEpoch — the epoch the caller's destructive
// flow just committed. Called AFTER that flow's transaction commits, it locks the
// user row FOR NO KEY UPDATE and refuses to mint if a SECOND destructive flow
// advanced the epoch in the window between the caller's commit and this mint
// (else the earlier request would receive a live pair the later flow meant to
// terminate — the same "mint reads the current epoch without a lock" gap the
// refresh-rotation fix closes). On advance it returns
// ErrContinuationEpochAdvanced; the access token and refresh row are minted under
// the locked epoch so the pair cannot outlive the rotation it belongs to.
func (h *Handler) IssueTokenPair(c *gin.Context, userID, expectedEpoch string) (accessToken, refreshToken, sessionID string, err error) {
	return h.issueTokenPair(c, userID, expectedEpoch, nil)
}

// IssueTokenPairWithoutNewMFA is IssueTokenPair for a flow that judged MFA when
// users.mfa_enabled_at read mfaSeen. It returns ErrMFARequired if MFA was turned
// on after that, because the session would be newer than the stamp.
func (h *Handler) IssueTokenPairWithoutNewMFA(c *gin.Context, userID, expectedEpoch string, mfaSeen sql.NullTime) (accessToken, refreshToken, sessionID string, err error) {
	return h.issueTokenPair(c, userID, expectedEpoch, h.noMFAEnabledSince(userID, mfaSeen))
}

func (h *Handler) issueTokenPair(c *gin.Context, userID, expectedEpoch string, proof LoginProofValidator) (accessToken, refreshToken, sessionID string, err error) {
	ctx := c.Request.Context()
	tier := h.entCache.GetTier(ctx, userID)
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", "", "", fmt.Errorf("begin: %w", err)
	}
	defer h.rollbackLoginMint(tx)
	userAuthority, err := lockMintUserTx(ctx, tx, userID)
	if err != nil {
		return "", "", "", err
	}

	var emailVerified, disabled bool
	var email, epoch sql.NullString
	if err = tx.QueryRowContext(ctx,
		`SELECT email_verified, email, credential_epoch, disabled FROM users WHERE id = $1`, userID,
	).Scan(&emailVerified, &email, &epoch, &disabled); err != nil {
		return "", "", "", fmt.Errorf("lookup: %w", err)
	}
	if disabled {
		return "", "", "", ErrAccountDisabled
	}
	if credepoch.MatchEpoch(epoch, expectedEpoch) != nil {
		return "", "", "", ErrContinuationEpochAdvanced
	}
	if proof != nil {
		if err = proof(ctx, tx); err != nil {
			return "", "", "", err
		}
	}

	sessionID = uuid.New().String()
	family, err := loginfamily.CreateFamilyTx(ctx, tx, userAuthority, epoch.String)
	if err != nil {
		return "", "", "", err
	}
	prepared, err := prepareFamilyAccessTxWithOpts(ctx, tx, family, familyAccessOpts{
		sid:           sessionID,
		emailVerified: emailVerified,
		noEmail:       email.String == "",
		tier:          tier,
		primaryAuth:   true,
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
	if _, err = tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, device_name, ip_address, user_agent, expires_at, remember_me, machine_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		sessionID, userID, HashRefreshToken(refreshToken), c.GetHeader(headerDeviceName),
		c.ClientIP(), truncateUserAgent(c.GetHeader(headerUserAgent)),
		time.Now().Add(30*24*time.Hour), true, nilIfEmpty(c.GetHeader(headerMachineID)),
	); err != nil {
		return "", "", "", fmt.Errorf("store: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return "", "", "", loginfamily.NewError(loginfamily.ReasonCommitUnknown, err)
	}
	return accessToken, refreshToken, sessionID, nil
}

// NewHandler creates a new authentication handler.
func NewHandler(db *sql.DB, redisClient *redis.Client, log *logger.Logger, jwtSecret string, hub SessionDisconnector) *Handler {
	return NewHandlerForInstance(db, redisClient, log, jwtSecret, hub, "")
}

// NewHandlerForInstance creates a new authentication handler with the
// deployment mode used for native login policy and JWT tier claims.
func NewHandlerForInstance(db *sql.DB, redisClient *redis.Client, log *logger.Logger, jwtSecret string, hub SessionDisconnector, instanceType string) *Handler {
	h := &Handler{
		db:             db,
		redis:          redisClient,
		log:            log,
		jwtSecret:      jwtSecret,
		instanceType:   config.NormalizeInstanceType(instanceType),
		hub:            hub,
		pending:        NewPendingRepo(db),
		entCache:       entitlements.NewCacheForInstance(redisClient, db, instanceType),
		securityEvents: securityevent.Discard,
		recoveryQueue:  make(chan recoveryJob, recoveryQueueCapacity),
	}
	h.recoveryProcess = h.processRecoveryBegin
	h.recoveryAbort = make(chan struct{})
	h.recoveryInflight = make(map[*recoveryDelivery]struct{})
	h.recoveryDrainTimeout = recoveryDrainTimeout
	return h
}

// SetPresenceHistory injects the concrete service shared with users writers,
// acknowledged delivery, reconciliation, and reconnect snapshots.
func (h *Handler) SetPresenceHistory(service *presencehistory.Service) {
	h.presenceHistory = service
}

// SetRecoveryLegacyCode sets whether clients may still request and submit a
// 6-digit recovery code.
func (h *Handler) SetRecoveryLegacyCode(enabled bool) {
	h.recoveryLegacyCodeOff = !enabled
}

// SetEmailService sets the email service (called after initialization to avoid circular deps).
func (h *Handler) SetEmailService(svc *email.Service) {
	h.emailSvc = svc
	if svc != nil {
		h.recoveryMail = svc
	}
}

// SetMFAChecker sets the MFA checker (called after both handlers are initialized to break circular init).
func (h *Handler) SetMFAChecker(checker MFAChecker) {
	h.mfaChecker = checker
}

type passkeyLoginTokenVerifier interface {
	VerifyPasskeyLoginToken(ctx context.Context, rawToken, expectedUserID, expectedEpoch string) error
}

// SetRequireMFAAtSignup configures whether newly promoted accounts start with
// setup_completed_at = NULL (#110).
func (h *Handler) SetRequireMFAAtSignup(required bool) {
	h.requireMFAAtSignup = required
	if h.pending != nil {
		h.pending.SetRequireMFAAtSignup(required)
	}
}

// DefaultMethodReader returns the advisory default_method for an MFA challenge
// that offers these methods, or "" for none. Production wires
// stepup.DefaultMethodReader in router.go; internal/auth cannot import
// internal/stepup, which imports this package (MFA picker spec §2).
type DefaultMethodReader func(ctx context.Context, userID string, offered []string) (string, error)

// SetDefaultMethodReader wires the challenges' default_method source. A nil
// reader (the zero value, as in every test that builds a bare Handler) omits
// the field.
func (h *Handler) SetDefaultMethodReader(read DefaultMethodReader) {
	h.defaultMethodReader = read
}

// ChallengeDefaultMethod is the advisory default_method for a login, refresh
// or SSO challenge offering these methods, or "" to omit the field. It never
// fails a challenge: like the recovery-only hint, a failed read emits a
// restricted dependency observation and the field is left off. The value itself
// is never logged, because it is derived
// from how recently each factor was used.
func (h *Handler) ChallengeDefaultMethod(ctx context.Context, userID string, offered []string) string {
	if h.defaultMethodReader == nil {
		return ""
	}
	method, err := h.defaultMethodReader(ctx, userID, offered)
	if err != nil {
		h.emitSecurityEvent(ctx, securityevent.Event{
			EventType:  securityevent.EventDependency,
			Outcome:    securityevent.OutcomeDegraded,
			Severity:   securityevent.SeverityMedium,
			ReasonCode: securityevent.ReasonDependencyUnavailable,
		})
		return ""
	}
	return method
}

// RegisterRequest represents registration payload
type RegisterRequest struct {
	Email             string `json:"email"`
	Username          string `json:"username" binding:"required,min=3,max=50"`
	Password          string `json:"password" binding:"required"` // #nosec G117 -- False positive: request field, not stored secret
	AgeConfirmation   bool   `json:"age_confirmation"`
	AgeAcknowledged   bool   `json:"age_acknowledged"`
	TermsAccepted     bool   `json:"terms_accepted"`
	PrivacyAccepted   bool   `json:"privacy_accepted"`
	PublicKey         string `json:"public_key" binding:"required"`          // base64 encoded SPKI
	WrappedPrivateKey string `json:"wrapped_private_key" binding:"required"` // base64 encoded
	KeyDerivationSalt string `json:"key_derivation_salt" binding:"required"` // base64 encoded
	KeyDerivationAlg  string `json:"key_derivation_alg"`                     // splitcredential.LegacyAlg, also when omitted
	ServiceInviteCode string `json:"service_invite_code"`                    // required on self-hosted instances (#115)

	// With a descriptor, Password is the auth text for it. PendingAuth is the
	// auth text for the descriptor of the pending sign-up that this one repeats.
	CredentialDescriptor string `json:"credential_descriptor"`
	PendingAuth          string `json:"pending_auth"`
}

const (
	maxRegisterRequestBytes    = 64 * 1024
	maxRegisterPublicKeyBytes  = 1024
	maxRegisterWrappedKeyBytes = MaxWrappedPrivateKeyDecoded
	maxRegisterSaltBytes       = MaxKeyDerivationSaltDecoded
)

var errRegisterBodyTooLarge = errors.New("registration body too large")

func bindRegisterRequest(c *gin.Context, req *RegisterRequest) error {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRegisterRequestBytes)
	if err := c.ShouldBindBodyWithJSON(req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errRegisterBodyTooLarge
		}
		return err
	}
	body, ok := c.Get(gin.BodyBytesKey)
	raw, isBytes := body.([]byte)
	if !ok || !isBytes || !json.Valid(raw) {
		return errors.New("invalid registration JSON")
	}
	return nil
}

// LoginRequest represents login payload
type LoginRequest struct {
	Identifier   string `json:"identifier"`
	Email        string `json:"email"`
	Password     string `json:"password"`      // #nosec G117 -- False positive: request field, not stored secret
	RememberMe   *bool  `json:"remember_me"`   // nil defaults to true for backward compat
	PasskeyToken string `json:"passkey_token"` // #nosec G101 -- short-lived single-use passkey assertion proof

	// An app that never sends the password sends these three in its place, for
	// every account. The nonce comes from CredentialSettings.
	Auth        string `json:"auth"`
	LegacyProof string `json:"legacy_proof"`
	Nonce       string `json:"nonce"`
}

// hasProofs reports whether the request carries the proofs in place of the
// password. ok is false when it carries neither form, or parts of both.
func (r *LoginRequest) hasProofs() (proofs, ok bool) {
	some := r.Auth != "" || r.LegacyProof != "" || r.Nonce != ""
	complete := r.Auth != "" && r.LegacyProof != "" && r.Nonce != ""
	return complete, some == complete && complete != (r.Password != "")
}

func decodeE2EEKeys(publicKeyB64, wrappedKeyB64, saltB64 string) (publicKey, wrappedKey, salt []byte, err error) {
	wrappedKey, salt, err = DecodeRegistrationPrivateMaterial(wrappedKeyB64, saltB64)
	if errors.Is(err, ErrWrappedPrivateKeyInvalid) {
		return nil, nil, nil, fmt.Errorf("Invalid wrapped private key format") //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("Invalid salt format") //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	publicKey, err = decodeBoundedBase64(publicKeyB64, "public key", maxRegisterPublicKeyBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := ValidateE2EEPublicKey(publicKey); err != nil {
		return nil, nil, nil, err
	}
	return publicKey, wrappedKey, salt, nil
}

func decodeBoundedBase64(value, label string, maxDecoded int) ([]byte, error) {
	canonical := strings.ReplaceAll(strings.ReplaceAll(value, "\r", ""), "\n", "")
	decodedLen := base64.StdEncoding.DecodedLen(len(canonical))
	if strings.HasSuffix(canonical, "==") {
		decodedLen -= 2
	} else if strings.HasSuffix(canonical, "=") {
		decodedLen--
	}
	if decodedLen > maxDecoded {
		return nil, fmt.Errorf("Invalid %s format", label) //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	decoded, err := base64.StdEncoding.DecodeString(canonical)
	if err != nil || len(decoded) > maxDecoded {
		return nil, fmt.Errorf("Invalid %s format", label) //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	return decoded, nil
}

// ValidateE2EEPublicKey accepts only the key form clients generate: an RSA-4096
// SPKI public key in canonical DER with an odd modulus and exponent 65537.
func ValidateE2EEPublicKey(publicKey []byte) error {
	parsed, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("Invalid public key format") //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	rsaKey, ok := parsed.(*rsa.PublicKey)
	if !ok || rsaKey.N.BitLen() != 4096 || rsaKey.N.Bit(0) == 0 || rsaKey.E != 65537 {
		return fmt.Errorf("Invalid public key format") //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	// The parser ignores extra elements that WebCrypto refuses, so accept only
	// the exact encoding.
	canonical, err := x509.MarshalPKIXPublicKey(rsaKey)
	if err != nil || !bytes.Equal(canonical, publicKey) {
		return fmt.Errorf("Invalid public key format") //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	return nil
}

// generateTokenPair owns the first registration session's transaction. The
// family, access deadline and refresh row are committed together.
func (h *Handler) generateTokenPair(c *gin.Context, userID string, emailVerified bool) (accessToken, refreshToken, tokenID string, err error) {
	ctx := c.Request.Context()
	tier := h.entCache.GetTier(ctx, userID)
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", "", "", loginfamily.NewError(loginfamily.ReasonSQLUnavailable, err)
	}
	defer h.rollbackLoginMint(tx)
	accessToken, refreshToken, tokenID, err = h.mintTokenPairTx(ctx, tx, c, userID, emailVerified, tier)
	if err != nil {
		return "", "", "", err
	}
	if err = tx.Commit(); err != nil {
		return "", "", "", loginfamily.NewError(loginfamily.ReasonCommitUnknown, err)
	}
	return accessToken, refreshToken, tokenID, nil
}

// mintTokenPairTx creates the login family, signs the access token, and inserts
// the refresh token row inside an existing transaction.
func (h *Handler) mintTokenPairTx(ctx context.Context, tx *sql.Tx, c *gin.Context, userID string, emailVerified bool, tier string) (accessToken, refreshToken, tokenID string, err error) {
	userAuthority, err := lockMintUserTx(ctx, tx, userID)
	if err != nil {
		return "", "", "", err
	}

	var credEpoch sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT credential_epoch FROM users WHERE id = $1`, userID).Scan(&credEpoch); err != nil {
		return "", "", "", fmt.Errorf("epoch lookup: %w", err)
	}
	tokenID = uuid.New().String()
	family, err := loginfamily.CreateFamilyTx(ctx, tx, userAuthority, credEpoch.String)
	if err != nil {
		return "", "", "", err
	}
	prepared, err := prepareFamilyAccessTx(ctx, tx, family, tokenID, emailVerified, tier, true)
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
	machineID := c.GetHeader(headerMachineID)

	_, err = tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, device_name, ip_address, user_agent, expires_at, remember_me, machine_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		tokenID, userID, tokenHash, c.GetHeader(headerDeviceName),
		c.ClientIP(), truncateUserAgent(c.GetHeader(headerUserAgent)),
		expiresAt, true, nilIfEmpty(machineID),
	)
	if err != nil {
		return "", "", "", fmt.Errorf("store: %w", err)
	}
	return accessToken, refreshToken, tokenID, nil
}

const (
	errMsgServiceInviteRequired     = "A valid service invite code is required"
	serviceInviteLocalPendingDomain = "local-pending-v1"
)

type confirmSessionTokens struct {
	access    string
	refresh   string
	sessionID string
}

// Register handles new user registration by creating a pending_registrations row
// and emailing a verification code. The user is NOT promoted to the users table
// until ConfirmRegistration succeeds. See #621.
func (h *Handler) Register(c *gin.Context) {
	var req RegisterRequest
	if err := bindRegisterRequest(c, &req); err != nil {
		if errors.Is(err, errRegisterBodyTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Registration request is too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	normalizedEmail, ok := h.validateRegisterRequest(c, &req)
	if !ok {
		return
	}

	publicKey, wrappedKey, salt, err := decodeE2EEKeys(req.PublicKey, req.WrappedPrivateKey, req.KeyDerivationSalt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "error_code": "invalid_key_material"})
		return
	}

	takeoverProof := req.Password
	if req.CredentialDescriptor != "" {
		takeoverProof = req.PendingAuth
	}
	if err := splitcredential.CheckNew(c.Request.Context(), h.db, req.CredentialDescriptor, req.KeyDerivationAlg, salt); err != nil {
		if !WriteCredentialError(c, err) {
			h.log.Error("Failed to check a new credential", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
		}
		return
	}

	normalizedUsername := NormalizeUsername(req.Username)
	if normalizedEmail == "" {
		h.registerDirectNoEmail(c, &req, normalizedUsername, publicKey, wrappedKey, salt)
		return
	}
	if h.effectiveEmailPolicy() == config.EmailPolicyOptional && h.emailSvc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"code":  "email_delivery_unavailable",
			"error": "Email verification delivery is not configured on this instance; omit email to register locally",
		})
		return
	}
	if err := checkUsersUniqueness(c.Request.Context(), h.db, normalizedEmail, normalizedUsername); err != nil {
		h.respondPendingError(c, err)
		return
	}

	passwordHash, err := HashPassword(req.Password)
	if err != nil {
		h.log.Error("Failed to hash password", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
		return
	}

	refundIssuance, ok := h.allowRegistrationIssuance(c.Request.Context(), c, normalizedEmail)
	if !ok {
		return
	}

	pendingID, expiresAt, takenOverID, err := h.pending.InsertOrTakeover(
		c.Request.Context(),
		InsertParams{
			Email:             normalizedEmail,
			Username:          normalizedUsername,
			PasswordHash:      passwordHash,
			WrappedPrivateKey: wrappedKey,
			KeyDerivationSalt: salt,
			KeyDerivationAlg:  req.KeyDerivationAlg,
			PublicKey:         publicKey,
			TermsAccepted:     req.TermsAccepted,
			PrivacyAccepted:   req.PrivacyAccepted,
			ServiceInviteCode: req.ServiceInviteCode,
			Descriptor:        req.CredentialDescriptor,
		},
		takeoverProof,
	)
	if err != nil {
		h.handleRegisterInsertError(c, err, refundIssuance)
		return
	}

	h.finalizePendingRegistration(c, pendingID, normalizedEmail, normalizedUsername, expiresAt, takenOverID, refundIssuance)
}

func (h *Handler) validateRegisterRequest(c *gin.Context, req *RegisterRequest) (string, bool) {
	normalizedEmail, errCode, err := h.validateRegistrationPolicy(req)
	if err != nil {
		if WriteCredentialError(c, err) {
			return "", false
		}
		resp := gin.H{"error": err.Error()}
		if errCode != "" {
			resp["code"] = errCode
		}
		c.JSON(http.StatusBadRequest, resp)
		return "", false
	}

	if !h.validateRegisterServiceInvite(c, req.ServiceInviteCode) {
		return "", false
	}
	return normalizedEmail, true
}

func (h *Handler) handleRegisterInsertError(c *gin.Context, err error, refundIssuance func()) {
	refundIssuance()
	if errors.Is(err, serviceinvites.ErrInvalidInvite) || errors.Is(err, serviceinvites.ErrInviteRequired) {
		middleware.RecordAuthFailure(c, h.redis, middleware.DefaultAuthBanConfig())
		c.Header("Cache-Control", "no-store")
		c.Header("Referrer-Policy", "no-referrer")
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgServiceInviteRequired, "error_code": "service_invite_invalid"})
		return
	}
	h.respondPendingError(c, err)
}

func (h *Handler) finalizePendingRegistration(c *gin.Context, pendingID, normalizedEmail, normalizedUsername string, expiresAt time.Time, takenOverID string, refundIssuance func()) {
	// Every Redis key for this registration is built from the parsed UUID, so
	// a malformed server-issued ID never opens a second key namespace.
	pendingUUID, err := uuid.Parse(pendingID)
	if err != nil {
		h.rollbackPendingRegistration(c.Request.Context(), pendingID, refundIssuance, "Failed to roll back malformed pending registration")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
		return
	}

	// A takeover carries the replaced row's attempt count (its resend state
	// rode the INSERT). Without it the new row would be a fresh code with
	// fresh guesses, so a failed carry refuses the registration.
	if takenOverID != "" {
		if err := h.carryVerificationAttempts(c.Request.Context(), takenOverID, pendingUUID); err != nil {
			h.log.Error("register: attempt carry failed", "error", err)
			h.rollbackPendingRegistration(c.Request.Context(), pendingID, refundIssuance, "Failed to roll back pending after attempt carry error")
			writeRegistrationAttemptsUnavailable(c)
			return
		}
	}

	// Generate + send code synchronously. On failure, roll back the pending
	// insert so the user can retry cleanly.
	codeExpires, err := h.sendInitialCode(c.Request.Context(), h.db, pendingUUID, normalizedEmail)
	if err != nil {
		h.rollbackPendingRegistration(c.Request.Context(), pendingID, refundIssuance, "Failed to roll back pending after email send error")
		h.log.Error("Failed to send verification code", "failure_class", "registration_initial_email_delivery")
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": errMsgVerificationSendFailed,
		})
		return
	}

	h.log.Info("Pending registration created", "username", normalizedUsername)

	c.JSON(http.StatusCreated, gin.H{
		"pending_id":      pendingID,
		"email":           normalizedEmail,
		"expires_at":      expiresAt.UTC().Format(time.RFC3339),
		"code_expires_at": codeExpires.UTC().Format(time.RFC3339),
	})
}

// respondPendingError maps PendingRepo sentinel errors to API responses.
func (h *Handler) respondPendingError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrEmailAlreadyRegister):
		c.JSON(http.StatusConflict, gin.H{
			"code":  "email_already_registered",
			"error": "An account with this email exists. Try logging in or recovering your password.",
		})
	case errors.Is(err, ErrEmailPending):
		c.JSON(http.StatusConflict, gin.H{
			"code":  "registration_pending",
			"error": "A verification code was already sent to this email. Wait 15 minutes or use the correct password to take over.",
		})
	case errors.Is(err, ErrUsernameTaken):
		c.JSON(http.StatusConflict, gin.H{
			"code":  "username_taken",
			"error": "This username is already in use.",
		})
	default:
		h.log.Error("pending registration error", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
	}
}

// isTestEnv reports whether the process is running in the integration test
// environment. Guards test-only side effects like writing plaintext
// verification codes to Redis under `test_only:<pending_id>`.
func isTestEnv() bool {
	return os.Getenv("CONCORD_ENV") == "test"
}

type pendingCodeQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (h *Handler) extendPendingExpiryForCode(ctx context.Context, q pendingCodeQueryer, pendingID uuid.UUID, requestedCodeExpires time.Time) (time.Time, error) {
	var codeExpires time.Time
	err := q.QueryRowContext(ctx,
		`UPDATE pending_registrations
		    SET expires_at = GREATEST(expires_at, LEAST($2, created_at + ($3 * INTERVAL '1 second')))
		  WHERE id = $1
		    AND expires_at > NOW()
		    AND created_at + ($3 * INTERVAL '1 second') > NOW()
		  RETURNING LEAST($2, created_at + ($3 * INTERVAL '1 second'))`,
		pendingID.String(), requestedCodeExpires, int(PendingRegistrationTTL/time.Second),
	).Scan(&codeExpires)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrPendingExpired
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("extend pending expiry: %w", err)
	}
	return codeExpires, nil
}

// sendInitialCode generates a fresh 6-digit code, writes the hash to Redis
// under email_verify:<pending_id>, and emails it via the verification
// handler's email service. Returns the code's expiry.
//
// When CONCORD_ENV=test, the plaintext code is additionally written to
// test_only:<pending_id> with the same TTL so integration tests can recover
// it via testhelpers.FetchVerificationCode without reading real email.
func (h *Handler) sendInitialCode(ctx context.Context, q pendingCodeQueryer, pendingID uuid.UUID, userEmail string) (time.Time, error) {
	codeExpires, code, raw, err := h.prepareInitialCode(ctx, q, pendingID, userEmail)
	if err != nil {
		return time.Time{}, err
	}
	if err := h.emailSvc.SendVerificationCode(userEmail, code); err != nil {
		if cleanupErr := h.deleteVerificationMaterialIfCurrent(ctx, pendingID, raw); cleanupErr != nil {
			h.log.Error("failed to remove undelivered registration code", "error", cleanupErr)
		}
		return time.Time{}, fmt.Errorf("send email: %w", err)
	}
	return codeExpires, nil
}

func (h *Handler) prepareInitialCode(ctx context.Context, q pendingCodeQueryer, pendingID uuid.UUID, userEmail string) (time.Time, string, string, error) {
	if h.emailSvc == nil {
		return time.Time{}, "", "", fmt.Errorf("email service not configured")
	}

	requestedCodeExpires := time.Now().Add(VerifyCodeTTLNew)
	codeExpires, err := h.extendPendingExpiryForCode(ctx, q, pendingID, requestedCodeExpires)
	if err != nil {
		return time.Time{}, "", "", err
	}
	codeTTL := time.Until(codeExpires)
	// The email template promises VerifyCodeTTLNew. If the absolute pending
	// lifetime cannot honor that full window, make the user restart instead.
	if codeTTL <= 0 || codeTTL < VerifyCodeTTLNew-time.Second {
		return time.Time{}, "", "", ErrPendingExpired
	}

	code, err := generateCode()
	if err != nil {
		return time.Time{}, "", "", fmt.Errorf("generate code: %w", err)
	}

	record := verificationRecord{
		CodeHash: hashCode(code),
		Email:    userEmail,
		Attempts: 0,
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return time.Time{}, "", "", fmt.Errorf("marshal verification record: %w", err)
	}

	if err := h.redis.Set(ctx, redisKey(pendingID), raw, codeTTL).Err(); err != nil {
		return time.Time{}, "", string(raw), fmt.Errorf("store code in Redis: %w", err)
	}

	// Test-only: expose plaintext code for integration tests. Guarded by the
	// CONCORD_ENV=test env var so this never fires in production.
	if isTestEnv() {
		if err := h.redis.Set(ctx, testVerificationCodeKey(pendingID), code, codeTTL).Err(); err != nil {
			h.log.Warn("Failed to write test_only code", "error", err)
		}
	}

	return codeExpires, code, string(raw), nil
}

const errMsgInternalError = "Internal error"

const reserveVerificationAttemptLua = `
local code = redis.call("GET", KEYS[1])
if not code then
  return {0, 0, ""}
end
local attempts = redis.call("INCR", KEYS[2])
if redis.call("PTTL", KEYS[2]) < tonumber(ARGV[1]) then
	redis.call("PEXPIRE", KEYS[2], ARGV[1])
end
return {1, attempts, code}
`

const deleteVerificationMaterialIfCurrentLua = `
if redis.call("GET", KEYS[1]) ~= ARGV[1] then
  return 0
end
redis.call("DEL", KEYS[1], KEYS[2])
return 1
`

// ConfirmRegistrationRequest is the JSON body for the register/confirm endpoint.
type ConfirmRegistrationRequest struct {
	PendingID string `json:"pending_id" binding:"required,uuid"`
	Code      string `json:"code" binding:"required"`
}

func (h *Handler) validateRegisterServiceInvite(c *gin.Context, code string) bool {
	if h.serviceInvites == nil {
		return true
	}
	if _, err := h.serviceInvites.ValidateEnvelope(code); err != nil {
		middleware.RecordAuthFailure(c, h.redis, middleware.DefaultAuthBanConfig())
		errCode := "service_invite_invalid"
		if errors.Is(err, serviceinvites.ErrInviteRequired) {
			errCode = "service_invite_required"
		}
		c.Header("Cache-Control", "no-store")
		c.Header("Referrer-Policy", "no-referrer")
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgServiceInviteRequired, "error_code": errCode})
		return false
	}
	return true
}

func (h *Handler) rollbackPendingRegistration(ctx context.Context, pendingID string, refund func(), logMsg string) {
	if _, delErr := h.pending.Delete(ctx, pendingID); delErr != nil {
		h.log.Error(logMsg, "error", delErr)
		return
	}
	if h.serviceInvites != nil && pendingID != "" {
		owner := serviceinvites.OwnerDigest(serviceInviteLocalPendingDomain, pendingID)
		if relErr := h.serviceInvites.ReleaseByOwnerDigest(context.WithoutCancel(ctx), owner); relErr != nil {
			h.log.Error("Failed to release service invite reservation", "error", relErr)
		}
	}
	refund()
}

func (h *Handler) buildConfirmInviteHook(ctx context.Context, c *gin.Context, pendingID string, out *confirmSessionTokens) func(*sql.Tx, string) error {
	if h.serviceInvites == nil {
		return nil
	}
	// Resolve entitlement tier before opening the transaction (avoids pool deadlock).
	tier := h.entCache.GetTier(ctx, "")
	ownerDigest := serviceinvites.OwnerDigest(serviceInviteLocalPendingDomain, pendingID)
	return func(tx *sql.Tx, newUserID string) error {
		uid, parseErr := uuid.Parse(newUserID)
		if parseErr != nil {
			return parseErr
		}
		if _, consumeErr := h.serviceInvites.ConsumeReservationTx(ctx, tx, serviceinvites.ConsumeInput{
			OwnerDigest: ownerDigest,
			UserID:      uid,
			Via:         serviceinvites.ConsumedLocalRegister,
		}); consumeErr != nil {
			return consumeErr
		}
		var mintErr error
		out.access, out.refresh, out.sessionID, mintErr = h.mintTokenPairTx(ctx, tx, c, newUserID, true, tier)
		return mintErr
	}
}

func (h *Handler) writeConfirmPromoteError(ctx context.Context, c *gin.Context, pendingID uuid.UUID, proof *registrationCodeProof, err error) {
	switch {
	case errors.Is(err, serviceinvites.ErrInvalidInvite), errors.Is(err, serviceinvites.ErrOwnerExists):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgServiceInviteRequired, "error_code": "service_invite_invalid"})
	case errors.Is(err, ErrPendingExpired):
		c.JSON(http.StatusGone, gin.H{"code": "pending_expired"})
	case errors.Is(err, ErrVerificationEmailChanged), errors.Is(err, ErrVerificationCodeReplaced):
		h.writeStaleCodeRefusal(ctx, c, pendingID, proof)
	default:
		h.log.Error("confirm: promotion failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
	}
}

// ConfirmRegistration validates the email verification code for a pending registration,
// promotes it to a full user account, and returns tokens. See #621.
func (h *Handler) ConfirmRegistration(c *gin.Context) {
	req, sanitized, ok := h.validateConfirmRequest(c)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	pendingID, err := uuid.Parse(req.PendingID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	pending, err := h.pending.GetByID(ctx, pendingID.String())
	if err != nil {
		h.writeConfirmLookupError(c, err)
		return
	}

	proof := h.attemptsGuard(ctx, c, pendingID, sanitized, time.Until(pending.ExpiresAt))
	if proof == nil {
		return
	}

	var tokens confirmSessionTokens
	afterTx := h.buildConfirmInviteHook(ctx, c, pendingID.String(), &tokens)

	userID, err := h.pending.PromoteWithTx(ctx, pendingID.String(), proof.email, func() error {
		return h.verifyRegistrationCodeCurrent(ctx, pendingID, proof.raw)
	}, afterTx)
	if err != nil {
		h.writeConfirmPromoteError(ctx, c, pendingID, proof, err)
		return
	}

	if h.serviceInvites != nil {
		SetRefreshCookie(c, tokens.refresh, 30*24*60*60)
	} else {
		tokens.access, tokens.refresh, tokens.sessionID, err = h.issueSessionTokens(c, userID)
		if err != nil {
			return
		}
	}

	h.clearVerificationCode(ctx, pendingID)

	email, username, err := h.loadPromotedUser(ctx, userID)
	if err != nil {
		h.log.Error("confirm: failed to load promoted user", "error", err, "user_id", userID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
		return
	}

	h.writeConfirmSuccess(c, tokens.access, tokens.refresh, tokens.sessionID, confirmedUser{id: userID, email: email, username: username})
}

func (h *Handler) writeConfirmLookupError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrPendingNotFound):
		c.JSON(http.StatusNotFound, gin.H{"code": "pending_not_found"})
	case errors.Is(err, ErrPendingExpired):
		c.JSON(http.StatusGone, gin.H{"code": "pending_expired"})
	default:
		h.log.Error("confirm: lookup failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
	}
}

// loadPromotedUser fetches the email and username for a newly promoted user.
// Extracted to keep ConfirmRegistration within complexity budget.
func (h *Handler) loadPromotedUser(ctx context.Context, userID string) (email, username string, err error) {
	var rawEmail sql.NullString
	err = h.db.QueryRowContext(ctx,
		`SELECT email, username FROM users WHERE id = $1`,
		userID).Scan(&rawEmail, &username)
	email = rawEmail.String
	return
}

// validateConfirmRequest binds and sanitizes the ConfirmRegistration JSON body.
// Returns (req, sanitizedCode, true) on success; writes the error response and
// returns (nil, "", false) on failure.
func (h *Handler) validateConfirmRequest(c *gin.Context) (*ConfirmRegistrationRequest, string, bool) {
	var req ConfirmRegistrationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return nil, "", false
	}
	sanitized := sanitizeVerificationCode(req.Code)
	if !isValidVerificationCode(sanitized) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Code must be 6 digits"})
		return nil, "", false
	}
	return &req, sanitized, true
}

// registrationIssuanceKey keys the per-address count of registration codes
// issued. It sits under the email_verify_attempts: prefix the Redis ACL
// already grants, and "issued:" can never collide with a pending UUID.
func registrationIssuanceKey(email string) string {
	return "email_verify_attempts:issued:" + strings.ToLower(strings.TrimSpace(email))
}

// registrationIssuanceLimit is how many codes one address may be issued in a
// pending row's lifetime: the initial code plus MaxResends, the most one
// pending row can issue.
const registrationIssuanceLimit = MaxResends + 1

// allowRegistrationIssuance charges one code issuance to an address, on every
// code-issuing path (register, resend, change-email to the new address),
// before the code is minted. Guesses are bounded per code, and a cancel then
// register leaves no row to carry state from; bounding issuance per address
// bounds the total guesses an address can draw. It gates issuance only: a
// confirm of a code already sent is never refused because of it. Accepted
// trade-off (ADR-0046): anyone who knows an address can spend this limit and
// delay its registration for up to the pending TTL, but only by causing codes
// to be issued. It fails closed: a Redis error is a 503.
//
// The limit counts codes issued, so the caller must call refund on every exit
// that ends before a code is minted (no pending row, a cooldown, a conflict).
// A failed resend or change-email send keeps its charge: the pending row and
// the code may survive it. A failed initial send deletes the row, so it refunds.
func (h *Handler) allowRegistrationIssuance(ctx context.Context, c *gin.Context, email string) (refund func(), ok bool) {
	refund, err := h.chargeRegistrationIssuance(ctx, email)
	if err != nil {
		h.writeRegistrationIssuanceError(c, err)
		return nil, false
	}
	return refund, true
}

// errRegistrationCodesExhausted is chargeRegistrationIssuance's refusal when
// the address has drawn its limit of codes.
var errRegistrationCodesExhausted = errors.New("registration code issuance limit reached")

// chargeRegistrationIssuance is allowRegistrationIssuance without the HTTP
// answer, for resend, which learns its recipient only under the pending-row
// lock. It returns errRegistrationCodesExhausted or a wrapped Redis error.
func (h *Handler) chargeRegistrationIssuance(ctx context.Context, email string) (refund func(), err error) {
	key := registrationIssuanceKey(email)
	allowed, err := middleware.AllowUserAction(ctx, h.redis, key, registrationIssuanceLimit, PendingRegistrationTTL)
	if err != nil {
		return nil, fmt.Errorf("charge registration code issuance: %w", err)
	}
	if !allowed {
		return nil, errRegistrationCodesExhausted
	}
	return func() { h.refundRegistrationIssuance(key) }, nil
}

// writeRegistrationIssuanceError answers a refused issuance charge: 429 when
// the address is out of codes, otherwise the fail-closed 503.
func (h *Handler) writeRegistrationIssuanceError(c *gin.Context, err error) {
	if errors.Is(err, errRegistrationCodesExhausted) {
		c.JSON(http.StatusTooManyRequests, gin.H{"code": "registration_codes_exhausted"})
		return
	}
	h.log.Error("register: code issuance limit unavailable", "error", err)
	writeRegistrationAttemptsUnavailable(c)
}

// refundRegistrationIssuanceLua returns one issuance to an address, never
// below zero and never creating the key. It uses DECRBY because the managed
// Redis ACL grants DECRBY, not DECR, and checks every command a script calls.
const refundRegistrationIssuanceLua = `
local n = tonumber(redis.call("GET", KEYS[1]) or "0")
if n > 0 then
  return redis.call("DECRBY", KEYS[1], 1)
end
return 0
`

// refundRegistrationIssuance gives back an issuance charged for a request that
// minted no code. It runs detached from the request, since a client that
// disconnects must not keep the charge. A failed refund only over-counts.
func (h *Handler) refundRegistrationIssuance(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.redis.Eval(ctx, refundRegistrationIssuanceLua, []string{key}).Err(); err != nil {
		h.log.Warn("register: code issuance refund failed", "error", err)
	}
}

// carryVerificationAttemptsLua copies a taken-over pending row's attempt
// count, with its remaining lifetime, to the row that replaced it.
const carryVerificationAttemptsLua = `
local attempts = redis.call("GET", KEYS[1])
if not attempts then
  return 0
end
local ttl = redis.call("PTTL", KEYS[1])
if ttl > 0 then
  redis.call("SET", KEYS[2], attempts, "PX", ttl)
end
redis.call("DEL", KEYS[1])
return 1
`

// carryVerificationAttempts moves a takeover's attempt count onto the new
// pending ID, so re-registering does not mint a code with fresh guesses.
func (h *Handler) carryVerificationAttempts(ctx context.Context, oldPendingID string, newPendingID uuid.UUID) error {
	oldID, err := uuid.Parse(oldPendingID)
	if err != nil {
		return fmt.Errorf("carry verification attempts: parse replaced pending id: %w", err)
	}
	if err := h.redis.Eval(ctx, carryVerificationAttemptsLua,
		[]string{verificationAttemptsKey(oldID), verificationAttemptsKey(newPendingID)}).Err(); err != nil {
		return fmt.Errorf("carry verification attempts: %w", err)
	}
	return nil
}

// writeRegistrationAttemptsUnavailable is the confirm route's answer when an
// attempt cannot be counted: the shared step-up budget's 503 body, so a
// client never reads a server fault as a wrong code.
func writeRegistrationAttemptsUnavailable(c *gin.Context) {
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": stepUpBudgetUnavailableMessage, "step_up_budget_unavailable": true})
}

// attemptsGuard reserves an attempt atomically before comparing the code.
// Its exact record is rechecked under the pending-row lock before promotion, so
// a resend/change-email cannot leave a reserved stale code eligible.
type registrationCodeProof struct {
	email    string
	raw      string
	attempts int
}

// Returns the accepted code's recipient proof. A nil proof means a response has
// already been written (too_many_attempts or invalid_code).
func (h *Handler) attemptsGuard(ctx context.Context, c *gin.Context, pendingID uuid.UUID, sanitized string, expiry ...time.Duration) *registrationCodeProof {
	attemptTTL := VerifyCodeTTLNew
	if len(expiry) > 0 && expiry[0] > 0 {
		attemptTTL = expiry[0]
	}
	rec, raw, attempts, err := h.reserveVerificationAttempt(ctx, pendingID, attemptTTL)
	if errors.Is(err, redis.Nil) {
		if h.isVerificationExhausted(ctx, pendingID) {
			c.JSON(http.StatusTooManyRequests, gin.H{"code": "too_many_attempts"})
			return nil
		}
		h.clearVerificationCodeMaterial(ctx, pendingID)
		c.JSON(http.StatusGone, gin.H{"code": "code_expired"})
		return nil
	}
	if err != nil {
		// The attempt cannot be counted, so the code is not judged: a 503 with
		// the step-up budget's body, never a 500 or a wrong-code answer.
		h.log.Error("confirm: attempts reservation failed", "error", err)
		writeRegistrationAttemptsUnavailable(c)
		return nil
	}
	if attempts > MaxCodeAttempts {
		h.exhaustVerificationCode(ctx, pendingID, attemptTTL)
		c.JSON(http.StatusTooManyRequests, gin.H{"code": "too_many_attempts"})
		return nil
	}

	if subtle.ConstantTimeCompare([]byte(hashCode(sanitized)), []byte(rec.CodeHash)) == 1 {
		return &registrationCodeProof{email: strings.ToLower(strings.TrimSpace(rec.Email)), raw: raw, attempts: attempts}
	}

	remaining := MaxCodeAttempts - attempts
	if remaining < 0 {
		remaining = 0
	}
	c.JSON(http.StatusUnauthorized, gin.H{
		"code":               "invalid_code",
		"attempts_remaining": remaining,
	})
	return nil
}

func (h *Handler) reserveVerificationAttempt(ctx context.Context, pendingID uuid.UUID, attemptTTL time.Duration) (*verificationRecord, string, int, error) {
	result, err := h.redis.Eval(ctx, reserveVerificationAttemptLua,
		[]string{redisKey(pendingID), verificationAttemptsKey(pendingID)},
		int64(attemptTTL/time.Millisecond),
	).Result()
	if err != nil {
		return nil, "", 0, err
	}

	values, ok := result.([]interface{})
	if !ok || len(values) != 3 {
		return nil, "", 0, fmt.Errorf("unexpected verification attempt script result: %T", result)
	}
	found, ok := values[0].(int64)
	if !ok {
		return nil, "", 0, fmt.Errorf("unexpected verification attempt found flag: %T", values[0])
	}
	if found == 0 {
		return nil, "", 0, redis.Nil
	}
	attemptsRaw, ok := values[1].(int64)
	if !ok {
		return nil, "", 0, fmt.Errorf("unexpected verification attempt count: %T", values[1])
	}
	raw, ok := values[2].(string)
	if !ok {
		return nil, "", 0, fmt.Errorf("unexpected verification record payload: %T", values[2])
	}

	var rec verificationRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, "", 0, fmt.Errorf("unmarshal verification record: %w", err)
	}
	return &rec, raw, int(attemptsRaw), nil
}

func (h *Handler) isVerificationExhausted(ctx context.Context, pendingID uuid.UUID) bool {
	attempts, err := h.redis.Get(ctx, verificationAttemptsKey(pendingID)).Int()
	return err == nil && attempts >= MaxCodeAttempts
}

func (h *Handler) verificationCodeTTL(ctx context.Context, pendingID uuid.UUID) time.Duration {
	ttl := h.redis.TTL(ctx, redisKey(pendingID)).Val()
	if ttl <= 0 {
		return VerifyCodeTTLNew
	}
	return ttl
}

// revertResendReservation returns a failed send's reservation. A reservation
// that changed first (a later resend) is left in place, and both outcomes are
// logged so a lost refund is visible. The pending ID is a bearer capability
// and is never logged.
func (h *Handler) revertResendReservation(ctx context.Context, op, pendingID string, count int, reservedAt time.Time) {
	reverted, err := h.pending.RevertResendIfCurrent(ctx, pendingID, count, reservedAt)
	if err != nil {
		h.log.Error(op+": failed to revert resend", "error", err)
		return
	}
	if !reverted {
		h.log.Warn(op + ": resend reservation changed before its revert; left in place")
	}
}

func (h *Handler) clearVerificationCode(ctx context.Context, pendingID uuid.UUID) {
	if err := h.redis.Del(ctx, redisKey(pendingID), testVerificationCodeKey(pendingID), verificationAttemptsKey(pendingID)).Err(); err != nil {
		h.log.Error("clear registration verification code failed", "error", err)
	}
}

func (h *Handler) clearVerificationCodeMaterial(ctx context.Context, pendingID uuid.UUID) {
	if err := h.deleteVerificationCodeMaterial(ctx, pendingID); err != nil {
		h.log.Error("clear registration verification code material failed", "error", err)
	}
}

func (h *Handler) deleteVerificationCodeMaterial(ctx context.Context, pendingID uuid.UUID) error {
	if err := h.redis.Del(ctx, redisKey(pendingID), testVerificationCodeKey(pendingID)).Err(); err != nil {
		return fmt.Errorf("delete registration verification material: %w", err)
	}
	return nil
}

func (h *Handler) deleteVerificationMaterialIfCurrent(ctx context.Context, pendingID uuid.UUID, raw string) error {
	if _, err := h.redis.Eval(ctx, deleteVerificationMaterialIfCurrentLua,
		[]string{redisKey(pendingID), testVerificationCodeKey(pendingID)}, raw,
	).Result(); err != nil {
		return fmt.Errorf("delete stale registration verification material: %w", err)
	}
	return nil
}

// verificationSnapshot is the code a resend or change-email replaces, captured
// under the pending-row lock so a transaction that does not commit can put it
// back. A zero value means there was no code to restore.
type verificationSnapshot struct {
	raw, testCode string
	ttl           time.Duration
}

// snapshotVerificationCode reads the current code record and its remaining
// lifetime. A missing or expiring record yields the zero snapshot.
func (h *Handler) snapshotVerificationCode(ctx context.Context, pendingID uuid.UUID) (verificationSnapshot, error) {
	raw, err := h.redis.Get(ctx, redisKey(pendingID)).Result()
	if errors.Is(err, redis.Nil) {
		return verificationSnapshot{}, nil
	}
	if err != nil {
		return verificationSnapshot{}, fmt.Errorf("snapshot registration verification code: %w", err)
	}
	ttl, err := h.redis.PTTL(ctx, redisKey(pendingID)).Result()
	if err != nil {
		return verificationSnapshot{}, fmt.Errorf("snapshot registration verification code lifetime: %w", err)
	}
	if ttl <= 0 {
		return verificationSnapshot{}, nil
	}
	snap := verificationSnapshot{raw: raw, ttl: ttl}
	if isTestEnv() {
		if v, tErr := h.redis.Get(ctx, testVerificationCodeKey(pendingID)).Result(); tErr == nil {
			snap.testCode = v
		}
	}
	return snap, nil
}

// restoreVerificationCodeLua puts the replaced code back, but only while the
// uncommitted code is still the current record. KEYS: code, test-only code.
// ARGV: uncommitted raw, old raw, old lifetime (ms), old test-only code.
const restoreVerificationCodeLua = `
if redis.call("GET", KEYS[1]) ~= ARGV[1] then
  return 0
end
if ARGV[2] == "" then
  redis.call("DEL", KEYS[1], KEYS[2])
  return 1
end
redis.call("SET", KEYS[1], ARGV[2], "PX", ARGV[3])
if ARGV[4] == "" then
  redis.call("DEL", KEYS[2])
else
  redis.call("SET", KEYS[2], ARGV[4], "PX", ARGV[3])
end
return 1
`

// restoreVerificationCode undoes a code written inside a transaction that did
// not commit: the uncommitted record is replaced by the one it overwrote, or
// removed when there was none. A newer record is left alone.
func (h *Handler) restoreVerificationCode(ctx context.Context, pendingID uuid.UUID, uncommittedRaw string, snap verificationSnapshot) error {
	if _, err := h.redis.Eval(ctx, restoreVerificationCodeLua,
		[]string{redisKey(pendingID), testVerificationCodeKey(pendingID)},
		uncommittedRaw, snap.raw, snap.ttl.Milliseconds(), snap.testCode,
	).Result(); err != nil {
		return fmt.Errorf("restore registration verification code: %w", err)
	}
	return nil
}

// cleanupContext detaches post-failure compensation from the request, so a
// client that disconnects mid-send does not leave an unsent code live.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
}

// abandonUncommittedCode compensates a resend or change-email whose
// transaction did not commit: it puts the previous code back and returns the
// issuance charge, because no code was mailed. If the restore fails the
// uncommitted code may survive, so the charge is kept.
func (h *Handler) abandonUncommittedCode(ctx context.Context, op string, pendingID uuid.UUID, raw string, snap verificationSnapshot, refund func()) {
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	if raw != "" {
		if err := h.restoreVerificationCode(cctx, pendingID, raw, snap); err != nil {
			h.log.Error(op+": failed to restore code after rollback", "error", err)
			return
		}
	}
	if refund != nil {
		refund()
	}
}

func (h *Handler) verifyRegistrationCodeCurrent(ctx context.Context, pendingID uuid.UUID, expectedRaw string) error {
	currentRaw, err := h.redis.Get(ctx, redisKey(pendingID)).Result()
	if errors.Is(err, redis.Nil) {
		return ErrVerificationCodeReplaced
	}
	if err != nil {
		return fmt.Errorf("read current registration verification code: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(currentRaw), []byte(expectedRaw)) != 1 {
		return ErrVerificationCodeReplaced
	}
	return nil
}

func (h *Handler) exhaustVerificationCode(ctx context.Context, pendingID uuid.UUID, expiry ...time.Duration) {
	ttl := h.verificationCodeTTL(ctx, pendingID)
	if len(expiry) > 0 && expiry[0] > ttl {
		ttl = expiry[0]
	}
	if err := h.redis.Set(ctx, verificationAttemptsKey(pendingID), MaxCodeAttempts, ttl).Err(); err != nil {
		h.log.Error("exhaust registration verification code failed", "error", err)
	}
	h.clearVerificationCodeMaterial(ctx, pendingID)
}

// issueSessionTokens generates an access+refresh token pair and sets the refresh
// cookie. On error it writes a 500 and returns a non-nil error.
func (h *Handler) issueSessionTokens(c *gin.Context, userID string) (access, refresh, sessionID string, err error) {
	access, refresh, sessionID, err = h.generateTokenPair(c, userID, true)
	if err != nil {
		h.log.Error("confirm: token issuance failed", "error", err)
		writeLoginFamilyError(c, err, errMsgInvalidCredentials, errMsgInternalError)
		return
	}
	SetRefreshCookie(c, refresh, 30*24*60*60)
	return
}

// confirmedUser bundles the promoted user fields needed for the confirm-success response.
type confirmedUser struct {
	id       string
	email    string
	username string
}

// writeConfirmSuccess writes the 200 JSON response for a successful registration confirmation.
func (h *Handler) writeConfirmSuccess(c *gin.Context, access, refresh, sessionID string, u confirmedUser) {
	c.JSON(http.StatusOK, gin.H{
		"access_token":  access,
		"refresh_token": refresh,
		"session_id":    sessionID,
		"expires_in":    900,
		"remember_me":   true,
		"user": gin.H{
			"id":                 u.id,
			"username":           u.username,
			"email":              u.email,
			"email_verified":     true,
			"mfa_setup_required": h.requireMFAAtSignup,
		},
	})
}

// ResendRegistrationRequest is the JSON body for the register/resend endpoint.
type ResendRegistrationRequest struct {
	PendingID string `json:"pending_id" binding:"required,uuid"`
}

// ResendRegistrationCode re-sends the email verification code for a pending registration.
// Enforces cooldown and max-resend limits. See #621.
func (h *Handler) ResendRegistrationCode(c *gin.Context) {
	var req ResendRegistrationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	ctx := c.Request.Context()
	pendingID, err := uuid.Parse(req.PendingID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	var codeExpires time.Time
	var code, raw string
	var prepareErr, issuanceErr error
	var refundIssuance func()
	var previous verificationSnapshot
	newCount, reservedAt, recipientEmail, err := h.pending.IncrementResend(ctx, pendingID.String(), func(tx *sql.Tx, recipient string) error {
		// Charge the address the code goes to, read under the same row lock as
		// the reservation, so a racing change-email cannot move the charge.
		refundIssuance, issuanceErr = h.chargeRegistrationIssuance(ctx, recipient)
		if issuanceErr != nil {
			return issuanceErr
		}
		// The new record overwrites the current one, so nothing is deleted
		// here: a transaction that does not commit must leave the code the
		// user was already mailed. Capture it so a rollback can put it back.
		var snapErr error
		if previous, snapErr = h.snapshotVerificationCode(ctx, pendingID); snapErr != nil {
			return snapErr
		}
		codeExpires, code, raw, prepareErr = h.prepareInitialCode(ctx, tx, pendingID, recipient)
		return prepareErr
	})
	if err != nil {
		h.abandonUncommittedCode(ctx, "resend", pendingID, raw, previous, refundIssuance)
		h.writeResendFailure(c, err, issuanceErr, prepareErr)
		return
	}
	if err := h.emailSvc.SendVerificationCode(recipientEmail, code); err != nil {
		cctx, cancel := cleanupContext(ctx)
		defer cancel()
		if cleanupErr := h.deleteVerificationMaterialIfCurrent(cctx, pendingID, raw); cleanupErr != nil {
			h.log.Error("resend: failed to remove undelivered code", "error", cleanupErr)
		}
		h.revertResendReservation(cctx, "resend", pendingID.String(), newCount, reservedAt)
		h.log.Error("resend: email send failed", "failure_class", "registration_resend_email_delivery")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationSendFailed})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code_expires_at":   codeExpires.UTC().Format(time.RFC3339),
		"resends_remaining": MaxResends - newCount,
	})
}

// ChangeRegistrationEmailRequest is the JSON body for the register/change-email endpoint.
type ChangeRegistrationEmailRequest struct {
	PendingID string `json:"pending_id" binding:"required,uuid"`
	NewEmail  string `json:"new_email" binding:"required,email"`
}

// ChangeRegistrationEmail updates the email on a pending registration, resets the
// resend counter, and sends a fresh verification code to the new address. See #621.
func (h *Handler) ChangeRegistrationEmail(c *gin.Context) {
	var req ChangeRegistrationEmailRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	ctx := c.Request.Context()
	pendingID, err := uuid.Parse(req.PendingID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	refundIssuance, ok := h.allowRegistrationIssuance(ctx, c, req.NewEmail)
	if !ok {
		return
	}

	var codeExpires time.Time
	var code, raw string
	var prepareErr error
	var previous verificationSnapshot
	reservedCount, reservedAt, err := h.pending.updateEmail(ctx, pendingID.String(), req.NewEmail, func(tx *sql.Tx, recipient string) error {
		// The new record overwrites the old one, which names the old
		// recipient and so can never promote the new one. Capture it instead
		// of deleting, so a transaction that does not commit keeps the code.
		var snapErr error
		if previous, snapErr = h.snapshotVerificationCode(ctx, pendingID); snapErr != nil {
			return snapErr
		}
		codeExpires, code, raw, prepareErr = h.prepareInitialCode(ctx, tx, pendingID, recipient)
		return prepareErr
	})
	if err != nil {
		h.abandonUncommittedCode(ctx, "change-email", pendingID, raw, previous, refundIssuance)
		h.writeChangeEmailFailure(c, err, prepareErr)
		return
	}

	newEmailLower := strings.ToLower(strings.TrimSpace(req.NewEmail))
	if err := h.emailSvc.SendVerificationCode(newEmailLower, code); err != nil {
		cctx, cancel := cleanupContext(ctx)
		defer cancel()
		if cleanupErr := h.deleteVerificationMaterialIfCurrent(cctx, pendingID, raw); cleanupErr != nil {
			h.log.Error("change-email: failed to remove undelivered code", "error", cleanupErr)
		}
		h.revertResendReservation(cctx, "change-email", pendingID.String(), reservedCount, reservedAt)
		h.log.Error("change-email: send failed", "failure_class", "registration_change_email_delivery")
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "Failed to send verification code to new email",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"email":           newEmailLower,
		"code_expires_at": codeExpires.UTC().Format(time.RFC3339),
	})
}

// AbandonRegistration deletes a pending registration by ID, allowing the user to
// start fresh. Returns 204 on success, 404 if not found. See #621.
func (h *Handler) AbandonRegistration(c *gin.Context) {
	pendingID, err := uuid.Parse(c.Param("pending_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid pending_id"})
		return
	}
	ctx := c.Request.Context()

	deleted, err := h.pending.Delete(ctx, pendingID.String())
	if err != nil {
		h.log.Error("abandon: delete failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
		return
	}
	if h.serviceInvites != nil {
		owner := serviceinvites.OwnerDigest("local-pending-v1", pendingID.String())
		if relErr := h.serviceInvites.ReleaseByOwnerDigest(ctx, owner); relErr != nil {
			h.log.Error("abandon: release service invite failed", "error", relErr)
		}
	}
	h.clearVerificationCode(ctx, pendingID)

	if !deleted {
		c.Status(http.StatusNotFound)
		return
	}
	c.Status(http.StatusNoContent)
}

// loginLockoutThreshold is the number of failed attempts before lockout.
const loginLockoutThreshold = 5

// loginLockoutDurations defines escalating lockout windows.
var loginLockoutDurations = []time.Duration{15 * time.Minute, 30 * time.Minute, 60 * time.Minute}

// checkLoginLockout returns true if the account is currently locked out.
func (h *Handler) checkLoginLockout(ctx context.Context, email string) bool {
	key := fmt.Sprintf(redisKeyLoginLockout, email)
	if _, err := h.redis.Get(ctx, key).Result(); err == nil {
		return true // lockout key exists
	}
	return false
}

// loginAttemptScript counts and locks in one atomic Redis step, so a burst of
// concurrent guesses cannot all pass the lockout check before any failure is
// recorded. KEYS: attempts, lockout, lockout count. ARGV[1] is the mode:
//
//	reserve - count a guess BEFORE its password is checked. Returns 1 if the
//	          check may run, 0 if the account is locked. A guess over the
//	          threshold locks the account at once.
//	checked - a reserved guess failed; lock if the threshold is reached.
//	clear   - a guess succeeded; reset the counters. Does nothing while the
//	          account is locked, so a correct guess that was in flight while a
//	          burst set the lock cannot lift that lock or its escalation.
//
// ARGV[2] is the threshold, ARGV[3] the attempts window in seconds, and the
// rest the escalating lock lengths in seconds. Only the call that sets the lock
// escalates its length.
//
// Counting before the check has one cost: six guesses sent at the same moment
// lock the account even if they are all correct, because the sixth is refused
// before any success clears the count. A real user does not do this.
var loginAttemptScript = redis.NewScript(`
local locked = redis.call('EXISTS', KEYS[2]) == 1
local mode = ARGV[1]
if mode == 'clear' then
  if locked then return 0 end
  redis.call('DEL', KEYS[1], KEYS[3])
  return 1
end
if mode == 'reserve' and locked then return 0 end
local n
if mode == 'checked' then
  n = tonumber(redis.call('GET', KEYS[1]) or '0')
else
  n = redis.call('INCR', KEYS[1])
  redis.call('EXPIRE', KEYS[1], ARGV[3])
end
local limit = tonumber(ARGV[2])
if mode == 'reserve' and n <= limit then return 1 end
if n >= limit and not locked then
  local lc = redis.call('INCR', KEYS[3])
  redis.call('EXPIRE', KEYS[3], 86400)
  local idx = math.min(lc, #ARGV - 3)
  redis.call('SET', KEYS[2], '1', 'EX', ARGV[3 + idx])
  redis.call('DEL', KEYS[1])
end
return 0
`)

// The handler methods below are thin wrappers over the package-level
// functions in login_lockout.go, which hold the one implementation. They add
// only the handler's logging. A Redis error never carries the password.

// reserveLoginAttempt is ReserveLoginAttempt on the handler's client. A Redis
// failure returns an error, and the caller must refuse the guess (an uncounted
// guess would reopen unlimited guessing) without reporting it as a lock. After
// a reserved guess fails, call recordCheckedFailure.
func (h *Handler) reserveLoginAttempt(ctx context.Context, email string) (bool, error) {
	ok, err := ReserveLoginAttempt(ctx, h.redis, email)
	if err != nil {
		return false, err
	}
	return ok, nil
}

// recordCheckedFailure is RecordCheckedFailure on the handler's client.
// The guess was already counted. The caller records a restricted dependency
// observation if this best-effort counter update cannot complete.
func (h *Handler) recordCheckedFailure(ctx context.Context, email string) error {
	return RecordCheckedFailure(ctx, h.redis, email)
}

// clearLoginAttempts is ClearLoginAttempts on the handler's client. It leaves
// a lock that a concurrent burst set in place (see the script's clear mode).
func (h *Handler) clearLoginAttempts(ctx context.Context, email string) error {
	return ClearLoginAttempts(ctx, h.redis, email)
}

// loginCandidate is an account as the sign-in read it before any check.
type loginCandidate struct {
	user    models.User
	epoch   string
	mfaSeen sql.NullTime
	// split selects the verifier: a split account's hash covers auth.
	split bool
}

// lockoutKey is the bucket that counts guesses: the account's own, however it
// was named, or that of the name when no account has it.
func (l *loginCandidate) lockoutKey(identifier string) string {
	if l.user.ID == "" {
		return unknownLoginLockoutKey(identifier)
	}
	return CanonicalUserLockoutKey(l.user.ID)
}

// lookupUserForLogin reads the login candidate plus the credential epoch the
// password is about to be verified under. The epoch is returned SEPARATELY rather
// than on models.User: that struct has a PublicUser() client-facing serializer, and
// a revocation tag must not sit one careless edit away from the wire (#2418).
// mfa_enabled_at is returned beside it, read before the login decides whether
// MFA is owed, so the mint can tell that MFA was turned on in between.
//
// $1 is the normalized name. SSO registration stores the provider's address as
// given, so an address is matched in any case: with a narrower match, two
// spellings would get different credential settings and show that the account
// exists. Of accounts whose addresses differ only by case, the typed spelling
// wins, then the lower-case one. CredentialSettings finds the account with the
// same subquery: change both together.
//
// The name is folded here and not in SQL. The made-up settings use this form, and
// under some database locales LOWER folds other letters than Go does.
//
// ponytail: an address reads the whole users table, also for the credential
// settings, which need no sign-in and cost no Argon2id computation. Both routes
// allow 10 requests per address in 15 minutes. Add a non-unique index on
// LOWER(email) when the table grows.
func (h *Handler) lookupUserForLogin(ctx context.Context, typed string, isEmail bool) (loginCandidate, error) {
	var login loginCandidate
	user := &login.user
	var rawEmail sql.NullString
	var credEpoch sql.NullString
	err := h.db.QueryRowContext(ctx,
		`SELECT id, email, username, password_hash, display_name, bio, avatar_url, COALESCE(links, '[]'::jsonb),
		        email_verified, age_verified, created_at, updated_at, password_login_disabled, disabled, credential_epoch,
		        mfa_enabled_at, credential_protocol = $4
		 FROM users u
		 WHERE u.id = (SELECT m.id FROM users m
			WHERE ($3 AND LOWER(m.email) = $1) OR (NOT $3 AND LOWER(m.username) = $1)
			ORDER BY m.email = $2 DESC, m.email = $1 DESC, m.id LIMIT 1)`,
		normalizeLoginName(typed), typed, isEmail, splitcredential.Protocol,
	).Scan(
		&user.ID, &rawEmail, &user.Username, &user.PasswordHash,
		&user.DisplayName, &user.Bio, &user.AvatarURL, &user.Links,
		&user.EmailVerified, &user.AgeVerified,
		&user.CreatedAt, &user.UpdatedAt, &user.PasswordLoginDisabled, &user.Disabled, &credEpoch,
		&login.mfaSeen, &login.split,
	)
	user.Email = rawEmail.String
	login.epoch = credEpoch.String
	return login, err
}

// mfaEnabledSince reports whether MFA was turned on after the caller read seen.
// A mint reads mfa_enabled_at again under the users row lock, because the
// decision that no MFA was owed was made without it.
func mfaEnabledSince(seen, current sql.NullTime) bool {
	return current.Valid && (!seen.Valid || !current.Time.Equal(seen.Time))
}

// noMFAEnabledSince is the mint proof for a sign-in that owed no MFA when the
// caller read seen: it refuses if MFA was turned on after that.
func (h *Handler) noMFAEnabledSince(userID string, seen sql.NullTime) LoginProofValidator {
	return func(ctx context.Context, tx *sql.Tx) error {
		var current sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT mfa_enabled_at FROM users WHERE id = $1`, userID).Scan(&current); err != nil {
			return ErrMFAProofUnavailable
		}
		if mfaEnabledSince(seen, current) {
			return ErrMFARequired
		}
		return nil
	}
}

// readCredentialEpoch reads the user's durable credential epoch for stamping into an
// MFA login challenge (#2418). Callers that already hold the epoch from an in-flight
// user read must reuse that value instead of calling this.
//
// Fails closed: on error the caller MUST abort. Substituting "" would mint a claimless
// challenge that CompleteLogin then rejects, turning a transient DB blip into a
// confusing 401 at the end of the MFA flow.
func (h *Handler) readCredentialEpoch(ctx context.Context, userID string) (string, error) {
	var epoch sql.NullString
	if err := h.db.QueryRowContext(ctx,
		`SELECT credential_epoch FROM users WHERE id = $1`, userID,
	).Scan(&epoch); err != nil {
		return "", fmt.Errorf("read credential epoch: %w", err)
	}
	return epoch.String, nil
}

// reserveLoginOrRefuse counts a guess before it is checked, so concurrent
// guesses cannot all slip past the lockout check. It returns false once it has
// answered the request.
func (h *Handler) reserveLoginOrRefuse(ctx context.Context, c *gin.Context, email string) bool {
	allowed, err := h.reserveLoginAttempt(ctx, email)
	if err != nil {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}
	if !allowed {
		// Deliberately not fed to the per-IP ban, matching the lock check at
		// the top of Login: a locked account is already refusing guesses.
		h.emitHTTPEvent(c, accountLockedEvent())
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
		return false
	}
	return true
}

func (h *Handler) verifyCredentials(ctx context.Context, c *gin.Context, email, password, passwordHash string) bool {
	if !h.reserveLoginOrRefuse(ctx, c, email) {
		return false
	}
	valid, err := VerifyPassword(password, passwordHash)
	if err != nil {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}
	if !valid {
		h.refuseCheckedLogin(ctx, c, email)
		return false
	}
	return true
}

// credEpoch is the epoch the password was verified under; it is stamped into the
// challenge so CompleteLogin can refuse a completion that races a reset (#2418).
func (h *Handler) handleMFAChallenge(ctx context.Context, c *gin.Context, userID string, rememberMe bool, credEpoch string, primaryAuthMethod securityevent.AuthMethod) bool {
	// #2450: these were blank-discarded. errcheck honors an explicit `_`, so the
	// linter never flagged them (the review-only class in [internal]rules/backend.md,
	// founding incidents #1142/#1154). On error the response shipped
	// `"methods": []` alongside a VALID mfa_challenge_token, so the client rendered
	// an MFA prompt with no selectable method and nothing was logged — the user is
	// hard-stuck mid-login with zero server-side signal.
	//
	// loginMethods is load-bearing for the response, so its failure is fatal.
	// allMethods only feeds the recovery-only hint, so a failure there degrades
	// to an empty hint rather than blocking a login that can still proceed.
	loginMethods, err := h.primaryLoginMethods(ctx, userID)
	if err != nil {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return true
	}
	if len(loginMethods) == 0 {
		return false
	}
	allMethods, err := h.mfaChecker.GetEnabledMethods(ctx, userID)
	if err != nil {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
	}
	challengeToken, jti, mfaErr := h.mfaChecker.GenerateLoginChallenge(ctx, userID, rememberMe, credEpoch, primaryAuthMethod)
	if mfaErr != nil {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return true
	}

	recoveryOnly := computeRecoveryOnlyMethods(allMethods, loginMethods)

	offered, webauthnOptions, err := h.webAuthnLoginOffer(ctx, userID, jti, loginMethods)
	if err != nil {
		h.discardLoginChallenge(ctx, jti)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAUnavailable})
		return true
	}
	phoneOffer, offered, err := h.phoneChallengeOffer(ctx, userID, jti, offered, false)
	if err != nil {
		h.discardLoginChallenge(ctx, jti)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAUnavailable})
		return true
	}
	// Recorded only once the challenge can be answered and is being sent.
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonChallengeRequired, AuthMethod: primaryAuthMethod, RouteTemplate: securityevent.RouteAuthLogin})

	resp := gin.H{
		"mfa_required":        true,
		"mfa_challenge_token": challengeToken,
		"methods":             offered,
	}
	if len(recoveryOnly) > 0 {
		resp["recovery_only_methods"] = recoveryOnly
	}
	if webauthnOptions != nil {
		resp["webauthn_options"] = webauthnOptions
	}
	if phoneOffer != nil {
		resp["phone_mfa"] = phoneOffer
	}
	if method := h.ChallengeDefaultMethod(ctx, userID, offered); method != "" {
		resp["default_method"] = method
	}
	c.JSON(http.StatusOK, resp)
	return true
}

// errNoAnswerableMFAMethod reports an MFA challenge that none of its methods
// can answer: WebAuthn was the only one and its ceremony could not begin.
var errNoAnswerableMFAMethod = errors.New("no MFA method can answer this challenge")

// webAuthnLoginOffer begins the WebAuthn ceremony when webauthn is a login
// method, and returns the methods the challenge can actually be answered with
// and the WebAuthn options. A key offered without options strands the user:
// the client picks it and nothing happens, which for an account whose only
// factor is a key means no way in. So when the ceremony cannot begin, webauthn
// is dropped from the offer, and when nothing is left the caller gets
// errNoAnswerableMFAMethod and answers with a retryable error instead.
func (h *Handler) webAuthnLoginOffer(ctx context.Context, userID, jti string, methods []string) ([]string, interface{}, error) {
	if !containsMethod(methods, "webauthn") {
		return methods, nil, nil
	}
	opts, err := h.mfaChecker.BeginWebAuthnLogin(ctx, userID, jti)
	if err == nil && opts != nil {
		return methods, opts, nil
	}
	h.emitSecurityEvent(ctx, securityevent.Event{
		EventType:  securityevent.EventDependency,
		Outcome:    securityevent.OutcomeDegraded,
		Severity:   securityevent.SeverityMedium,
		ReasonCode: securityevent.ReasonDependencyUnavailable,
	})
	offered := make([]string, 0, len(methods))
	for _, m := range methods {
		if m != "webauthn" {
			offered = append(offered, m)
		}
	}
	if len(offered) == 0 {
		return nil, nil, errNoAnswerableMFAMethod
	}
	return offered, nil, nil
}

func containsMethod(methods []string, method string) bool {
	for _, m := range methods {
		if m == method {
			return true
		}
	}
	return false
}

func resolveRememberMe(req *LoginRequest) bool {
	if req.RememberMe != nil {
		return *req.RememberMe
	}
	return true
}

func (h *Handler) handlePasswordLoginDisabled(ctx context.Context, c *gin.Context, userID string) {
	providers, perr := h.listSSOProviders(ctx, userID)
	if perr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "sso_provider_lookup_failed"})
		return
	}
	if len(providers) == 0 {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "sso_account_misconfigured"})
		return
	}
	c.JSON(http.StatusForbidden, gin.H{"error_code": "account_uses_sso", "providers": providers})
}

// Login authenticates a user and issues access and refresh tokens.
func (h *Handler) Login(c *gin.Context) {
	var req LoginRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxSignInBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	proofs, ok := req.hasProofs()
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	ctx := c.Request.Context()

	identifier, isEmail, errCode, err := h.resolveLoginIdentifier(&req)
	if err != nil {
		h.refuseLoginName(c, errCode, err)
		return
	}

	if h.db == nil {
		h.handleMissingLoginDB(ctx, c, identifier)
		return
	}
	if proofs {
		h.loginWithProofs(c, &req, identifier, isEmail)
		return
	}

	login, err := h.lookupUserForLogin(ctx, typedLoginIdentifier(&req), isEmail)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return
	}
	lockoutKey := login.lockoutKey(identifier)
	if h.checkLoginLockout(ctx, lockoutKey) {
		h.emitHTTPEvent(c, accountLockedEvent())
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
		return
	}
	if err != nil {
		// The same steps in the same order as for a known account, so neither
		// the time nor a burst of guesses tells them apart.
		if h.reserveLoginOrRefuse(ctx, c, lockoutKey) {
			spendPasswordCheck(req.Password)
			h.refuseCheckedLogin(ctx, c, lockoutKey)
		}
		return
	}

	// Effective SSO-only account: surface an error so the renderer can swap the
	// password form for the SSO button. Does NOT engage the lockout counter —
	// lockout is for password-credential-bruteforce, not user-error.
	if EffectivePasswordLoginDisabled(h.instanceType, login.user.PasswordLoginDisabled) {
		h.handlePasswordLoginDisabled(ctx, c, login.user.ID)
		return
	}

	if !h.verifyCredentials(ctx, c, lockoutKey, req.Password, login.user.PasswordHash) {
		return
	}
	h.finishLogin(ctx, c, &req, login, securityevent.AuthPassword)
}

// finishLogin goes on from a right password, auth or legacy proof: MFA, then
// the session, or the upgrade ticket after a legacy proof.
func (h *Handler) finishLogin(ctx context.Context, c *gin.Context, req *LoginRequest, login loginCandidate, method securityevent.AuthMethod) {
	user := &login.user

	// Age-verification terminal disable (#1623): block disabled accounts AFTER the
	// credential check, so disabled status is never revealed to an unauthenticated
	// prober. CompleteLogin re-checks this (closing the disable-between-MFA-challenge
	// -and-verify race for MFA accounts).
	if user.Disabled {
		h.emitHTTPEvent(c, accountDisabledEvent())
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_disabled"})
		return
	}
	// Checked AFTER password verification so unauthenticated probing cannot
	// distinguish in_recovery accounts from invalid credentials.
	if h.rejectInRecovery(c, user.ID) {
		return
	}

	if err := h.clearLoginAttempts(ctx, CanonicalUserLockoutKey(user.ID)); err != nil {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
	}
	rememberMe := resolveRememberMe(req)

	passkeyVerified := h.isPasskeyLoginVerified(ctx, req.PasskeyToken, user.ID, login.epoch)

	if !passkeyVerified && h.mfaChecker != nil && h.handleMFAChallenge(ctx, c, user.ID, rememberMe, login.epoch, method) {
		return
	}

	// No MFA was owed when that was read. Refuse the mint if MFA was turned on
	// since; the next attempt is challenged.
	h.CompleteLoginWithProof(c, user.ID, rememberMe, login.epoch, method, h.noMFAEnabledSince(user.ID, login.mfaSeen))
}

func (h *Handler) handleMissingLoginDB(ctx context.Context, c *gin.Context, identifier string) {
	if h.checkLoginLockout(ctx, unknownLoginLockoutKey(identifier)) {
		h.emitHTTPEvent(c, accountLockedEvent())
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
		return
	}
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
}

func (h *Handler) isPasskeyLoginVerified(ctx context.Context, token, userID, loginEpoch string) bool {
	if token == "" {
		return false
	}
	pv, ok := h.mfaChecker.(passkeyLoginTokenVerifier)
	if !ok {
		return false
	}
	return pv.VerifyPasskeyLoginToken(ctx, token, userID, loginEpoch) == nil
}

// CompleteLogin issues tokens and creates a session for the given user.
// Called from the MFA verify handler after successful verification.
func (h *Handler) CompleteLogin(c *gin.Context, userID string, rememberMe bool, expectedEpoch string, primaryAuthMethod securityevent.AuthMethod) bool {
	return h.completeLogin(c, userID, rememberMe, expectedEpoch, primaryAuthMethod, nil)
}

// CompleteLoginWithProof completes a sign-in only after the caller's proof
// passes under the users lock: a terminal factor for an MFA challenge, or
// "MFA is still off" for a password sign-in that owed none.
func (h *Handler) CompleteLoginWithProof(c *gin.Context, userID string, rememberMe bool, expectedEpoch string, primaryAuthMethod securityevent.AuthMethod, proof LoginProofValidator) bool {
	if proof == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
		return false
	}
	return h.completeLogin(c, userID, rememberMe, expectedEpoch, primaryAuthMethod, proof)
}

func (h *Handler) completeLogin(c *gin.Context, userID string, rememberMe bool, expectedEpoch string, primaryAuthMethod securityevent.AuthMethod, proof LoginProofValidator) bool {
	primaryAuthMethod, valid := loginPrimaryAuthMethod(primaryAuthMethod)
	if !valid {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
		return false
	}
	// #2418: bind this mint to the epoch the login was AUTHORIZED under — the epoch
	// read alongside the password verification (direct path) or stamped into the MFA
	// challenge at issuance (MFA path). The whole mint runs in ONE transaction holding
	// the users row FOR NO KEY UPDATE, the same lock every destructive reset holds, so
	// a reset racing this login either commits first (we observe the advanced epoch
	// and refuse) or waits for us (and then revokes what we minted). Before this, five
	// unserialized pool statements let a reset committing mid-flight leave a live
	// post-reset session minted from pre-reset authorization.
	ctx := c.Request.Context()
	// #2450: resolve the tier BEFORE opening the transaction. GetTier is a Redis
	// GET that reads through to the subscriptions table on a miss, so calling it
	// under the row lock would acquire a SECOND pool connection while this handler
	// already holds one for the tx — under a login burst approaching MaxOpenConns
	// that deadlocks until statement timeout. It also extended the hold on the
	// same users-row lock every destructive reset needs. The tier is only a JWT
	// claim and needs no consistent snapshot with the locked read.
	tier := h.entCache.GetTier(ctx, userID)
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}
	defer h.rollbackLoginMint(tx)
	userAuthority, err := lockMintUserTx(ctx, tx, userID)
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidCredentials, errMsgLoginFailed)
		return false
	}

	// Reading disabled, email_verified and credential_epoch in this same locked
	// snapshot keeps the terminal gate, the JWT claim, and the returned user
	// mutually consistent.
	var user models.User
	var rawEmail sql.NullString
	var credEpoch sql.NullString
	if err := tx.QueryRowContext(ctx,
		`SELECT id, email, username, password_hash, display_name, bio, avatar_url, COALESCE(links, '[]'::jsonb),
		        email_verified, age_verified, setup_completed_at IS NULL, created_at, updated_at, password_login_disabled, disabled, credential_epoch
		 FROM users WHERE id = $1`, userID,
	).Scan(
		&user.ID, &rawEmail, &user.Username, &user.PasswordHash,
		&user.DisplayName, &user.Bio, &user.AvatarURL, &user.Links,
		&user.EmailVerified, &user.AgeVerified, &user.MFASetupRequired,
		&user.CreatedAt, &user.UpdatedAt, &user.PasswordLoginDisabled, &user.Disabled, &credEpoch,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}
	user.Email = rawEmail.String
	if user.Disabled {
		h.emitHTTPEvent(c, accountDisabledEvent())
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_disabled"})
		return false
	}
	if rejectInRecoveryTx(c, tx, userID) {
		return false
	}

	// Refuse if the durable epoch advanced past the one this login was authorized
	// under. A claimless (pre-#2418) challenge presents "" and is refused for any
	// user who has rotated — fail closed. Log the outcome only, never epoch values.
	if err := credepoch.MatchEpoch(credEpoch, expectedEpoch); err != nil {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventCredentialEpoch, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonCredentialEpochMismatch})
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
		return false
	}
	if proof != nil {
		if err := proof(ctx, tx); err != nil {
			switch {
			case errors.Is(err, ErrMFAProofUnavailable):
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAUnavailable})
			default:
				c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
			}
			return false
		}
	}

	// Read the E2EE keys BEFORE minting anything. This ordering is load-bearing:
	// a user with no user_keys row must fail the login WITHOUT a refresh session
	// having been created (regression-locked by
	// TestLoginMissingE2EEKeysDoesNotCreateSession). Doing it after the commit
	// would leave a live session behind a 500.
	var keys models.UserKeys
	if err := tx.QueryRowContext(ctx,
		`SELECT user_id, wrapped_private_key, key_derivation_salt, key_version, key_derivation_alg
		 FROM user_keys WHERE user_id = $1`, userID,
	).Scan(&keys.UserID, &keys.WrappedPrivateKey, &keys.KeyDerivationSalt, &keys.KeyVersion, &keys.KeyDerivationAlg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}

	switch primaryAuthMethod {
	case securityevent.AuthLegacyProof:
		return h.writeUpgradeTicket(ctx, c, tx, userID)
	case securityevent.AuthPassword, securityevent.AuthSSO, securityevent.AuthSession:
	default:
		// Only these methods may ever make a session.
		h.log.Error("Login mint refused: method makes no session", "user_id", userID)
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
		return false
	}

	deviceName := c.GetHeader(headerDeviceName)
	ipAddress := c.ClientIP()
	userAgent := truncateUserAgent(c.GetHeader(headerUserAgent))
	machineID := c.GetHeader(headerMachineID)
	if err := displaceLoginRefreshRowsTx(ctx, tx, userAuthority, userID, machineID, ipAddress, userAgent); err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidCredentials, errMsgLoginFailed)
		return false
	}

	// Generate access token (JWT, 15 min). tokenID (the refresh-session id) is
	// minted first so the access token can carry it as the sid claim (#2201).
	tokenID := uuid.New().String()
	family, err := loginfamily.CreateFamilyTx(ctx, tx, userAuthority, credEpoch.String)
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidCredentials, errMsgLoginFailed)
		return false
	}
	prepared, err := prepareFamilyAccessTxWithOpts(ctx, tx, family, familyAccessOpts{
		sid:           tokenID,
		emailVerified: user.EmailVerified,
		noEmail:       !rawEmail.Valid || rawEmail.String == "",
		tier:          tier,
		primaryAuth:   true,
	})
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidCredentials, errMsgLoginFailed)
		return false
	}
	accessToken, err := prepared.Sign(h.jwtSecret)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}

	// Generate refresh token (random, 30 days)
	refreshToken, err := GenerateRefreshToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}

	// Store refresh token in database
	tokenHash := HashRefreshToken(refreshToken)
	expiresAt := time.Now().Add(30 * 24 * time.Hour)

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, device_name, ip_address, user_agent, expires_at, remember_me, machine_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		tokenID, userID, tokenHash, deviceName, ipAddress, userAgent, expiresAt, rememberMe, nilIfEmpty(machineID),
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}

	if err := tx.Commit(); err != nil {
		writeLoginFamilyError(c, loginfamily.NewError(loginfamily.ReasonCommitUnknown, err), errMsgInvalidCredentials, errMsgLoginFailed)
		return false
	}

	// Cookie MaxAge: 30 days if remember_me, session-scoped otherwise
	cookieMaxAge := 30 * 24 * 60 * 60
	if !rememberMe {
		cookieMaxAge = 0
	}
	SetRefreshCookie(c, refreshToken, cookieMaxAge)
	c.Header(middleware.SessionIssuedHeader, "true")
	c.Header(middleware.SessionIDHeader, tokenID)

	// A completed sign-in leaves the shared source failure counter alone. Its
	// key is a /32 or /64 bucket shared by other clients, so clearing it would
	// let any account holder there fail, sign in and repeat without a ban. It
	// decays with its window.
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonAuthenticationSucceeded, AuthMethod: primaryAuthMethod, RouteTemplate: securityevent.RouteAuthLogin})

	c.JSON(http.StatusOK, gin.H{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"session_id":    tokenID,
		"expires_in":    900,
		"remember_me":   rememberMe,
		"user":          user.PublicUser(entitlements.For(tier).UsernameChangeIntervalMonths),
		"e2ee_keys": gin.H{
			"wrapped_private_key": base64.StdEncoding.EncodeToString(keys.WrappedPrivateKey),
			"key_derivation_salt": base64.StdEncoding.EncodeToString(keys.KeyDerivationSalt),
			"key_version":         keys.KeyVersion,
			"key_derivation_alg":  keys.KeyDerivationAlg,
		},
	})
	return true
}

// loginPrimaryAuthMethod admits only values issued by the server's primary
// authentication paths. Empty is the legacy MFA-challenge format and maps to
// password; unknown nonempty values are rejected before any session mint.
func loginPrimaryAuthMethod(method securityevent.AuthMethod) (securityevent.AuthMethod, bool) {
	switch method {
	case "", securityevent.AuthPassword:
		return securityevent.AuthPassword, true
	case securityevent.AuthSSO, securityevent.AuthSession, securityevent.AuthLegacyProof:
		return method, true
	default:
		return "", false
	}
}

// Refresh handles access token refresh with token rotation.
// Each refresh token is single-use: a new refresh token is issued on every refresh.
// If a previously-used token is presented again, the request is rejected and the
// anomaly is logged. The replayed token is already revoked (single-use rotation).
func (h *Handler) Refresh(c *gin.Context) {
	refreshToken := h.extractRefreshToken(c)
	if refreshToken == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No refresh token provided"})
		return
	}

	tokenHash := HashRefreshToken(refreshToken)

	token, err := h.fetchActiveRefreshToken(tokenHash)
	if err != nil {
		h.handleRefreshTokenNotFound(c, err, tokenHash)
		return
	}
	if h.rejectTheftBlockedRefresh(c, token.UserID) {
		return
	}
	if time.Now().After(token.ExpiresAt) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Refresh token expired"})
		return
	}

	if h.checkRememberMeExpiry(c, token) {
		return
	}

	requestMachineID := c.GetHeader(headerMachineID)
	if h.checkMachineIDTheft(c, token, requestMachineID) {
		return
	}

	mfaSeen, blocked := h.checkPreMFASessionLock(c, token)
	if blocked {
		return
	}

	h.rotateAndRespond(c, token, requestMachineID, mfaSeen)
}

// extractRefreshToken gets the refresh token from cookie or X-Refresh-Token header.
func (h *Handler) extractRefreshToken(c *gin.Context) string {
	refreshToken, err := c.Cookie("refresh_token")
	if err != nil || refreshToken == "" {
		refreshToken = c.GetHeader(refreshTokenHeader)
	}
	return refreshToken
}

// fetchActiveRefreshToken looks up an active (non-revoked) refresh token by hash.
func (h *Handler) fetchActiveRefreshToken(tokenHash string) (models.RefreshToken, error) {
	var token models.RefreshToken
	var storedMachineID sql.NullString
	// JOIN users + u.disabled = FALSE so a disabled account's token is treated as
	// not-found (#1623). All selected columns are rt.-qualified after the JOIN.
	// Absent session metadata is normalized to "" here, not left NULL. The SSO
	// adapter (oauth_adapter.go) inserts a row omitting device_name, ip_address
	// and user_agent, and database/sql refuses NULL -> string, so without this
	// every SSO session 500s on its first refresh (#3290).
	//
	// host() rather than ::text, and the difference is measured, not assumed: a
	// bare inet column renders through inet_out as "192.168.1.42", while
	// ip_address::text yields "192.168.1.42/32". host() is byte-identical to
	// what every reader receives today, so only the NULL case changes. ::text
	// would append /32 and break net.ParseIP in internal/sessions'
	// maskIPAddress. Residual: host() drops a prefix length, but every writer
	// binds c.ClientIP(), a bare address stored as /32 or /128.
	err := h.db.QueryRow(
		`SELECT rt.id, rt.user_id, rt.token_hash,
		        COALESCE(rt.device_name, ''), COALESCE(host(rt.ip_address), ''), COALESCE(rt.user_agent, ''),
		        rt.expires_at, rt.created_at, rt.last_used_at, rt.remember_me, COALESCE(rt.machine_id, '')
		 FROM refresh_tokens rt
		 JOIN users u ON u.id = rt.user_id
		 WHERE rt.token_hash = $1 AND rt.revoked_at IS NULL AND u.disabled = FALSE`,
		tokenHash,
	).Scan(
		&token.ID, &token.UserID, &token.TokenHash, &token.DeviceName,
		&token.IPAddress, &token.UserAgent, &token.ExpiresAt, &token.CreatedAt,
		&token.LastUsedAt, &token.RememberMe, &storedMachineID,
	)
	if storedMachineID.Valid {
		token.MachineID = storedMachineID.String
	}
	return token, err
}

// handleRefreshTokenNotFound handles the case where no active refresh token was found.
// Includes replay detection and grace period recovery.
func (h *Handler) handleRefreshTokenNotFound(c *gin.Context, err error, tokenHash string) {
	if err != sql.ErrNoRows {
		h.log.Error("Refresh token lookup failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}

	// Replay detection: check if this token was already used (revoked but exists)
	if h.attemptGracePeriodRecovery(c, tokenHash) {
		return
	}

	h.log.Warn("Refresh token not active")
	c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
}

// graceReplayProof names the successor that already passed the pre-MFA check, on
// mfaSeen. Recovery sets both before it starts again.
type graceReplayProof struct {
	judgedID string
	mfaSeen  sql.NullTime
}

// attemptGracePeriodRecovery checks if a revoked token is within the grace period for crash recovery.
// Returns true if recovery was attempted (response already written), false to continue with rejection.
func (h *Handler) attemptGracePeriodRecovery(c *gin.Context, tokenHash string) bool {
	var revokedUserID, revokedIP, revokedUA, revokedMachineID string
	var revokedAt time.Time
	var revokedTokenID string
	revokeErr := h.db.QueryRow(
		// Same normalization as fetchActiveRefreshToken, and it MUST land in the
		// same commit: this reader is unreachable today only because that one
		// returns first, so fixing it alone arms this one (#3290).
		`SELECT id, user_id, revoked_at,
		        COALESCE(host(ip_address), ''), COALESCE(user_agent, ''), COALESCE(machine_id, '')
		 FROM refresh_tokens WHERE token_hash = $1 AND revoked_at IS NOT NULL`,
		tokenHash,
	).Scan(&revokedTokenID, &revokedUserID, &revokedAt, &revokedIP, &revokedUA, &revokedMachineID)
	// A missing lineage row is "not a replay, carry on"; a real DB error is not.
	// This used to be `revokeErr != nil || revokedUserID == ""`, which collapsed
	// both into a silent 401 and made an outage indistinguishable from a stale
	// token. The revokedUserID arm is dropped outright — user_id is NOT NULL, so
	// it was dead code that read like a real case (#3290).
	if errors.Is(revokeErr, sql.ErrNoRows) {
		return false
	}
	if revokeErr != nil {
		h.log.Error("Refresh grace recovery lookup failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}
	if h.rejectTheftBlockedRefresh(c, revokedUserID) {
		return true
	}

	requestIP := c.ClientIP()
	requestUA := truncateUserAgent(c.GetHeader(headerUserAgent))
	graceRequestMachineID := c.GetHeader(headerMachineID)

	// Three outcomes, not two (#3290). Coalescing the metadata columns makes an
	// absent value compare as "", which never equals a real client IP — so the
	// two-outcome form sent every benign SSO rotation race to the loud arm and
	// emitted a SeverityHigh replay event for it.
	//
	// IP, user-agent and machine ID are recorded evidence: stored absence is no
	// signal, but a recorded value must match even when the request omits it.
	// At least one known signal keeps an all-absent SSO row from recovering on lineage alone.
	ipKnown, ipOk := revokedIP != "", revokedIP == "" || revokedIP == requestIP
	uaKnown, uaOk := revokedUA != "", revokedUA == "" || revokedUA == requestUA
	midKnown, midOk := revokedMachineID != "", revokedMachineID == "" || revokedMachineID == graceRequestMachineID

	withinWindow := time.Since(revokedAt) < 30*time.Second
	anyKnown := ipKnown || uaKnown || midKnown
	allOk := ipOk && uaOk && midOk

	if withinWindow && anyKnown && allOk {
		// #2428: the disabled check now happens under the users-row lock inside
		// handleGracePeriodRefresh's transaction. No separate SELECT-then-act
		// pre-check here — that was the exact non-atomic pattern this work closes,
		// and a disable committing before the tx's locked read yields a 403 there.
		h.handleGracePeriodRefresh(c, revokedUserID, revokedTokenID, graceReplayProof{})
		return true
	}

	if withinWindow && !anyKnown {
		// QUIET REFUSE, within the grace window only. No signal was ever recorded
		// for this session, so nothing was refuted — an SSO row's first rotation
		// reaches here legitimately and a SeverityHigh event would be a false
		// positive. Outside the window remains a loud refusal.
		//
		// Fields deliberately exclude IP and User-Agent (observability principle 2).
		h.log.Info("Refresh grace replay refused without corroborating signal", "failure_class", "no_known_signal")
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		return true
	}

	// LOUD REFUSE — a known signal was refuted, or the window has passed.
	//
	// The restricted event records the denial without the comparison signals.
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventSession, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonRefreshReplay, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
	c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
	return true
}

// checkRememberMeExpiry checks if a remember-me token has expired due to prolonged offline inactivity.
// Returns true if the response was written (session expired).
func (h *Handler) checkRememberMeExpiry(c *gin.Context, token models.RefreshToken) bool {
	if !token.RememberMe {
		return false
	}
	ctx := context.Background()
	presenceKey := fmt.Sprintf("presence:%s", token.UserID)
	if _, presenceErr := h.redis.Get(ctx, presenceKey).Result(); presenceErr != redis.Nil {
		return false // User is online — skip
	}
	lastSeenKey := fmt.Sprintf("last_seen:%s", token.UserID)
	lastSeenStr, lsErr := h.redis.Get(ctx, lastSeenKey).Result()
	if lsErr != nil || lastSeenStr == "" {
		return false
	}
	lastSeenUnix, parseErr := strconv.ParseInt(lastSeenStr, 10, 64)
	if parseErr != nil {
		return false
	}
	if time.Since(time.Unix(lastSeenUnix, 0)) > 30*24*time.Hour {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Session expired due to prolonged inactivity"})
		return true
	}
	return false
}

// checkMachineIDTheft detects machine ID mismatches and handles suspicious/theft scenarios.
// Returns true if the response was written (blocked or MFA challenge sent).
func (h *Handler) checkMachineIDTheft(c *gin.Context, token models.RefreshToken, requestMachineID string) bool {
	midKnown, midOk := signalMatch(token.MachineID, requestMachineID)
	if !midKnown || midOk {
		return false // no machine-ID signal on one side, or the two agree
	}

	// The machine IDs disagree. Escalate to theft ONLY if a second signal
	// corroborates: handleTokenTheft revokes every session the user has,
	// disconnects them, and triggers key revocations, so an absent stored IP
	// must not reach it. Before #3290 this compared storedIP != requestIP
	// directly, which with a coalesced "" would fire on absence-as-value.
	//
	// Falling through preserves the existing suspicious-refresh policy: MFA is
	// required when configured; accounts without it retain their established allow
	// path. This is the proportionate response to an uncorroborated mismatch.
	//
	// UNREACHABLE TODAY: no writer produces machine_id set with ip_address NULL.
	// The SSO adapter omits all four columns; every other writer sets all four.
	// This is arming prevention, not a live fix — which is why it lands as its
	// own commit: revert exactly this and the fix stays intact.
	ipKnown, ipOk := token.IPAddress != "", token.IPAddress == "" || token.IPAddress == c.ClientIP()
	if ipKnown && !ipOk {
		return h.handleTokenTheft(c, token)
	}
	return h.handleSuspiciousMachineID(c, token)
}

// handleTokenTheft handles the case where both machine ID and IP differ — high risk token theft.
// Always returns true (response is written).
func (h *Handler) handleTokenTheft(c *gin.Context, token models.RefreshToken) bool {
	releaseLocalDeny := middleware.HoldLocalTokenTheftPending(token.UserID)

	revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), tokenTheftEnqueueTimeout)
	defer cancel()
	queuedInDB, queueErr := queueTokenTheftRevocation(revokeCtx, h.db, h.redis, token.UserID, h.recoveryWatchClient)
	if queueErr != nil {
		h.log.Error("Token theft revocation persistence failed")
	}
	if queuedInDB || queueErr == nil {
		releaseLocalDeny()
	}
	revocationComplete := false
	if queuedInDB {
		processCtx, cancelProcess := context.WithTimeout(revokeCtx, 2*time.Second)
		defer cancelProcess()
		if err := ProcessTokenTheftRevocation(processCtx, h.db, h.redis, token.UserID, h.recoveryWatchClient); err != nil {
			h.log.Error("Token theft session revocation failed")
			h.retryTokenTheftRecovery(token.UserID, false)
		} else {
			revocationComplete = true
		}
	} else if queueErr == nil {
		h.log.Warn("Token theft revocation deferred")
	} else {
		h.retryTokenTheftRecovery(token.UserID, true, releaseLocalDeny)
	}

	// Kill every socket now, whatever the revocation outcome: the deferred and
	// Redis-fallback branches have no terminal family for an exact fence yet.
	if uid, parseErr := uuid.Parse(token.UserID); parseErr == nil && h.hub != nil {
		h.hub.DisconnectUser(uid)
	}
	h.triggerTheftKeyRevocations(token.UserID)
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventSession, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonTokenTheftSuspected, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})

	if !revocationComplete {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Session revocation pending: retry later", "error_code": "session_revocation_pending"})
		return true
	}
	c.JSON(http.StatusUnauthorized, gin.H{
		"error": "Session terminated: potential token theft detected", "error_code": "session_theft_detected"})
	return true
}

// retryTokenTheftRecovery keeps trying until this event reaches a durable store
// and its sweep and cleanup complete. One worker per user handles distinct
// events in order, avoiding unbounded retry goroutines during an outage.
func (h *Handler) retryTokenTheftRecovery(userID string, needsEnqueue bool, releaseLocalDeny ...func()) {
	var release func()
	if len(releaseLocalDeny) > 0 {
		release = releaseLocalDeny[0]
	}
	h.theftRetryMu.Lock()
	if h.theftRetries == nil {
		h.theftRetries = make(map[string][]*tokenTheftRetryTask)
	}
	_, running := h.theftRetries[userID]
	h.theftRetries[userID] = append(h.theftRetries[userID], &tokenTheftRetryTask{needsEnqueue: needsEnqueue, releaseDeny: release})
	h.theftRetryMu.Unlock()
	if !running {
		go h.runTokenTheftRecoveryRetries(userID)
	}
}

func (h *Handler) runTokenTheftRecoveryRetries(userID string) {
	for {
		h.theftRetryMu.Lock()
		if len(h.theftRetries[userID]) == 0 {
			delete(h.theftRetries, userID)
			h.theftRetryMu.Unlock()
			return
		}
		task := h.theftRetries[userID][0]
		h.theftRetryMu.Unlock()
		retryCtx, cancel := newTokenTheftRecoveryContext(context.Background())
		accepted, err := h.retryTokenTheftRecoveryOnce(retryCtx, userID, task.needsEnqueue)
		cancel()
		if accepted {
			task.needsEnqueue = false
			if task.releaseDeny != nil {
				task.releaseDeny()
				task.releaseDeny = nil
			}
		}
		if err == nil {
			h.theftRetryMu.Lock()
			h.theftRetries[userID] = h.theftRetries[userID][1:]
			h.theftRetryMu.Unlock()
			continue
		}
		h.log.Error("Token theft recovery retry failed")
		time.Sleep(time.Second)
	}
}

func (h *Handler) retryTokenTheftRecoveryOnce(ctx context.Context, userID string, needsEnqueue bool) (bool, error) {
	var queueErr error
	if needsEnqueue {
		var queuedInDB bool
		queuedInDB, queueErr = queueTokenTheftRevocation(ctx, h.db, h.redis, userID, h.recoveryWatchClient)
		if !queuedInDB {
			return queueErr == nil, queueErr
		}
	}
	processErr := ProcessTokenTheftRevocation(ctx, h.db, h.redis, userID, h.recoveryWatchClient)
	if queueErr == nil || processErr == nil {
		return true, processErr
	}
	return true, errors.Join(queueErr, fmt.Errorf("revoke refresh tokens after token theft retry: %w", processErr))
}

func (h *Handler) rejectTheftBlockedRefresh(c *gin.Context, userID string) bool {
	if h.redis == nil {
		h.log.Error("Refresh token-theft block unavailable")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}
	if err := middleware.CheckTokenTheftBlocked(c.Request.Context(), h.redis, h.db, userID); err != nil {
		if errors.Is(err, middleware.ErrTokenTheftRevocationPending) {
			h.log.Warn("Refresh rejected by token-theft block")
			c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		} else {
			h.log.Error("Refresh token-theft recovery store failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		}
		return true
	}
	return false
}

// The preflight gate can race a theft event. The second check runs after the
// user-row lock, which theft enqueue also holds until its pending row commits.
func (h *Handler) rejectPendingTheftInRefreshTx(c *gin.Context, tx *sql.Tx, userID string) bool {
	if middleware.LocalTokenTheftPending(userID) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		return true
	}
	var pending bool
	if err := tx.QueryRowContext(c.Request.Context(),
		`SELECT EXISTS (SELECT 1 FROM token_theft_pending_revocations WHERE user_id = $1)`, userID,
	).Scan(&pending); err != nil {
		h.log.Error("Refresh pending token-theft check failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}
	if pending {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		return true
	}
	if h.redis == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}
	checkCtx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	exists, err := h.redis.Exists(checkCtx, middleware.TokenTheftBlockedKey(userID)).Result()
	if err != nil {
		h.log.Error("Refresh token-theft marker check failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}
	if exists > 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		return true
	}
	return false
}

// handleSuspiciousMachineID handles same-IP but different machine ID — suspicious but not theft.
// Returns true if the response was written (MFA challenge sent), false to allow.
func (h *Handler) handleSuspiciousMachineID(c *gin.Context, token models.RefreshToken) bool {
	if h.mfaChecker == nil {
		h.log.Warn("Suspicious refresh allowed without available MFA")
		return false
	}

	ctx := c.Request.Context()
	loginMethods, loginMethodsErr := h.nonPrimaryLoginMethods(ctx, token.UserID)
	if loginMethodsErr != nil {
		h.log.Error("Suspicious refresh MFA login-method lookup failed")
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}
	if len(loginMethods) == 0 {
		h.log.Warn("Suspicious refresh allowed without eligible MFA")
		return false
	}
	if _, methodsErr := h.mfaChecker.GetEnabledMethods(ctx, token.UserID); methodsErr != nil {
		h.log.Error("Suspicious refresh MFA method lookup failed")
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}

	// #2418: stamp the epoch into the challenge. Unlike the GenerateLoginChallenge
	// failure below, this one does NOT degrade-to-allow: passing "" would mint a
	// claimless challenge that CompleteLogin rejects for a rotated user, turning a
	// transient DB blip into a confusing 401 at the END of the MFA flow. Surfacing
	// the read failure here is the honest, debuggable outcome.
	suspiciousEpoch, epochErr := h.readCredentialEpoch(ctx, token.UserID)
	if epochErr != nil {
		h.log.Error("Suspicious refresh credential-epoch lookup failed")
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}
	challengeToken, jti, mfaErr := h.mfaChecker.GenerateLoginChallenge(ctx, token.UserID, token.RememberMe, suspiciousEpoch, securityevent.AuthSession)
	if mfaErr != nil {
		h.log.Error("Suspicious refresh MFA challenge generation failed")
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}

	h.log.Warn("Suspicious refresh requires MFA")

	resp, respErr := h.buildMFAChallengeResponse(ctx, "suspicious_session_mfa", "Session verification required", challengeToken, token.UserID, jti)
	if respErr != nil {
		h.log.Error("Suspicious refresh MFA challenge response failed")
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return true
	}
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonChallengeRequired, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
	c.JSON(http.StatusForbidden, resp)
	return true
}

// checkPreMFASessionLock checks if a pre-MFA session needs an upgrade challenge.
// It returns the mfa_enabled_at it judged, and true if the response was written
// (MFA upgrade required).
func (h *Handler) checkPreMFASessionLock(c *gin.Context, token models.RefreshToken) (sql.NullTime, bool) {
	return h.preMFASessionLock(c, token, true)
}

// preMFASessionLock is checkPreMFASessionLock; with challenge false a session
// that owes the upgrade is refused with a plain 401 and no challenge, and its
// bypass stays: grace recovery must not spend what the live session earned.
func (h *Handler) preMFASessionLock(c *gin.Context, token models.RefreshToken, challenge bool) (sql.NullTime, bool) {
	if h.mfaChecker == nil {
		return sql.NullTime{}, false
	}

	ctx := c.Request.Context()
	// A session issued after MFA enrollment already satisfied sign-in policy.
	// Only older sessions need a method supported by the upgrade challenge.
	var mfaEnabledAt sql.NullTime
	if err := h.db.QueryRowContext(ctx, `SELECT mfa_enabled_at FROM users WHERE id = $1`, token.UserID).Scan(&mfaEnabledAt); err != nil {
		return mfaEnabledAt, h.failPreMFASessionLock(c)
	}
	if !mfaEnabledAt.Valid || !token.CreatedAt.Before(mfaEnabledAt.Time) {
		return mfaEnabledAt, false
	}

	loginMethods, err := h.nonPrimaryLoginMethods(ctx, token.UserID)
	if err != nil {
		return mfaEnabledAt, h.failPreMFASessionLock(c)
	}
	if len(loginMethods) == 0 {
		return mfaEnabledAt, false
	}
	if !challenge {
		h.log.Info("Refresh grace recovery refused for pre-MFA session")
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		return mfaEnabledAt, true
	}
	bypassKey := MFAUpgradeBypassKey(token.UserID, token.ID)
	bypass, err := h.redis.GetDel(ctx, bypassKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return mfaEnabledAt, h.failPreMFASessionLock(c)
	}
	if bypass == MFAUpgradeBypassValue(mfaEnabledAt.Time) {
		h.log.Info("Pre-MFA session bypass consumed")
		return mfaEnabledAt, false
	}

	challengeToken, jti, mfaErr := h.mfaChecker.GenerateUpgradeChallenge(ctx, token.UserID, token.ID)
	if mfaErr != nil {
		return mfaEnabledAt, h.failPreMFASessionLock(c)
	}

	h.log.Info("Pre-MFA session requires MFA verification")

	resp, respErr := h.buildMFAChallengeResponse(ctx, "mfa_upgrade_required",
		"This session was created before MFA was enabled. Please verify your identity.",
		challengeToken, token.UserID, jti)
	if respErr != nil {
		return mfaEnabledAt, h.failPreMFASessionLock(c)
	}
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonChallengeRequired, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
	c.JSON(http.StatusForbidden, resp)
	return mfaEnabledAt, true
}

// MFAUpgradeBypassKey binds a completed upgrade challenge to the exact refresh
// session that requested it. The MFA package writes this key; Refresh consumes it.
func MFAUpgradeBypassKey(userID, refreshSessionID string) string {
	return fmt.Sprintf("mfa_upgrade_bypass:%s:%s", userID, refreshSessionID)
}

// MFAUpgradeBypassValue ties a bypass to the enable it was earned against, so
// a later enable voids it.
func MFAUpgradeBypassValue(mfaEnabledAt time.Time) string {
	return strconv.FormatInt(mfaEnabledAt.UnixMicro(), 10)
}

// MFAChallengeRememberMeKey holds a login challenge's remember-me choice, keyed
// by the challenge's JTI. The MFA package writes and reads it; this package
// discards it when a challenge it generated is never sent.
func MFAChallengeRememberMeKey(jti string) string {
	return fmt.Sprintf("mfa_challenge:%s:remember_me", jti)
}

// discardLoginChallenge removes the state GenerateLoginChallenge stored for a
// challenge that will not be sent. It is best-effort: the key expires with the
// challenge, so a failed delete only leaves it until then. Its warning contains
// no request, account, or challenge data.
func (h *Handler) discardLoginChallenge(ctx context.Context, jti string) {
	if err := h.redis.Del(ctx, MFAChallengeRememberMeKey(jti)).Err(); err != nil {
		h.log.Warn("Unsent MFA login challenge cleanup failed")
	}
}

func (h *Handler) failPreMFASessionLock(c *gin.Context) bool {
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
	return true
}

// buildMFAChallengeResponse constructs the common MFA challenge JSON response with
// methods, recovery-only methods, and optional WebAuthn options.
//
// #2450: both method reads were blank-discarded, and this is the SHARED builder for the
// suspicious-refresh and MFA-upgrade challenges — so the defect handleMFAChallenge fixed
// on the login path was still live on two others. errcheck honors an explicit `_`, so the
// linter never flagged it (the review-only class in [internal]rules/backend.md, founding
// incidents #1142/#1154). On error the response shipped `"methods": []` beside a VALID
// challenge token: the client renders an MFA prompt with nothing selectable, the challenge
// JTI is burned, and nothing is logged.
//
// It now returns an error rather than a half-built response. Refresh callers fail closed
// before rotation; the point is to never ship an unusable challenge.
// ctx is the request context (was context.Background(), which discarded cancellation and
// deadline across three backing calls).
func (h *Handler) buildMFAChallengeResponse(ctx context.Context, errorCode, message, challengeToken, userID, jti string) (gin.H, error) {
	// loginMethods is load-bearing for the response — an empty list is the hard-stuck bug.
	loginMethods, err := h.nonPrimaryLoginMethods(ctx, userID)
	if err != nil {
		h.log.Error("MFA login-method lookup failed")
		return nil, fmt.Errorf("read MFA login methods: %w", err)
	}
	if len(loginMethods) == 0 {
		return nil, errors.New("no login-eligible MFA methods")
	}
	// allMethods only feeds the recovery-only hint, so it degrades to an empty hint.
	allMethods, err := h.mfaChecker.GetEnabledMethods(ctx, userID)
	if err != nil {
		h.log.Error("MFA enabled-method lookup failed")
	}

	offered, webauthnOptions, err := h.webAuthnLoginOffer(ctx, userID, jti, loginMethods)
	if err != nil {
		return nil, err
	}

	resp := gin.H{
		"error":               errorCode,
		"message":             message,
		"mfa_challenge_token": challengeToken,
		"methods":             offered,
	}

	recoveryOnly := computeRecoveryOnlyMethods(allMethods, loginMethods)
	if len(recoveryOnly) > 0 {
		resp["recovery_only_methods"] = recoveryOnly
	}
	if webauthnOptions != nil {
		resp["webauthn_options"] = webauthnOptions
	}
	if method := h.ChallengeDefaultMethod(ctx, userID, offered); method != "" {
		resp["default_method"] = method
	}

	return resp, nil
}

// computeRecoveryOnlyMethods returns methods in allMethods but not in loginMethods.
func computeRecoveryOnlyMethods(allMethods, loginMethods []string) []string {
	loginSet := make(map[string]bool, len(loginMethods))
	for _, m := range loginMethods {
		loginSet[m] = true
	}
	if loginSet["email_phone"] {
		loginSet["email"], loginSet["sms"] = true, true
	}
	var recoveryOnly []string
	for _, m := range allMethods {
		if !loginSet[m] {
			recoveryOnly = append(recoveryOnly, m)
		}
	}
	return recoveryOnly
}

// rejudgeAfterMFAEnabled repeats the pre-MFA check when MFA was turned on after
// it ran, and reports whether it answered the refresh. The successor row gets a
// fresh created_at, so a session rotated just after the enable would count as a
// post-MFA session for good. It releases tx, with its lock and connection, first.
func (h *Handler) rejudgeAfterMFAEnabled(c *gin.Context, tx *sql.Tx, token models.RefreshToken, requestMachineID string, seen, current sql.NullTime) bool {
	if h.mfaChecker == nil || !mfaEnabledSince(seen, current) || !token.CreatedAt.Before(current.Time) {
		return false
	}
	h.rollbackLoginMint(tx)
	if judged, blocked := h.checkPreMFASessionLock(c, token); !blocked {
		h.rotateAndRespond(c, token, requestMachineID, judged)
	}
	return true
}

// rotateAndRespond completes the refresh: revokes the old token, issues a new one, and responds.
// mfaSeen is the mfa_enabled_at checkPreMFASessionLock judged this session on.
func (h *Handler) rotateAndRespond(c *gin.Context, token models.RefreshToken, requestMachineID string, mfaSeen sql.NullTime) {
	newRefreshToken, err := GenerateRefreshToken()
	if err != nil {
		h.log.Error("Refresh token generation failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}

	newExpiry := token.ExpiresAt
	cookieMaxAge := 0
	if token.RememberMe {
		newExpiry = time.Now().Add(30 * 24 * time.Hour)
		cookieMaxAge = 30 * 24 * 60 * 60
	}

	newTokenHash := HashRefreshToken(newRefreshToken)
	newTokenID := uuid.New().String()
	propagatedMachineID := requestMachineID
	if propagatedMachineID == "" {
		propagatedMachineID = token.MachineID
	}

	// #2201 (Codex #2397 review): serialize this rotation against a concurrent
	// destructive credential reset. One transaction: lock the user row
	// FOR NO KEY UPDATE (the same lock the reset holds), read the epoch + disabled
	// state under it, revoke the SOURCE token only if still active, and mint the
	// successor. If a reset already revoked the source token (bulk revoke under
	// its own hold of this lock), the conditional revoke returns no rows and we
	// refuse — a pre-reset refresh token can no longer mint a fresh session under
	// the new epoch.
	ctx := c.Request.Context()
	tier := h.entCache.GetTier(ctx, token.UserID)
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("Refresh rotation transaction start failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}
	defer h.rollbackLoginMint(tx)
	userAuthority, err := lockMintUserTx(ctx, tx, token.UserID)
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}

	var refreshEmailVerified, disabled bool
	var refreshEmail sql.NullString
	var refreshCredEpoch sql.NullString
	var mfaEnabledAt sql.NullTime
	if err := tx.QueryRowContext(ctx,
		`SELECT email_verified, email, credential_epoch, disabled, mfa_enabled_at FROM users WHERE id = $1`, token.UserID,
	).Scan(&refreshEmailVerified, &refreshEmail, &refreshCredEpoch, &disabled, &mfaEnabledAt); err != nil {
		h.log.Error("Refresh rotation user lock failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}
	// #1623 disable/refresh race — now closed by the FOR NO KEY UPDATE lock above
	// (a concurrent disable serializes against it) rather than an EXISTS guard.
	if disabled {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_disabled"})
		return
	}
	if rejectInRecoveryTx(c, tx, token.UserID) {
		return
	}
	if h.rejudgeAfterMFAEnabled(c, tx, token, requestMachineID, mfaSeen, mfaEnabledAt) {
		return
	}
	if h.rejectPendingTheftInRefreshTx(c, tx, token.UserID) {
		return
	}

	family, err := guardRefreshFamilyTx(ctx, tx, userAuthority, token.ID)
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}
	prepared, err := prepareFamilyAccessTxWithOpts(ctx, tx, family, familyAccessOpts{
		sid:           newTokenID,
		emailVerified: refreshEmailVerified,
		noEmail:       !refreshEmail.Valid || refreshEmail.String == "",
		tier:          tier,
		primaryAuth:   false,
	})
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}
	accessToken, err := prepared.Sign(h.jwtSecret)
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}

	if !h.revokeAndInsertRotatedTokenTx(ctx, tx, c, token, rotatedRefreshToken{
		id:        newTokenID,
		hash:      newTokenHash,
		expiry:    newExpiry,
		machineID: propagatedMachineID,
	}) {
		return
	}

	if err := tx.Commit(); err != nil {
		writeLoginFamilyError(c, loginfamily.NewError(loginfamily.ReasonCommitUnknown, err), errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}

	// Auto-purge old revoked sessions (> 90 days) — best-effort, post-commit.
	_, _ = h.db.Exec(
		`DELETE FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL '90 days'`,
		token.UserID)

	SetRefreshCookie(c, newRefreshToken, cookieMaxAge)

	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventSession, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonRefreshRotated, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
	c.JSON(http.StatusOK, gin.H{
		"access_token":        accessToken,
		"refresh_token":       newRefreshToken,
		"session_id":          newTokenID,
		"previous_session_id": token.ID,
		"expires_in":          900,
	})
}

type rotatedRefreshToken struct {
	id        string
	hash      string
	expiry    time.Time
	machineID string
}

func (h *Handler) revokeAndInsertRotatedTokenTx(
	ctx context.Context,
	tx *sql.Tx,
	c *gin.Context,
	token models.RefreshToken,
	next rotatedRefreshToken,
) bool {
	var revokedID string
	// Lock before checking the current clock: an UPDATE predicate can be
	// evaluated before waiting for a row lock held without a tuple change.
	err := tx.QueryRowContext(ctx,
		`SELECT id FROM refresh_tokens WHERE id = $1 AND revoked_at IS NULL FOR UPDATE`,
		token.ID,
	).Scan(&revokedID)
	if err == nil {
		err = tx.QueryRowContext(ctx,
			`UPDATE refresh_tokens SET revoked_at = NOW(), last_used_at = NOW()
			 WHERE id = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp() RETURNING id`,
			token.ID,
		).Scan(&revokedID)
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// The source was revoked or expired before locked consumption.
			c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgRefreshFailed})
			return false
		}
		h.log.Error("Refresh token revocation failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return false
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, device_name, ip_address, user_agent, expires_at, remember_me, machine_id, predecessor_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		next.id, token.UserID, next.hash, token.DeviceName,
		c.ClientIP(), truncateUserAgent(c.GetHeader(headerUserAgent)),
		next.expiry, token.RememberMe, nilIfEmpty(next.machineID), token.ID,
	); err != nil {
		h.log.Error("Refresh token storage failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return false
	}
	return true
}

// handleGracePeriodRefresh recovers a session when a recently-revoked refresh token
// is replayed within the grace period — the client process was killed between the
// server revoking the old token and the client persisting the rotated one. It selects
// the exact successor by predecessor_id lineage (#2428), revokes it, and mints a fresh
// pair, all inside one users FOR NO KEY UPDATE transaction so it composes with the
// #2201 credential-epoch fence. The 30s window check already happened in the caller
// (attemptGracePeriodRecovery); recovery keys on revokedTokenID, not the timestamp.
func (h *Handler) handleGracePeriodRefresh(c *gin.Context, userID, revokedTokenID string, proof graceReplayProof) {
	ctx := c.Request.Context()
	tier := h.entCache.GetTier(ctx, userID)
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("Refresh grace recovery transaction start failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}
	defer h.rollbackLoginMint(tx)
	userAuthority, err := lockMintUserTx(ctx, tx, userID)
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}

	// Lock the user row (the same lock a destructive reset holds) and read epoch +
	// disabled under it, so grace recovery composes with the #2201 epoch fence.
	var graceEmailVerified, disabled bool
	var graceEmail sql.NullString
	var graceCredEpoch sql.NullString
	var mfaEnabledAt sql.NullTime
	if err := tx.QueryRowContext(ctx,
		`SELECT email_verified, email, credential_epoch, disabled, mfa_enabled_at FROM users WHERE id = $1`, userID,
	).Scan(&graceEmailVerified, &graceEmail, &graceCredEpoch, &disabled, &mfaEnabledAt); err != nil {
		h.log.Error("Refresh grace recovery user lock failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}
	if disabled {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_disabled"})
		return
	}
	if rejectInRecoveryTx(c, tx, userID) {
		return
	}
	if h.rejectPendingTheftInRefreshTx(c, tx, userID) {
		return
	}

	family, err := guardRefreshFamilyTx(ctx, tx, userAuthority, revokedTokenID)
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}

	// Exact lineage lookup: the still-live token whose predecessor is the replayed
	// token. A foreign concurrent/post-reset token has no edge to revokedTokenID and
	// can never be selected. LIMIT 1 is defensive — the chain is strictly linear.
	// Lock the successor before final consumption checks its expiry again:
	// neither transaction-start NOW() nor a predicate evaluated before a row-lock
	// wait proves that the successor is still live after that wait (#2428 CWE-613).
	var successor models.RefreshToken
	var successorMachineID sql.NullString
	err = tx.QueryRowContext(ctx,
		// device_name coalesced for the same reason as the readers above. Not
		// reachable today — every successor is written by a Go string writer, so
		// the column is "" rather than NULL — but it is the same latent shape one
		// arming away, and the carry-forward at :2118 propagates whatever it
		// reads (#3290).
		`SELECT id, user_id, COALESCE(device_name, ''), expires_at, created_at, remember_me, COALESCE(machine_id, '')
		 FROM refresh_tokens
		 WHERE predecessor_id = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp()
		 ORDER BY created_at DESC LIMIT 1 FOR UPDATE`,
		revokedTokenID,
	).Scan(
		&successor.ID, &successor.UserID, &successor.DeviceName,
		&successor.ExpiresAt, &successor.CreatedAt, &successor.RememberMe, &successorMachineID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		// No live successor in this lineage — nothing to recover; stale replay.
		h.log.Warn("Refresh grace recovery has no live successor")
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		return
	}
	if err != nil {
		// A real query/DB error must be observable, not collapsed into a 401.
		h.log.Error("Refresh grace recovery successor lookup failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}
	if successorMachineID.Valid {
		successor.MachineID = successorMachineID.String
	}
	// Rotation may have first recorded a machine binding on this successor.
	graceMachineID := c.GetHeader(headerMachineID)
	if successor.MachineID != "" && successor.MachineID != graceMachineID {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventSession, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonRefreshReplay, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		return
	}

	if successor.UserID != userID {
		writeLoginFamilyError(c, loginfamily.NewError(loginfamily.ReasonAccessIdentity, nil), errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}
	if err := verifyRefreshFamilySIDTx(ctx, tx, family, successor.ID); err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}
	// The replacement row gets a fresh created_at, so without this check a
	// session rotated before MFA was enabled would leave recovery as a
	// post-MFA session. Recovery is judged on the successor it replaces and
	// offers no challenge: an MFA ceremony outlasts the 30 s window, so its retry
	// would land on the loud replay refusal. That session simply ends instead.
	if h.restartGraceForMFA(c, tx, revokedTokenID, successor, mfaEnabledAt, proof) {
		return
	}

	// Revoke the successor (never delivered to the client) — checked, inside the tx.
	var revokedSuccessorID string
	revokeErr := tx.QueryRowContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = NOW(), last_used_at = NOW()
		 WHERE id = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp() RETURNING id`,
		successor.ID,
	).Scan(&revokedSuccessorID)
	if errors.Is(revokeErr, sql.ErrNoRows) {
		// The successor was revoked or expired before locked consumption.
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidRefreshToken})
		return
	}
	if revokeErr != nil {
		h.log.Error("Refresh grace recovery successor revocation failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}

	// Mint the fresh successor', chaining lineage to the token it replaces (D1).
	newRefreshToken, err := GenerateRefreshToken()
	if err != nil {
		h.log.Error("Refresh grace recovery token generation failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}
	newExpiry := successor.ExpiresAt
	cookieMaxAge := 0
	if successor.RememberMe {
		newExpiry = time.Now().Add(30 * 24 * time.Hour)
		cookieMaxAge = 30 * 24 * 60 * 60
	}
	newTokenHash := HashRefreshToken(newRefreshToken)
	newTokenID := uuid.New().String()
	prepared, err := prepareFamilyAccessTxWithOpts(ctx, tx, family, familyAccessOpts{
		sid:           newTokenID,
		emailVerified: graceEmailVerified,
		noEmail:       !graceEmail.Valid || graceEmail.String == "",
		tier:          tier,
		primaryAuth:   false,
	})
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}
	accessToken, err := prepared.Sign(h.jwtSecret)
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, device_name, ip_address, user_agent, expires_at, remember_me, machine_id, predecessor_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		newTokenID, userID, newTokenHash, successor.DeviceName,
		c.ClientIP(), truncateUserAgent(c.GetHeader(headerUserAgent)),
		newExpiry, successor.RememberMe, nilIfEmpty(graceMachineID), successor.ID,
	); err != nil {
		h.log.Error("Refresh grace recovery token storage failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgRefreshFailed})
		return
	}

	if err := tx.Commit(); err != nil {
		writeLoginFamilyError(c, loginfamily.NewError(loginfamily.ReasonCommitUnknown, err), errMsgInvalidRefreshToken, errMsgRefreshFailed)
		return
	}

	SetRefreshCookie(c, newRefreshToken, cookieMaxAge)

	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventSession, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonRefreshRotated, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthRefresh})
	c.JSON(http.StatusOK, gin.H{
		"access_token":        accessToken,
		"refresh_token":       newRefreshToken,
		"session_id":          newTokenID,
		"previous_session_id": revokedTokenID,
		"expires_in":          900,
	})
}

// restartGraceForMFA runs the pre-MFA check a successor still owes and answers the
// request: with a refusal, or by starting recovery again. It returns false,
// having done nothing, when no check is owed.
//
// The check reads through the connection pool, so it runs with tx rolled back:
// held, its connection and users row let concurrent replays fill the pool behind
// it, and the check then never gets a connection. The next pass accepts only this
// judgement of this successor.
func (h *Handler) restartGraceForMFA(c *gin.Context, tx *sql.Tx, revokedTokenID string, successor models.RefreshToken, mfaEnabledAt sql.NullTime, proof graceReplayProof) bool {
	if h.mfaChecker == nil || !mfaEnabledAt.Valid || !successor.CreatedAt.Before(mfaEnabledAt.Time) {
		return false
	}
	if successor.ID == proof.judgedID && !mfaEnabledSince(proof.mfaSeen, mfaEnabledAt) {
		return false
	}
	h.rollbackLoginMint(tx)
	seen, blocked := h.preMFASessionLock(c, successor, false)
	if !blocked {
		proof.judgedID, proof.mfaSeen = successor.ID, seen
		h.handleGracePeriodRefresh(c, successor.UserID, revokedTokenID, proof)
	}
	return true
}

// triggerTheftKeyRevocations inserts key_revocations records for all E2EE channels
// that the compromised user has access to. This is called when token theft is detected
// (different machine_id + different IP) because the attacker's session could have
// fetched wrapped channel keys.
func (h *Handler) triggerTheftKeyRevocations(userID string) {
	// Find all channels the user is a member of (all are encrypted under #201)
	rows, err := h.db.Query(
		`SELECT DISTINCT ck.channel_id
		 FROM channel_keys ck
		 JOIN channels ch ON ch.id = ck.channel_id
		 WHERE ck.user_id = $1`,
		userID,
	)
	if err != nil {
		h.log.Error("Token theft key-revocation channel lookup failed")
		return
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			h.log.Error("Token theft key-revocation channel cursor close failed")
		}
	}()
	channelIDs := make([]string, 0)
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			h.log.Error("Token theft key-revocation channel scan failed")
			return
		}
		channelIDs = append(channelIDs, channelID)
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Token theft key-revocation channel iteration failed")
		return
	}
	if err := rows.Close(); err != nil {
		h.log.Error("Token theft key-revocation channel cursor close failed")
		return
	}

	for _, channelID := range channelIDs {
		rotation, err := h.recordTheftKeyRevocation(userID, channelID)
		if err != nil {
			continue
		}
		if rotation != nil && h.keyBroadcaster != nil {
			h.keyBroadcaster(*rotation)
		}
	}

}

func (h *Handler) recordTheftKeyRevocation(userID, channelID string) (*keyrotation.Rotation, error) {
	tx, err := h.db.BeginTx(context.Background(), nil)
	if err != nil {
		h.log.Error("Token theft key-revocation transaction start failed")
		return nil, err
	}
	rotation, err := keyrotation.RecordKeyRevocationTx(
		context.Background(), tx, h.initialDistributorChecker,
		channelID, "theft_detected", userID, userID,
	)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Token theft key-revocation rollback failed")
		}
		h.log.Error("Token theft key-revocation record failed")
		return nil, err
	}
	return rotation, nil
}

// verifiedLogoutBearer checks the bearer without mutating its blacklist state.
func (h *Handler) verifiedLogoutBearer(c *gin.Context) (*Claims, error) {
	header := c.GetHeader("Authorization")
	if !strings.HasPrefix(header, bearerPrefix) {
		return nil, nil
	}
	claims, err := ValidateAccessToken(strings.TrimPrefix(header, bearerPrefix), h.jwtSecret)
	if err != nil || claims.ID == "" || claims.ExpiresAt == nil {
		return nil, loginfamily.NewError(loginfamily.ReasonAccessIdentity, err)
	}
	blacklisted, err := h.redis.Exists(c.Request.Context(), "blacklist:"+claims.ID).Result()
	if err != nil {
		return nil, loginfamily.NewError(loginfamily.ReasonSQLUnavailable, err)
	}
	if blacklisted != 0 {
		return nil, nil
	}
	return claims, nil
}

// Logout commits only the selected logical login. An invalid explicit target
// never falls through to an ambient cookie or bearer, and has no side effects.
func (h *Handler) Logout(c *gin.Context) {
	claims, err := h.verifiedLogoutBearer(c)
	if errors.Is(err, loginfamily.ErrDenied) {
		claims, err = nil, nil
	}
	if err != nil {
		writeLoginFamilyError(c, err, errMsgInvalidCredentials, errMsgInternalError)
		return
	}
	revoked := h.revokeLogoutSession(c, claims, c.GetHeader(refreshTokenHeader), c.GetHeader("X-Session-ID"))
	if revoked.err != nil {
		if errors.Is(revoked.err, errInvalidLogoutTarget) {
			c.JSON(http.StatusForbidden, gin.H{"error_code": "invalid_logout_target"})
			return
		}
		// An unknown commit may have terminalized the family: fence what committed.
		h.closeCommittedFamilies(c.Request.Context(), revoked.result)
		writeLoginFamilyError(c, revoked.err, errMsgInvalidCredentials, errMsgInternalError)
		return
	}
	if revoked.sessionID == "" {
		c.JSON(http.StatusOK, gin.H{"message": "Already logged out"})
		return
	}
	// Fence the logged-out family's sockets before answering. The durable owner
	// stays the delivery obligation for native media and any failed close.
	h.closeCommittedFamilies(c.Request.Context(), revoked.result)
	if revoked.blacklistBearer && claims != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 5*time.Second)
		defer cancel()
		if err := middleware.BlacklistToken(ctx, h.redis, claims.ID, time.Until(claims.ExpiresAt.Time)); err != nil {
			h.log.Error("Failed to blacklist committed logout bearer")
		}
	}
	attestation.CleanupTokensForSession(c.Request.Context(), h.redis, h.log, revoked.sessionID)
	if revoked.cookieAuthorized {
		SetRefreshCookie(c, "", -1)
	}
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventSession, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonSessionRevoked, AuthMethod: securityevent.AuthSession, RouteTemplate: securityevent.RouteAuthLogout})
	c.JSON(http.StatusOK, gin.H{"message": "Logged out successfully"})
}

// closeCommittedFamilies synchronously fences the sockets of every family a
// definite commit made terminal. A failure never rescinds the committed
// revocation: it is logged and left to the durable owner's reconciler.
func (h *Handler) closeCommittedFamilies(ctx context.Context, result loginfamily.RevocationResult) {
	if h.hub == nil || len(result.Owners) == 0 {
		return
	}
	if err := loginfamily.CloseCommittedFamilies(ctx, h.db, h.hub, result.Owners); err != nil {
		h.log.Warn("Revoked family socket close deferred to reconciliation")
	}
}

// logoutRevocation contains committed authority only; a commit whose outcome
// is unknown exposes no target for postcommit effects, only the owner
// locators, whose close reads committed terminal rows alone.
type logoutRevocation struct {
	userID              string
	sessionID           string
	cookieAuthorized    bool
	credentialPresented bool
	blacklistBearer     bool
	result              loginfamily.RevocationResult
	err                 error
}

// errInvalidLogoutTarget marks an attempt to select another live family with
// an otherwise valid bearer. It is not an idempotent missing-session case.
var errInvalidLogoutTarget = errors.New("invalid logout target")

type logoutSelection struct {
	sid              string
	tokenHash        string
	bearerAuthorized bool
	cookieAuthorized bool
}

func selectLogoutTarget(c *gin.Context, claims *Claims, refreshToken, sessionID string) logoutSelection {
	_, refreshPresent := c.Request.Header[http.CanonicalHeaderKey(refreshTokenHeader)]
	_, sessionPresent := c.Request.Header[http.CanonicalHeaderKey("X-Session-ID")]
	cookie, _ := c.Cookie("refresh_token")
	switch {
	case refreshToken != "" || refreshPresent:
		if refreshToken == "" {
			return logoutSelection{}
		}
		return logoutSelection{tokenHash: HashRefreshToken(refreshToken)}
	case sessionID != "" || sessionPresent:
		if sessionID == "" {
			return logoutSelection{}
		}
		if claims != nil {
			return logoutSelection{sid: sessionID, bearerAuthorized: true}
		}
		if cookie != "" {
			return logoutSelection{sid: sessionID, tokenHash: HashRefreshToken(cookie), cookieAuthorized: true}
		}
		return logoutSelection{sid: sessionID}
	case cookie != "":
		return logoutSelection{tokenHash: HashRefreshToken(cookie), cookieAuthorized: true}
	case claims != nil:
		return logoutSelection{sid: claims.SessionID, bearerAuthorized: true}
	default:
		return logoutSelection{}
	}
}

type logoutQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// The unlocked read discovers an owner only. The same credential is rechecked
// after the rollout and user locks, before acquiring the selected family.
func resolveLogoutSelection(ctx context.Context, q logoutQueryer, selection logoutSelection, claims *Claims) (userID, sid string, familyID uuid.UUID, err error) {
	if selection.sid != "" {
		if id, parseErr := uuid.Parse(selection.sid); parseErr != nil || id == uuid.Nil {
			return "", "", uuid.Nil, sql.ErrNoRows
		}
	}
	if selection.tokenHash != "" {
		err = q.QueryRowContext(ctx, `SELECT r.user_id,r.id,s.family_id FROM refresh_tokens r
   JOIN login_family_sids s ON s.sid=r.id AND s.user_id=r.user_id
   WHERE r.token_hash=$1 AND ($2='' OR r.id::text=$2) AND r.expires_at>clock_timestamp()`, selection.tokenHash, selection.sid).Scan(&userID, &sid, &familyID)
		return
	}
	if !selection.bearerAuthorized || claims == nil || selection.sid == "" {
		return "", "", uuid.Nil, sql.ErrNoRows
	}
	err = q.QueryRowContext(ctx, `SELECT user_id,sid,family_id FROM login_family_sids WHERE sid=$1 AND user_id=$2`, selection.sid, claims.UserID).Scan(&userID, &sid, &familyID)
	return
}

// A terminal bearer may authenticate its own idempotent logout, never a different
// live family. Epoch and exact signed lifetime are revalidated under U-N.
func logoutBearerFamilyTx(ctx context.Context, tx *sql.Tx, claims *Claims, target uuid.UUID) (uuid.UUID, error) {
	if claims == nil || claims.ExpiresAt == nil {
		return uuid.Nil, nil
	}
	sid, err := uuid.Parse(claims.SessionID)
	if err != nil {
		return uuid.Nil, loginfamily.NewError(loginfamily.ReasonAccessIdentity, err)
	}
	user, err := uuid.Parse(claims.UserID)
	if err != nil {
		return uuid.Nil, loginfamily.NewError(loginfamily.ReasonAccessIdentity, err)
	}
	var family uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT s.family_id FROM login_family_sids s
 JOIN login_families f ON f.family_id=s.family_id AND f.user_id=s.user_id
 JOIN users u ON u.id=s.user_id
 WHERE s.sid=$1 AND s.user_id=$2 AND s.access_expires_at=$3 AND s.access_expires_at>clock_timestamp()
 AND f.credential_epoch=$4 AND COALESCE(u.credential_epoch,'')=$4 AND NOT u.disabled
 AND (f.terminal_at IS NULL OR f.family_id=$5)`, sid, user, claims.ExpiresAt.Time, claims.CredentialEpoch, target).Scan(&family)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, loginfamily.NewError(loginfamily.ReasonSQLUnavailable, err)
	}
	return family, nil
}

func (h *Handler) revokeLogoutSession(c *gin.Context, claims *Claims, refreshToken, sessionID string) (result logoutRevocation) {
	selection := selectLogoutTarget(c, claims, refreshToken, sessionID)
	result.credentialPresented = refreshToken != "" || sessionID != "" || selection.tokenHash != "" || selection.bearerAuthorized
	ctx := c.Request.Context()
	userID, _, _, err := resolveLogoutSelection(ctx, h.db, selection, claims)
	if errors.Is(err, sql.ErrNoRows) {
		return result
	}
	if err != nil {
		result.err = loginfamily.NewError(loginfamily.ReasonSQLUnavailable, err)
		return result
	}
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		result.err = loginfamily.NewError(loginfamily.ReasonSQLUnavailable, err)
		return result
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			result = logoutRevocation{err: errors.Join(result.err, loginfamily.NewError(loginfamily.ReasonSQLUnavailable, rollbackErr))}
		}
	}()
	user, sid, family, found, err := lockLogoutSelectionTx(ctx, tx, userID, selection, claims)
	if err != nil || !found {
		result.err = err
		return result
	}
	bearerFamily, proceed, err := logoutBearerAuthorityTx(ctx, tx, claims, userID, family, selection.bearerAuthorized)
	if err != nil || !proceed {
		result.err = err
		return result
	}
	revoked, found, err := revokeLogoutTargetTx(ctx, tx, user, sid)
	if err != nil || !found {
		result.err = err
		return result
	}
	if err = tx.Commit(); err != nil {
		result.err = loginfamily.NewError(loginfamily.ReasonCommitUnknown, err)
		// Only the owner locators survive, so Logout can fence a durable
		// revocation; nothing else of an unconfirmed commit is exposed.
		result.result = loginfamily.RevocationResult{Owners: revoked.Owners}
		return result
	}
	result.userID, result.sessionID = userID, sid
	result.cookieAuthorized = selection.cookieAuthorized
	result.blacklistBearer = bearerFamily == family
	result.result = revoked
	return result
}

// lockLogoutSelectionTx takes the selected user's lock and re-resolves the
// selection under it. found is false when the user is denied, the selection
// no longer resolves, or it now names another user, all of which end the
// logout quietly.
func lockLogoutSelectionTx(
	ctx context.Context, tx *sql.Tx, userID string, selection logoutSelection, claims *Claims,
) (user loginfamily.UserAuthority, sid string, family uuid.UUID, found bool, err error) {
	user, err = lockMintUserTx(ctx, tx, userID)
	if errors.Is(err, loginfamily.ErrDenied) {
		return user, "", uuid.Nil, false, nil
	}
	if err != nil {
		return user, "", uuid.Nil, false, err
	}
	lockedUser, sid, family, err := resolveLogoutSelection(ctx, tx, selection, claims)
	if errors.Is(err, sql.ErrNoRows) {
		return user, "", uuid.Nil, false, nil
	}
	if err != nil {
		return user, "", uuid.Nil, false, loginfamily.NewError(loginfamily.ReasonSQLUnavailable, err)
	}
	if lockedUser != userID {
		return user, "", uuid.Nil, false, nil
	}
	return user, sid, family, true, nil
}

// logoutBearerAuthorityTx resolves the bearer's live family under the user
// lock and decides whether a bearer-authorized logout may revoke family. It
// never queries another user's authority while holding this user's prefix. A
// bearer with no live family ends the logout quietly; a bearer naming another
// family of the same account is refused with errInvalidLogoutTarget.
func logoutBearerAuthorityTx(
	ctx context.Context, tx *sql.Tx, claims *Claims, userID string, family uuid.UUID, bearerAuthorized bool,
) (uuid.UUID, bool, error) {
	bearerFamily := uuid.Nil
	if claims != nil && claims.UserID == userID {
		var err error
		bearerFamily, err = logoutBearerFamilyTx(ctx, tx, claims, family)
		if errors.Is(err, loginfamily.ErrDenied) {
			bearerFamily, err = uuid.Nil, nil
		}
		if err != nil {
			return uuid.Nil, false, err
		}
	}
	if !bearerAuthorized {
		return bearerFamily, true, nil
	}
	if bearerFamily == uuid.Nil {
		return uuid.Nil, false, nil
	}
	if bearerFamily != family {
		return uuid.Nil, false, errInvalidLogoutTarget
	}
	return bearerFamily, true, nil
}

// revokeLogoutTargetTx terminalizes the family owning sid. found is false when
// the session no longer resolves to a target, which ends the logout quietly.
func revokeLogoutTargetTx(
	ctx context.Context, tx *sql.Tx, user loginfamily.UserAuthority, sid string,
) (loginfamily.RevocationResult, bool, error) {
	sidID, err := uuid.Parse(sid)
	if err != nil {
		return loginfamily.RevocationResult{}, false, loginfamily.NewError(loginfamily.ReasonOwnershipInvalid, err)
	}
	targets, err := loginfamily.ResolveTargetSIDTx(ctx, tx, user, sidID)
	if errors.Is(err, loginfamily.ErrTargetNotFound) {
		return loginfamily.RevocationResult{}, false, nil
	}
	if err != nil {
		return loginfamily.RevocationResult{}, false, err
	}
	revoked, err := loginfamily.RevokeFamiliesTx(ctx, tx, targets, loginfamily.AuthCause{Scope: loginfamily.ScopeSession, Reason: loginfamily.ReasonLogout})
	if err != nil {
		return loginfamily.RevocationResult{}, false, err
	}
	return revoked, true, nil
}

// ── Account Recovery Endpoints ──────────────────────────────────────────────

const (
	recoveryMaxAttempts   = 5  // Legacy code: max wrong-code attempts before invalidating
	recoveryFailureLimit  = 10 // Legacy code: failures per address per window
	recoveryFailureWindow = 24 * time.Hour
)

// RecoveryTokenTTL is the lifetime of final recovery authority and of its
// spent marker (ADR-0046 decision 7). The device ceremony and the reset share
// it. Social recovery needed 24 hours and is paused; un-pausing it needs a
// request-scoped credential, not a longer token.
const RecoveryTokenTTL = 15 * time.Minute

const recoveryFailureKeyPrefix = "recovery_fail:"

// recoveryRecord is the legacy 6-digit code record, keyed by "recovery_code:{email}".
type recoveryRecord struct {
	CodeHash string `json:"code_hash"`
	UserID   string `json:"user_id"`
	SendID   string `json:"send_id,omitempty"`
	Attempts int    `json:"attempts"`
}

const (
	recoveryQueueCapacity = 64
	recoveryWorkerCount   = 4
	recoveryStoreTimeout  = 5 * time.Second
	// recoveryDrainTimeout caps the shutdown drain. Later shutdown stages share
	// one budget, so a stalled database or mail server must not consume it.
	recoveryDrainTimeout = 5 * time.Second
)

// recoveryJob is one accepted begin request.
type recoveryJob struct {
	addr   string
	format recoveryFormat
}

// generateRecoveryCode produces a cryptographically random 6-digit numeric code.
func generateRecoveryCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// hashRecoveryCode returns the SHA-256 hex digest of a recovery code.
func hashRecoveryCode(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

// recoveryRedisKey returns the Redis key for a pending legacy recovery code.
func recoveryRedisKey(email string) string {
	return fmt.Sprintf("recovery_code:%s", strings.ToLower(email))
}

const errValidEmailRequired = "Valid email is required"

// RecoveryBegin accepts account recovery without waiting for account resolution or delivery.
func (h *Handler) RecoveryBegin(c *gin.Context) {
	if h.effectiveEmailPolicy() == config.EmailPolicyDisabled {
		c.JSON(http.StatusForbidden, gin.H{
			"code":  errCodeEmailRecoveryBlocked,
			"error": "Email account recovery is disabled on this instance; use a recovery key, trusted device, or an operator-issued local recovery token",
		})
		return
	}
	var req struct {
		Email  string `json:"email" binding:"required"`
		Format string `json:"format"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Email is required"})
		return
	}

	addr := strings.ToLower(strings.TrimSpace(req.Email))
	if !validRecoveryEmail(addr) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errValidEmailRequired})
		return
	}
	format := recoveryFormatCode
	switch req.Format {
	case "", string(recoveryFormatCode):
	case string(recoveryFormatToken):
		format = recoveryFormatToken
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported recovery format"})
		return
	}
	if h.recoveryLegacyCodeOff {
		format = recoveryFormatToken
	}

	// Every accepted input takes the same bounded queue path. Account lookup,
	// Redis, and SMTP happen only on a worker, so none can affect response timing.
	h.enqueueRecoveryBegin(recoveryJob{addr: addr, format: format})

	// Always the same 200 for an address: the format depends only on the
	// request and the server's configuration, never on the account.
	c.JSON(http.StatusOK, gin.H{
		"message": "If an account exists with that email, a recovery email has been sent",
		"format":  string(format),
	})
}

func (h *Handler) enqueueRecoveryBegin(job recoveryJob) {
	h.startRecoveryWorkers()

	h.recoveryQueueMu.RLock()
	defer h.recoveryQueueMu.RUnlock()
	if h.recoveryQueueClosed {
		return
	}
	select {
	case h.recoveryQueue <- job:
	default:
		h.log.Warn("Recovery queue saturated", "failure_class", "recovery_queue_saturated")
	}
}

func (h *Handler) startRecoveryWorkers() {
	h.recoveryWorkersOnce.Do(func() {
		h.recoveryQueueMu.RLock()
		defer h.recoveryQueueMu.RUnlock()
		if h.recoveryQueueClosed {
			return
		}
		h.recoveryWorkers.Add(recoveryWorkerCount)
		for range recoveryWorkerCount {
			go func() {
				defer h.recoveryWorkers.Done()
				for job := range h.recoveryQueue {
					if h.recoveryAborted() {
						continue // drain abandoned: skip what is still queued
					}
					h.recoveryProcess(job)
				}
			}()
		}
	})
}

// CloseRecoveryJobs stops new recovery dispatches and drains accepted jobs
// and their deliveries for up to recoveryDrainTimeout. After that it cancels
// in-flight lookups, skips jobs still queued, and clears the stored secret of
// every delivery still in flight while Redis is open, so a send that fails
// after shutdown cannot leave a secret that was never sent. A delivery already
// talking to SMTP ends at its own connection deadline.
// Call it after HTTP drain and before closing the handler's database or Redis.
func (h *Handler) CloseRecoveryJobs() {
	h.recoveryQueueMu.Lock()
	if !h.recoveryQueueClosed {
		h.recoveryQueueClosed = true
		close(h.recoveryQueue)
	}
	h.recoveryQueueMu.Unlock()
	drained := make(chan struct{})
	go func() {
		h.recoveryWorkers.Wait()
		h.recoveryDeliveries.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(h.recoveryDrainTimeout):
		h.log.Warn("Recovery drain abandoned", "failure_class", "recovery_drain_abandoned")
		h.abortRecoveryJobs()
		h.clearInflightRecoveryCodes()
	}
}

// recoveryDelivery is one stored secret whose email is not yet confirmed sent.
type recoveryDelivery struct {
	addr    string
	secret  string
	format  recoveryFormat
	minutes int
	issue   recoveryIssue
}

func (h *Handler) abortRecoveryJobs() {
	if h.recoveryAbort != nil {
		h.recoveryAbortOnce.Do(func() { close(h.recoveryAbort) })
	}
}

// recoveryAborted reports whether CloseRecoveryJobs gave up on the drain.
func (h *Handler) recoveryAborted() bool {
	select {
	case <-h.recoveryAbort:
		return true
	default:
		return false
	}
}

// recoveryJobContext bounds one recovery job and ends it early when the drain
// is abandoned.
func (h *Handler) recoveryJobContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), recoveryStoreTimeout)
	if h.recoveryAbort != nil {
		go func() {
			select {
			case <-h.recoveryAbort:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, cancel
}

func (h *Handler) clearInflightRecoveryCodes() {
	h.recoveryInflightMu.Lock()
	pending := make([]*recoveryDelivery, 0, len(h.recoveryInflight))
	for d := range h.recoveryInflight {
		pending = append(pending, d)
	}
	h.recoveryInflightMu.Unlock()
	for _, d := range pending {
		h.clearUnsentRecoveryCode(d)
	}
}

// clearUnsentRecoveryCode deletes a delivery's record and slot and refunds its
// send, only if the slot is still the one this delivery took.
func (h *Handler) clearUnsentRecoveryCode(d *recoveryDelivery) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.clearUnsentRecovery(ctx, d.issue); err != nil {
		// An uncleared slot blocks the owner's next recovery email until it
		// expires, so this is an error, not a warning.
		h.log.Error("Failed to clear unsent recovery code", "failure_class", recoveryRedisFailureClass("recovery_unsent_code_cleanup", err))
	}
}

func (h *Handler) processRecoveryBegin(job recoveryJob) {
	ctx, cancel := h.recoveryJobContext()
	defer cancel()

	var userID string
	err := h.db.QueryRowContext(ctx,
		`SELECT id FROM users WHERE LOWER(email) = LOWER($1)`, job.addr,
	).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		err = h.db.QueryRowContext(ctx,
			`SELECT user_id FROM user_backup_emails
			 WHERE normalized_email = LOWER(TRIM($1))
			   AND verified_at IS NOT NULL
			   AND maturity_contested_at IS NULL
			   AND matures_at <= NOW()`, job.addr,
		).Scan(&userID)
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return
		}
		// The caller already received the generic response.
		h.log.Error("Failed to look up user for recovery", "failure_class", "recovery_account_lookup")
		return
	}
	h.issueAndDeliverRecovery(ctx, job, userID)
}

// issueAndDeliverRecovery stores a new recovery secret for userID and emails it
// to job.addr, unless the account already has a live recovery email in either
// format.
func (h *Handler) issueAndDeliverRecovery(ctx context.Context, job recoveryJob, userID string) {
	var sendIDBytes [16]byte
	if _, err := rand.Read(sendIDBytes[:]); err != nil {
		h.log.Error("Failed to generate recovery send identity", "failure_class", "recovery_send_identity")
		return
	}
	sendID := hex.EncodeToString(sendIDBytes[:])
	codeKey := ""

	var secret, recordKey string
	var value any
	var err error
	if job.format == recoveryFormatToken {
		secret, err = generateRecoveryEmailToken()
		recordKey = recoveryEmailTokenKey(secret)
		codeKey = recoveryRedisKey(job.addr)
		value = recoveryEmailTokenRecord{UserID: userID, SendID: sendID, Addr: strings.ToLower(job.addr)}
	} else {
		sendID = recoveryCodeSendPrefix + sendID
		secret, err = generateRecoveryCode()
		recordKey = recoveryRedisKey(job.addr)
		value = recoveryRecord{CodeHash: hashRecoveryCode(secret), UserID: userID, SendID: sendID}
	}
	if err != nil {
		h.log.Error("Failed to generate recovery code", "failure_class", "recovery_code_generation")
		return
	}
	record, err := json.Marshal(value)
	if err != nil {
		h.log.Error("Failed to marshal recovery record", "failure_class", "recovery_record_encoding")
		return
	}

	issue := recoveryIssue{
		RecordKey: recordKey,
		SlotKey:   recoverySlotKey(userID),
		SendsKey:  recoverySendsKey(userID),
		SendID:    sendID,
		Record:    record,
		CodeKey:   codeKey,
	}
	ttl, held, err := h.issueRecoveryRecord(ctx, issue)
	if err != nil {
		h.log.Error("Failed to store recovery code in Redis", "failure_class", "recovery_code_store")
		return
	}
	if held {
		// A live recovery email already holds this account's slot: send
		// nothing new. Its secret stays valid as long as the slot does.
		h.log.Info("Recovery code already pending; no new code sent")
		return
	}

	// Deliver off the shared workers. Only an existing account reaches SMTP,
	// so a worker held through delivery would delay the next queued address
	// only when an earlier one has an account. The SMTP dial timeout and
	// connection deadline bound each delivery, and CloseRecoveryJobs drains it.
	d := &recoveryDelivery{addr: job.addr, secret: secret, format: job.format, minutes: int(ttl / time.Minute), issue: issue}
	h.recoveryInflightMu.Lock()
	h.recoveryInflight[d] = struct{}{}
	h.recoveryInflightMu.Unlock()
	h.recoveryDeliveries.Add(1)
	go func() {
		defer h.recoveryDeliveries.Done()
		defer func() {
			h.recoveryInflightMu.Lock()
			delete(h.recoveryInflight, d)
			h.recoveryInflightMu.Unlock()
		}()
		h.deliverRecoveryCode(d)
	}()
}

// deliverRecoveryCode emails a stored recovery secret and clears it, with its
// slot and send count, if the send fails.
func (h *Handler) deliverRecoveryCode(d *recoveryDelivery) {
	if h.recoveryAborted() {
		// Shutdown gave up on the drain: send nothing and leave no unsent secret.
		h.clearUnsentRecoveryCode(d)
		return
	}
	if !h.recoverySendStillCurrent(d) {
		// A key replaced this code before it went out. Sending it now would
		// make the newest email hold a code that no longer works.
		h.log.Info("Recovery code replaced before delivery; not sent")
		return
	}
	if h.recoveryMail == nil {
		h.log.Error("Recovery email delivery is not configured", "failure_class", "recovery_delivery_not_configured", "format", d.format)
		h.clearUnsentRecoveryCode(d)
		return
	}
	var sendErr error
	if d.format == recoveryFormatToken {
		sendErr = h.recoveryMail.SendRecoveryKey(d.addr, d.secret, d.minutes)
	} else {
		sendErr = h.recoveryMail.SendRecoveryCode(d.addr, d.secret, d.minutes)
	}
	if sendErr != nil {
		class := "recovery_email_delivery"
		if errors.Is(sendErr, email.ErrDeliveryNotConfigured) {
			class = "recovery_delivery_not_configured"
		}
		h.log.Error("Failed to send recovery code email", "failure_class", class, "format", d.format)
		h.clearUnsentRecoveryCode(d)
		return
	}

	h.log.Info("Recovery code sent")
}

// validateRecoveryCodeFormat normalises and validates a 6-digit recovery code.
// Returns the cleaned code or an error message.
func validateRecoveryCodeFormat(raw string) (string, string) {
	code := strings.TrimSpace(strings.ReplaceAll(raw, "-", ""))
	if len(code) != 6 {
		return "", "Recovery code must be 6 digits"
	}
	for _, ch := range code {
		if ch < '0' || ch > '9' {
			return "", "Recovery code must be 6 digits"
		}
	}
	return code, ""
}

// consumeRecoveryCode commits redemption or a failed attempt only while the record is unchanged.
func (h *Handler) consumeRecoveryCode(ctx context.Context, redisKey, code string) (*recoveryRecord, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("consume recovery code: %w", err)
		}
		record, matched, err := h.watchRecoveryCodeAttempt(ctx, redisKey, code)
		if errors.Is(err, redis.TxFailedErr) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("consume recovery code: %w", err)
		}
		if !matched {
			return nil, redis.Nil
		}
		return &record, nil
	}
}

func (h *Handler) watchRecoveryCodeAttempt(ctx context.Context, redisKey, code string) (recoveryRecord, bool, error) {
	watchClient := h.redis
	if h.recoveryWatchClient != nil {
		var err error
		watchClient, err = h.recoveryWatchClient(ctx)
		if err != nil {
			return recoveryRecord{}, false, err
		}
	}
	var record recoveryRecord
	matched := false
	err := watchClient.Watch(ctx, func(tx *redis.Tx) error {
		var err error
		record, matched, err = commitRecoveryCodeAttempt(ctx, tx, redisKey, code)
		return err
	}, redisKey)
	if h.recoveryWatchClient != nil {
		if watchClient.Close() != nil {
			h.log.Warn("Recovery Redis attempt client cleanup failed")
		}
	}
	return record, matched, err
}

// watchOwnRecoverySlot WATCHes the account's send slot and returns its key when
// the slot still holds this code's send, or "" when it holds another send or
// nothing. The WATCH makes the caller's transaction fail if the slot changes.
func watchOwnRecoverySlot(ctx context.Context, tx *redis.Tx, record recoveryRecord) (string, error) {
	if record.UserID == "" || record.SendID == "" {
		return "", nil
	}
	slotKey := recoverySlotKey(record.UserID)
	if err := tx.Watch(ctx, slotKey).Err(); err != nil {
		return "", err
	}
	slot, err := tx.Get(ctx, slotKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return "", err
	}
	if slot != record.SendID {
		return "", nil
	}
	return slotKey, nil
}

func commitRecoveryCodeAttempt(ctx context.Context, tx *redis.Tx, redisKey, code string) (recoveryRecord, bool, error) {
	var record recoveryRecord
	data, err := tx.Get(ctx, redisKey).Bytes()
	if err != nil {
		return record, false, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return record, false, err
	}
	matched := record.Attempts < recoveryMaxAttempts &&
		subtle.ConstantTimeCompare([]byte(hashRecoveryCode(code)), []byte(record.CodeHash)) == 1
	if !matched {
		record.Attempts++
	}
	spent := matched || record.Attempts >= recoveryMaxAttempts
	// A spent code also frees the account's send slot when the slot is still
	// this code's, so a new recovery email can go out at once rather than the
	// owner waiting out the cooldown with no live code.
	slotKey := ""
	if spent {
		if slotKey, err = watchOwnRecoverySlot(ctx, tx, record); err != nil {
			return record, false, err
		}
	}
	_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		// The guess that spends the last attempt deletes the record rather
		// than keeping a dead one, so a new code can be sent at once.
		if spent {
			if slotKey != "" {
				pipe.Del(ctx, slotKey)
			}
			return pipe.Del(ctx, redisKey).Err()
		}
		updated, err := json.Marshal(record)
		if err != nil {
			return err
		}
		return pipe.SetArgs(ctx, redisKey, updated, redis.SetArgs{KeepTTL: true}).Err()
	})
	return record, matched, err
}

// buildVerifyCodeResponse constructs the response for a successful recovery code verification.
func (h *Handler) buildVerifyCodeResponse(ctx context.Context, tx *sql.Tx, recoveryToken, userID string) (gin.H, error) {
	resp := gin.H{"recovery_token": recoveryToken}

	var recoveryWrappedPrivateKey, recoveryKeySalt []byte
	var recoveryWrappedPrefsKey, recoveryPrefsKeySalt []byte
	err := tx.QueryRowContext(ctx,
		`SELECT recovery_wrapped_private_key, recovery_key_salt, recovery_wrapped_prefs_key, recovery_prefs_key_salt
		 FROM user_recovery_keys WHERE user_id = $1`, userID,
	).Scan(&recoveryWrappedPrivateKey, &recoveryKeySalt, &recoveryWrappedPrefsKey, &recoveryPrefsKeySalt)
	if err == nil {
		resp["has_recovery_key"] = true
		resp["recovery_wrapped_private_key"] = base64.StdEncoding.EncodeToString(recoveryWrappedPrivateKey)
		resp["recovery_key_salt"] = base64.StdEncoding.EncodeToString(recoveryKeySalt)
		if len(recoveryWrappedPrefsKey) > 0 {
			resp["recovery_wrapped_prefs_key"] = base64.StdEncoding.EncodeToString(recoveryWrappedPrefsKey)
		}
		if len(recoveryPrefsKeySalt) > 0 {
			resp["recovery_prefs_key_salt"] = base64.StdEncoding.EncodeToString(recoveryPrefsKeySalt)
		}
	} else if errors.Is(err, sql.ErrNoRows) {
		resp["has_recovery_key"] = false
	} else {
		return nil, err
	}

	id, err := uuid.Parse(userID)
	if err != nil {
		return nil, fmt.Errorf("parse recovery user: %w", err)
	}
	if resp["credential"], err = splitcredential.Read(ctx, tx, id); err != nil {
		return nil, err
	}
	// The client checks the private key it recovers against this one.
	var publicKey []byte
	if err := tx.QueryRowContext(ctx,
		`SELECT public_key FROM public_keys WHERE user_id = $1 ORDER BY key_version DESC LIMIT 1`, userID,
	).Scan(&publicKey); err == nil {
		resp["public_key"] = base64.StdEncoding.EncodeToString(publicKey)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("read recovery public key: %w", err)
	}
	return resp, nil
}

// addVerifyCodeHints retains advisory reads outside the protected transaction.
func (h *Handler) addVerifyCodeHints(resp gin.H, userID string) {
	// Trusted devices (table may not exist yet — non-fatal)
	var trustedDeviceCount int
	if err := h.db.QueryRow(`SELECT COUNT(*) FROM trusted_recovery_devices WHERE user_id = $1`, userID).Scan(&trustedDeviceCount); err != nil {
		resp["has_trusted_devices"] = false
	} else {
		resp["has_trusted_devices"] = trustedDeviceCount > 0
	}

	// Recovery circles (table may not exist yet — non-fatal)
	var recoveryCircleCount int
	if err := h.db.QueryRow(`SELECT COUNT(*) FROM recovery_circles WHERE user_id = $1`, userID).Scan(&recoveryCircleCount); err != nil {
		resp["has_recovery_circle"] = false
	} else {
		resp["has_recovery_circle"] = recoveryCircleCount > 0
	}

}

// RecoveryVerifyCode validates a recovery key, or a legacy recovery code, and
// returns a recovery token plus recovery key data.
func (h *Handler) RecoveryVerifyCode(c *gin.Context) {
	req, ok := parseRecoveryVerifyRequest(c, !h.recoveryLegacyCodeOff)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	if req.Token != "" {
		h.verifyRecoveryEmailToken(ctx, c, req.Token)
		return
	}

	budgetKey := recoveryFailureKeyPrefix + req.Email
	if !h.allowRecoveryFailureAttempt(ctx, c, budgetKey) {
		return
	}

	record, err := h.consumeRecoveryCode(ctx, recoveryRedisKey(req.Email), req.Code)
	if errors.Is(err, redis.Nil) {
		h.emitHTTPEvent(c, recoveryInvalidCredentialsEvent())
		if !middleware.RecordAuthFailure(c, h.redis, middleware.DefaultAuthBanConfig()) {
			return
		}
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidExpiredRecoveryCode, "attempts_remaining": 0})
		return
	}
	if err != nil {
		h.log.Error("Failed to verify recovery code", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return
	}
	// The budget is cleared only once recovery has completed: a consumed code
	// whose completion was refused or failed proved nothing that should
	// return the address's failed attempts.
	if h.recoveryPolicyAllowsEmailCompletion(ctx, c, record.UserID, req.Email) && h.CompleteRecovery(c, record.UserID, "email") {
		h.clearRecoveryFailureBudget(c, budgetKey)
	}
}

// verifyRecoveryEmailToken completes email recovery with a recovery key. A
// wrong, expired or used key gets one response, and nothing is counted against
// the account, so nobody can spend the owner's attempts. Every check that can
// fail for a server reason runs before the key is spent, so the owner can retry
// the same key after an outage.
func (h *Handler) verifyRecoveryEmailToken(ctx context.Context, c *gin.Context, token string) {
	if h.redis == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return
	}
	record, err := h.peekRecoveryEmailToken(ctx, token)
	if errors.Is(err, redis.Nil) {
		h.refuseRecoveryEmailToken(ctx, c)
		return
	}
	if err != nil {
		h.log.Error("Failed to read recovery key", "failure_class", recoveryKeyReadFailureClass(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return
	}
	addr, ok := h.recoveryKeyAccountAddr(ctx, c, token, record.UserID, record.Addr)
	if !ok {
		return
	}
	methods, ok := h.recoveryMethods(ctx, c, record.UserID)
	if !ok {
		return
	}
	if !h.redeemRecoveryEmailToken(ctx, c, token) {
		return
	}
	if len(methods) > 0 {
		h.issueRecoveryChallenge(ctx, c, record.UserID, methods, addr)
		return
	}
	if h.CompleteRecovery(c, record.UserID, "email") {
		h.clearRecoveryFailureBudget(c, recoveryFailureKeyPrefix+addr)
	}
}

// recoveryKeyAccountAddr returns the account's current address when it still
// matches the one the key was sent to. Otherwise it answers the request, and
// for a gone or moved account it discards the key and refuses it like any
// other unusable key.
func (h *Handler) recoveryKeyAccountAddr(ctx context.Context, c *gin.Context, token, userID, sentTo string) (string, bool) {
	var rawAddr sql.NullString
	err := h.db.QueryRowContext(ctx, `SELECT LOWER(email) FROM users WHERE id = $1`, userID).Scan(&rawAddr)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.log.Error("Failed to read account for recovery key", "failure_class", "recovery_key_account_lookup")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return "", false
	}
	if err == nil && rawAddr.Valid && rawAddr.String == sentTo {
		return rawAddr.String, true
	}
	if _, err := h.consumeRecoveryEmailToken(ctx, token); err != nil && !errors.Is(err, redis.Nil) {
		h.log.Warn("Failed to discard stale recovery key", "failure_class", recoveryKeyReadFailureClass(err))
	}
	h.refuseRecoveryEmailToken(ctx, c)
	return "", false
}

// redeemRecoveryEmailToken spends the key. A key a concurrent request already
// redeemed is refused like any other unusable key.
func (h *Handler) redeemRecoveryEmailToken(ctx context.Context, c *gin.Context, token string) bool {
	_, err := h.consumeRecoveryEmailToken(ctx, token)
	if err == nil {
		return true
	}
	if errors.Is(err, redis.Nil) {
		h.refuseRecoveryEmailToken(ctx, c)
		return false
	}
	h.log.Error("Failed to redeem recovery key", "failure_class", recoveryKeyReadFailureClass(err))
	c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
	return false
}

// refuseRecoveryEmailToken answers an unusable recovery key. The client
// address auth ban still counts it.
func (h *Handler) refuseRecoveryEmailToken(_ context.Context, c *gin.Context) {
	if !middleware.RecordAuthFailure(c, h.redis, middleware.DefaultAuthBanConfig()) {
		return
	}
	h.emitHTTPEvent(c, recoveryInvalidCredentialsEvent())
	c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidExpiredRecoveryCode})
}

func recoveryKeyReadFailureClass(err error) string {
	if errors.Is(err, errMalformedRecoveryKeyRecord) {
		return "recovery_key_record_malformed"
	}
	return recoveryRedisFailureClass("recovery_key_read", err)
}

// clearRecoveryFailureBudget resets the address's recovery failure budget
// after a completed recovery, on a context detached from the request so a
// client hang-up cannot cancel it. Best-effort: a failure fails toward more
// limiting.
func (h *Handler) clearRecoveryFailureBudget(c *gin.Context, budgetKey string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 5*time.Second)
	defer cancel()
	if err := h.redis.Del(ctx, budgetKey).Err(); err != nil {
		h.log.Warn("Failed to clear recovery attempt budget", "error", err)
	}
}

func (h *Handler) allowRecoveryFailureAttempt(ctx context.Context, c *gin.Context, key string) bool {
	if h.redis == nil {
		writeRecoveryBudgetUnavailable(c)
		return false
	}
	allowed, err := middleware.AllowUserAction(ctx, h.redis, key, recoveryFailureLimit, recoveryFailureWindow)
	if err != nil {
		h.log.Error("Recovery attempt budget unavailable", "error", err)
		writeRecoveryBudgetUnavailable(c)
		return false
	}
	if allowed {
		return true
	}
	ttl, err := h.redis.PTTL(ctx, key).Result()
	if err != nil {
		h.log.Error("Recovery attempt budget PTTL unavailable", "error", err)
		writeRecoveryBudgetUnavailable(c)
		return false
	}
	if ttl <= 0 {
		h.log.Error("Recovery attempt budget PTTL unavailable", "error", fmt.Errorf("non-positive PTTL %s", ttl))
		writeRecoveryBudgetUnavailable(c)
		return false
	}
	c.Header("Retry-After", strconv.Itoa(int((ttl+time.Second-1)/time.Second)))
	c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many verification attempts", "step_up_budget_exhausted": true})
	return false
}

// stepUpBudgetUnavailableMessage is stepup.ErrMsgBudgetUnavailable's text.
// internal/stepup imports this package, so the copy cannot be imported here.
const stepUpBudgetUnavailableMessage = "Verification is temporarily unavailable. Try again in a few minutes."

func writeRecoveryBudgetUnavailable(c *gin.Context) {
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": stepUpBudgetUnavailableMessage, "step_up_budget_unavailable": true})
}

// recoveryMethods reads the extra factors the account requires after email
// proof. On failure it writes the response and returns false.
func (h *Handler) recoveryMethods(ctx context.Context, c *gin.Context, userID string) ([]string, bool) {
	if h.mfaChecker == nil {
		h.log.Error("MFA checker not configured for recovery token generation")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return nil, false
	}
	methods, err := h.mfaChecker.GetRecoveryMethods(ctx, userID)
	if err != nil {
		h.log.Error("Failed to read recovery policy", "error_class", "recovery_policy")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errRecoveryVerificationFailed})
		return nil, false
	}
	return methods, true
}

func (h *Handler) recoveryPolicyAllowsEmailCompletion(ctx context.Context, c *gin.Context, userID, verifiedEmail string) bool {
	methods, ok := h.recoveryMethods(ctx, c, userID)
	if !ok {
		return false
	}
	if len(methods) > 0 {
		h.issueRecoveryChallenge(ctx, c, userID, methods, verifiedEmail)
		return false
	}
	return true
}

// recoveryVerifyRequest is a parsed verify request: Token is set for the key
// path, Email and Code for the legacy path.
type recoveryVerifyRequest struct {
	Email string
	Code  string
	Token string
}

const errRecoveryLegacyCodeOff = "This app version cannot complete recovery. Update the app."

// parseRecoveryVerifyRequest checks the request shape only. Every refusal here
// depends on the request and the server's configuration, never on an account.
func parseRecoveryVerifyRequest(c *gin.Context, legacyEnabled bool) (recoveryVerifyRequest, bool) {
	var body struct {
		Email string  `json:"email"`
		Code  *string `json:"code"`
		Token *string `json:"token"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "A recovery key or an email and code are required"})
		return recoveryVerifyRequest{}, false
	}
	if (body.Code == nil) == (body.Token == nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Send exactly one of a recovery key or a code"})
		return recoveryVerifyRequest{}, false
	}
	if body.Token != nil {
		// A key copied out of an email can carry line breaks inside it, and
		// base64url never contains whitespace, so drop all of it.
		token := strings.Join(strings.Fields(*body.Token), "")
		if !validRecoveryEmailToken(token) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid recovery key format"})
			return recoveryVerifyRequest{}, false
		}
		return recoveryVerifyRequest{Token: token}, true
	}
	if !legacyEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": errRecoveryLegacyCodeOff})
		return recoveryVerifyRequest{}, false
	}
	addr := strings.ToLower(strings.TrimSpace(body.Email))
	if !validRecoveryEmail(addr) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errValidEmailRequired})
		return recoveryVerifyRequest{}, false
	}
	code, errMsg := validateRecoveryCodeFormat(*body.Code)
	if errMsg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsg})
		return recoveryVerifyRequest{}, false
	}
	return recoveryVerifyRequest{Email: addr, Code: code}, true
}

// CompleteRecovery is called only after the recovery policy's required proofs.
func (h *Handler) CompleteRecovery(c *gin.Context, userID, verifiedFactor string) bool {
	if h.mfaChecker == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return false
	}
	return h.completeRecovery(c, userID, verifiedFactor, func(ctx context.Context, tx *sql.Tx) (string, string, error) {
		return h.mfaChecker.IssueRecoveryTokenTx(ctx, tx, userID, verifiedFactor)
	})
}

// recoveryChallengeTokenIssuer is implemented by MFA handlers that support a
// compound recovery proof bound to the signed recovery-challenge JTI.
type recoveryChallengeTokenIssuer interface {
	IssueRecoveryChallengeTokenTx(ctx context.Context, tx *sql.Tx, userID, recoveryJTI, verifiedFactor string) (token string, jti string, err error)
}

// CompleteRecoveryChallenge mints recovery authority only after the MFA
// verifier recorded every proof for this recovery challenge. The JTI is never
// derived from client JSON.
func (h *Handler) CompleteRecoveryChallenge(c *gin.Context, userID, verifiedFactor, recoveryJTI string) bool {
	issuer, ok := h.mfaChecker.(recoveryChallengeTokenIssuer)
	if !ok || recoveryJTI == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errRecoveryVerificationFailed})
		return false
	}
	return h.completeRecovery(c, userID, verifiedFactor, func(ctx context.Context, tx *sql.Tx) (string, string, error) {
		return issuer.IssueRecoveryChallengeTokenTx(ctx, tx, userID, recoveryJTI, verifiedFactor)
	})
}

type recoveryTokenIssuer func(context.Context, *sql.Tx) (string, string, error)

func (h *Handler) completeRecovery(c *gin.Context, userID, verifiedFactor string, issue recoveryTokenIssuer) bool {
	// The email or MFA verifier supplies this proof before final token issuance.
	tx, err := h.db.BeginTx(c.Request.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		writeRecoveryPolicyError(c, ErrRecoveryPolicyUnavailable)
		return false
	}
	defer h.rollbackRecoveryPolicyTx(tx)

	// Policy, the users lock and the stamped credential epoch are one decision.
	recoveryToken, _, err := issue(c.Request.Context(), tx)
	if err != nil {
		h.rollbackRecoveryPolicyTx(tx)
		if writeRecoveryPolicyError(c, err) {
			return false
		}
		h.log.Error("Failed to generate recovery token", "error_class", "recovery_token_issue")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return false
	}

	resp, err := h.buildVerifyCodeResponse(c.Request.Context(), tx, recoveryToken, userID)
	if err != nil {
		h.log.Error("Failed to load recovery key data", "error", err, "user_id", userID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return false
	}

	// An MFA-backed completion arrives here from the MFA challenge, not from
	// RecoveryVerifyCode, so it clears the address's email-code budget itself.
	// Recovery begins only from the primary address, which keys that budget.
	var budgetEmail string
	if verifiedFactor != "email" {
		var rawBudgetEmail sql.NullString
		if err := tx.QueryRowContext(c.Request.Context(),
			`SELECT LOWER(email) FROM users WHERE id = $1`, userID).Scan(&rawBudgetEmail); err != nil {
			h.log.Warn("Failed to read recovery address for budget clear", "error", err, "user_id", userID)
			budgetEmail = ""
		} else if rawBudgetEmail.Valid {
			budgetEmail = rawBudgetEmail.String
		}
	}

	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errRecoveryVerificationFailed})
		return false
	}
	if budgetEmail != "" {
		h.clearRecoveryFailureBudget(c, recoveryFailureKeyPrefix+budgetEmail)
	}
	h.addVerifyCodeHints(resp, userID)

	h.log.Info("Recovery verified, token issued", "user_id", userID)
	event := securityevent.Event{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonRecoveryVerified, AuthMethod: securityevent.AuthRecovery, RouteTemplate: securityevent.RouteRecoveryVerifyCode}
	if c.FullPath() == "/api/v1/auth/mfa/verify" {
		event.RouteTemplate = securityevent.RouteAuthMFAVerify
	}
	h.emitHTTPEvent(c, event)
	c.JSON(http.StatusOK, resp)
	return true
}

func (h *Handler) issueRecoveryChallenge(ctx context.Context, c *gin.Context, userID string, methods []string, verifiedEmail string) {
	token, jti, err := h.mfaChecker.GenerateRecoveryChallenge(ctx, userID, verifiedEmail)
	if writeRecoveryPolicyError(c, err) {
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryVerificationFailed})
		return
	}
	offered, options, err := h.webAuthnLoginOffer(ctx, userID, jti, methods)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAUnavailable})
		return
	}
	phoneOffer, offered, err := h.phoneChallengeOffer(ctx, userID, jti, offered, true)
	if err != nil {
		h.log.Error("Failed to read recovery phone MFA challenge offer", "error", err, "user_id", userID)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAUnavailable})
		return
	}
	resp := gin.H{"mfa_required": true, "mfa_challenge_token": token, "methods": offered}
	if options != nil {
		resp["webauthn_options"] = options
	}
	if phoneOffer != nil {
		resp["phone_mfa"] = phoneOffer
	}
	c.JSON(http.StatusOK, resp)
}

// validateAndConsumeRecoveryToken validates the recovery token via MFA checker and enforces single-use.
// On success returns the claims and the Redis key used for single-use tracking.
// On failure writes the HTTP response and returns nil.
func (h *Handler) validateAndConsumeRecoveryToken(c *gin.Context, tokenStr string, recordAuthFailure bool) (*RecoveryClaims, string) {
	if h.mfaChecker == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryNotConfigured})
		return nil, ""
	}
	claims, err := h.mfaChecker.ValidateRecoveryToken(c.Request.Context(), tokenStr)
	if writeRecoveryPolicyError(c, err) {
		return nil, ""
	}
	if err != nil {
		if recordAuthFailure {
			if !middleware.RecordAuthFailure(c, h.redis, middleware.DefaultAuthBanConfig()) {
				return nil, ""
			}
		}
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidExpiredRecoveryToken})
		return nil, ""
	}

	ctx := c.Request.Context()
	recoveryUsedKey := recoveryTokenUsedKey(claims.JTI)
	_, err = h.redis.SetArgs(ctx, recoveryUsedKey, "1", redis.SetArgs{TTL: RecoveryTokenTTL, Mode: "NX"}).Result()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Recovery token has already been used"})
		return nil, ""
	}
	if err != nil {
		h.log.Error("Failed to check recovery token usage", "error_class", "token_usage_check")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process recovery"})
		return nil, ""
	}
	return claims, recoveryUsedKey
}

// prepareRecoveryPassword validates password strength, hashes it, and decodes E2EE key fields.
// On failure writes the HTTP response (and cleans up the Redis used-key) and returns a non-nil error.
func (h *Handler) prepareRecoveryPassword(ctx context.Context, c *gin.Context, descriptor, password, wrappedB64, saltB64, recoveryUsedKey string) (string, []byte, []byte, error) {
	if err := CheckNewPassword(descriptor, password); err != nil {
		h.redis.Del(ctx, recoveryUsedKey)
		WriteNewPasswordError(c, err)
		return "", nil, nil, err
	}
	passwordHash, err := HashPassword(password)
	if err != nil {
		h.log.Error("Failed to hash new password", "error_class", "password_hash")
		h.redis.Del(ctx, recoveryUsedKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errFailedResetPwd})
		return "", nil, nil, err
	}
	wrappedKey, err := base64.StdEncoding.DecodeString(wrappedB64)
	if err != nil {
		h.redis.Del(ctx, recoveryUsedKey)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid wrapped_private_key format"})
		return "", nil, nil, err
	}
	kdSalt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		h.redis.Del(ctx, recoveryUsedKey)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid key_derivation_salt format"})
		return "", nil, nil, err
	}
	return passwordHash, wrappedKey, kdSalt, nil
}

// recoveryTxOp is a single SQL statement executed inside a recovery transaction.
type recoveryTxOp struct {
	query string
	args  []interface{}
	desc  string // human-readable for error logging
}

type recoveryPresenceResult struct {
	Operation presencehistory.AudienceOperation
	Plan      presencehistory.DeliveryPlan
	// Owners locate the families the epoch rotation made terminal; they are
	// uncommitted references until the completion proves the commit.
	Owners []loginfamily.DeliveryOwner
	// SupersededRequestID is the request id of the key binding the account
	// reset superseded, "" when it superseded none. Like Owners it is
	// uncommitted until the transaction returns nil.
	SupersededRequestID string
}

type recoveryWork func(context.Context, *sql.Tx) (recoveryPresenceResult, error)

// beginRecoveryFence publishes the credential-epoch blocked marker (#2201)
// before a recovery reset transaction. Fails closed (503/500) when the fence
// is unwired or entropy fails — a destructive credential flow must never run
// without epoch rotation. On failure the recovery token's used-marker is
// released so the caller may retry.
func (h *Handler) beginRecoveryFence(c *gin.Context, userID, recoveryUsedKey, errMsg string) (*credepoch.Op, bool) {
	ctx := c.Request.Context()
	if h.credFence == nil {
		h.log.Error("Recovery blocked: credential fence not wired", "error_class", "fence_missing")
		h.redis.Del(ctx, recoveryUsedKey)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsg})
		return nil, false
	}
	fenceOp, err := h.credFence.Begin(ctx, userID)
	if err != nil {
		h.log.Error("Recovery blocked: fence begin failed", "error_class", "fence_begin")
		h.redis.Del(ctx, recoveryUsedKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsg})
		return nil, false
	}
	return fenceOp, true
}

// recoveryPresenceOverrideResetOps discards preference ciphertext encrypted
// under the pre-recovery password-derived key. Deleting the preference
// cascades to its materialized exception rows. The shared forced-clear helper
// archives and erases Custom Status before this deletion in the same tx.
func recoveryPresenceOverrideResetOps(userID string) []recoveryTxOp {
	return []recoveryTxOp{
		{
			`DELETE FROM presence_override_preferences WHERE user_id = $1`,
			[]interface{}{userID},
			"Failed to reset presence override preferences",
		},
		{
			`DELETE FROM connection_vaults WHERE user_id = $1`,
			[]interface{}{userID},
			"Failed to reset connection vault",
		},
	}
}

// recoveryWork builds the recovery transaction's body. supersede is set by the
// account reset, which replaces the key: a bound key binding then moves to
// superseded before the ops list writes public_keys, so the fence trigger lets
// that write through.
func (h *Handler) recoveryWork(senderID uuid.UUID, fenceOp *credepoch.Op, credential splitcredential.Change, ops []recoveryTxOp, claims *RecoveryClaims, supersede bool) recoveryWork {
	return func(ctx context.Context, tx *sql.Tx) (recoveryPresenceResult, error) {
		if h.mfaChecker == nil {
			return recoveryPresenceResult{}, ErrRecoveryPolicyUnavailable
		}
		userAuthority, err := lockMintUserTx(ctx, tx, senderID.String())
		if err != nil {
			if errors.Is(err, loginfamily.ErrDenied) {
				return recoveryPresenceResult{}, ErrRecoveryPolicyUnavailable
			}
			return recoveryPresenceResult{}, err
		}
		// Existing recovery factor validation stays serialized by the users lock.
		if err := h.mfaChecker.ValidateRecoveryClaimsTx(ctx, tx, claims); err != nil {
			return recoveryPresenceResult{}, err
		}
		if fenceOp == nil {
			return recoveryPresenceResult{}, errors.New("recovery credential fence unavailable")
		}
		revoked, err := rotateRecoveryFamiliesTx(ctx, tx, senderID, userAuthority, fenceOp)
		if err != nil {
			return recoveryPresenceResult{}, err
		}
		forcedClear, err := h.presenceHistory.BeginForcedSecurityClear(ctx, tx, senderID)
		if err != nil {
			return recoveryPresenceResult{}, err
		}
		// The recovery factors prove the account, so a legacy one may move to
		// the split credential here.
		credential.FromLegacy = true
		if err := splitcredential.WriteTx(ctx, tx, senderID, credential); err != nil {
			return recoveryPresenceResult{}, err
		}
		supersededRequestID, err := recoveryWritesTx(ctx, tx, senderID, ops, supersede)
		if err != nil {
			return recoveryPresenceResult{}, err
		}
		return recoveryPresenceResult{
			Operation:           forcedClear.Operation,
			Plan:                forcedClear.Plan,
			Owners:              revoked.Owners,
			SupersededRequestID: supersededRequestID,
		}, nil
	}
}

// recoveryWritesTx runs the recovery's writes after the users chain. With
// supersede set it first moves a bound key binding to superseded, so the fence
// trigger lets the ops list's public_keys write through. Lock order (spec § 6):
// users and the chain above, then the binding FOR UPDATE, then user_keys and
// public_keys in the ops list. It returns the superseded binding's request id,
// or "" when it superseded none.
func recoveryWritesTx(ctx context.Context, tx *sql.Tx, senderID uuid.UUID, ops []recoveryTxOp, supersede bool) (string, error) {
	var supersededRequestID string
	if supersede {
		requestID, superseded, err := keystatus.SupersedeTx(ctx, tx, senderID.String())
		if err != nil {
			return "", err
		}
		if superseded {
			supersededRequestID = requestID
		}
	}
	for _, op := range ops {
		if _, err := tx.ExecContext(ctx, op.query, op.args...); err != nil {
			return "", fmt.Errorf("recovery statement %s: %w", op.desc, err)
		}
	}
	return supersededRequestID, nil
}

// rotateRecoveryFamiliesTx never constructs user authority or owns commit.
// Its caller has already completed the users-serialized factor prerequisite.
func rotateRecoveryFamiliesTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, user loginfamily.UserAuthority, op *credepoch.Op) (loginfamily.RevocationResult, error) {
	var previous string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, '') FROM users WHERE id=$1`, userID).Scan(&previous); err != nil {
		return loginfamily.RevocationResult{}, loginfamily.NewError(loginfamily.ReasonSQLUnavailable, err)
	}
	targets, err := loginfamily.CaptureEpochTargetsTx(ctx, tx, user, previous)
	if err != nil {
		return loginfamily.RevocationResult{}, err
	}
	owner, err := op.RotateTx(ctx, tx)
	if err != nil {
		return loginfamily.RevocationResult{}, err
	}
	return loginfamily.RevokeFamiliesForEpochTx(ctx, tx, targets, owner)
}

// execRecoveryTx owns the typed recovery callback and preserves token
// semantics across definite rollback versus ambiguous commit classification.
//
// fenceOp (#2201) rides the same classification: a pre-commit failure is a
// DEFINITE rollback (fenceOp.Rollback — the deferred tx.Rollback ran before
// any commit attempt); completion success is a DEFINITE commit
// (fenceOp.Commit); a completion error that is not an explicit rollback is
// AMBIGUOUS — ReconcileCommittedEviction checks the durable outbox row before
// publishing the exact superseded generation; the blocked marker's TTL plus DB
// read-through reconciles the cache state.
func (h *Handler) execRecoveryTx(
	ctx context.Context,
	c *gin.Context,
	recoveryUsedKey, errMsg string,
	fenceOp *credepoch.Op,
	work recoveryWork,
) (result recoveryPresenceResult, returnErr error) {
	tx, err := h.beginRecoveryTx(ctx, c, recoveryUsedKey, errMsg, fenceOp)
	if err != nil {
		return result, err
	}
	defer tx.Rollback() //nolint:errcheck
	defer func() {
		if rbErr := h.presenceHistory.RollbackTx(tx); rbErr != nil && rbErr != sql.ErrTxDone {
			returnErr = errors.Join(returnErr, rbErr)
			h.log.Error(errMsgFailedRollbackTx, "error_class", "rollback")
		}
	}()

	result, err = work(ctx, tx)
	if err != nil {
		h.redis.Del(ctx, recoveryUsedKey)
		if fenceOp != nil {
			fenceOp.Rollback(ctx) // definite: commit was never attempted
		}
		if WriteCredentialError(c, err) {
			return result, err // the client's values, not a fault of the server
		}
		h.log.Error("Recovery transaction failed", "error_class", "statement")
		if !writeRecoveryPolicyError(c, err) {
			writeLoginFamilyError(c, err, errMsg, errMsg)
		}
		return result, err
	}
	completion := h.presenceHistory.CompleteForcedSecurityClear(
		ctx,
		tx,
		presencehistory.ForcedClearResult{
			Mode:      presencehistory.ForcedSecurityClear,
			Operation: result.Operation,
			Plan:      result.Plan,
		},
	)
	// A possibly-durable reset fences the old families' sockets now. The owner
	// query reads only committed terminal rows, so a rolled-back reset closes
	// nothing; a failed close stays with the durable epoch owner.
	if completion.RequiresDisconnect() {
		h.closeCommittedFamilies(ctx, loginfamily.RevocationResult{Owners: result.Owners})
	}
	if completion.Err != nil {
		classifyRecoveryFenceCompletion(ctx, fenceOp, completion.Outcome)
		h.respondRecoveryPresenceFailure(c, errMsg, completion)
		return result, completion.Err
	}
	if fenceOp != nil {
		fenceOp.Commit(ctx)
	}
	return result, nil
}

// beginRecoveryTx opens the recovery transaction. A begin failure is a
// DEFINITE pre-commit failure: it releases the recovery token's used-marker,
// restores the fence (#2201), and writes the HTTP response.
func (h *Handler) beginRecoveryTx(ctx context.Context, c *gin.Context, recoveryUsedKey, errMsg string, fenceOp *credepoch.Op) (*sql.Tx, error) {
	tx, err := h.presenceHistory.BeginTx(ctx, nil)
	if err == nil && tx != nil {
		return tx, nil
	}
	if err == nil {
		err = errors.New("recovery transaction missing")
	}
	h.log.Error(errMsgFailedStartTransaction, "error_class", "begin")
	h.redis.Del(ctx, recoveryUsedKey)
	if fenceOp != nil {
		fenceOp.Rollback(ctx)
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsg})
	return nil, err
}

// classifyRecoveryFenceCompletion maps a failed forced-clear completion onto
// the fence op (#2201): an explicit rollback outcome is DEFINITE (restore the
// fence); any other completion error is an AMBIGUOUS commit, so reconcile the
// durable media-eviction row without claiming a definite commit or rollback.
func classifyRecoveryFenceCompletion(ctx context.Context, fenceOp *credepoch.Op, outcome presencehistory.ForcedClearOutcome) {
	if fenceOp == nil {
		return
	}
	if outcome == presencehistory.ForcedClearRolledBack {
		fenceOp.Rollback(ctx)
		return
	}
	fenceOp.ReconcileCommittedEviction(ctx)
}

// runRecoveryTransaction runs the recovery transaction whose body is work,
// built by recoveryWork. A nil error is a definite commit, and only then is
// the returned result meaningful.
func (h *Handler) runRecoveryTransaction(
	c *gin.Context,
	senderID uuid.UUID,
	recoveryUsedKey, errMsg string,
	fenceOp *credepoch.Op,
	work recoveryWork,
) (recoveryPresenceResult, error) {
	if h.presenceHistory == nil {
		h.redis.Del(c.Request.Context(), recoveryUsedKey)
		if fenceOp != nil {
			fenceOp.Rollback(c.Request.Context())
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsg})
		return recoveryPresenceResult{}, errors.New("recovery presence history unavailable")
	}
	workStarted := false
	var result recoveryPresenceResult
	err := h.presenceHistory.WithReadySenderMode(
		c.Request.Context(), senderID, presencehistory.ForcedSecurityClear, func() error {
			workStarted = true
			var workErr error
			result, workErr = h.execRecoveryTx(
				c.Request.Context(), c, recoveryUsedKey, errMsg, fenceOp, work,
			)
			return workErr
		})
	if err != nil && !workStarted {
		h.redis.Del(c.Request.Context(), recoveryUsedKey)
		if fenceOp != nil {
			fenceOp.Rollback(c.Request.Context()) // definite: work never started
		}
		h.respondRecoveryReadinessFailure(c, errMsg, err)
	}
	if err != nil {
		return recoveryPresenceResult{}, err
	}
	return result, nil
}

func (h *Handler) respondRecoveryReadinessFailure(c *gin.Context, errMsg string, err error) {
	status := http.StatusInternalServerError
	var serviceErr *presencehistory.ServiceError
	if errors.As(err, &serviceErr) {
		status = serviceErr.Status
		if serviceErr.RetryAfter > 0 {
			seconds := int64(serviceErr.RetryAfter.Round(time.Second) / time.Second)
			c.Header("Retry-After", strconv.FormatInt(seconds, 10))
		}
	}
	h.log.Error("Recovery presence readiness failed", "error_class", "readiness")
	c.JSON(status, gin.H{"error": errMsg})
}

func (h *Handler) respondRecoveryPresenceFailure(
	c *gin.Context,
	errMsg string,
	completion presencehistory.ForcedClearCompletion,
) {
	status := http.StatusInternalServerError
	if completion.Outcome == presencehistory.ForcedClearQuarantined {
		status = http.StatusServiceUnavailable
	}
	h.log.Error(
		"Recovery forced Custom Status clear failed",
		"error_class", recoveryForcedClearClass(completion.Outcome),
	)
	c.JSON(status, gin.H{"error": errMsg})
}

func recoveryForcedClearClass(outcome presencehistory.ForcedClearOutcome) string {
	switch outcome {
	case presencehistory.ForcedClearAcknowledged:
		return "acknowledged"
	case presencehistory.ForcedClearQuarantined:
		return "quarantined"
	case presencehistory.ForcedClearRolledBack:
		return "rolled_back"
	case presencehistory.ForcedClearSuperseded:
		return "superseded"
	default:
		return "unresolved"
	}
}

func (h *Handler) parseRecoverySenderID(
	c *gin.Context,
	claims *RecoveryClaims,
	recoveryUsedKey string,
) (uuid.UUID, bool) {
	senderID, err := uuid.Parse(claims.UserID)
	if err == nil {
		return senderID, true
	}
	h.redis.Del(c.Request.Context(), recoveryUsedKey)
	h.log.Error("Recovery identity validation failed", "error_class", "invalid_claim_identity")
	c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidExpiredRecoveryToken})
	return uuid.Nil, false
}

// decodeOptionalRecoveryKeys decodes optional recovery key fields from base64.
// Returns decoded bytes and an error message on failure.
func decodeOptionalRecoveryKeys(wrappedKey, keySalt, wrappedPrefsKey, prefsKeySalt string) (recKey, recSalt, recPrefsKey, recPrefsSalt []byte, errMsg string) {
	var err error
	recKey, err = base64.StdEncoding.DecodeString(wrappedKey)
	if err != nil {
		return nil, nil, nil, nil, "Invalid recovery_wrapped_private_key format"
	}
	recSalt, err = base64.StdEncoding.DecodeString(keySalt)
	if err != nil {
		return nil, nil, nil, nil, "Invalid recovery_key_salt format"
	}
	if wrappedPrefsKey != "" {
		recPrefsKey, err = base64.StdEncoding.DecodeString(wrappedPrefsKey)
		if err != nil {
			return nil, nil, nil, nil, "Invalid recovery_wrapped_prefs_key format"
		}
	}
	if prefsKeySalt != "" {
		recPrefsSalt, err = base64.StdEncoding.DecodeString(prefsKeySalt)
		if err != nil {
			return nil, nil, nil, nil, "Invalid recovery_prefs_key_salt format"
		}
	}
	return recKey, recSalt, recPrefsKey, recPrefsSalt, ""
}

// RecoveryResetPassword resets the user's password using a recovery token and re-wrapped keys.
func (h *Handler) RecoveryResetPassword(c *gin.Context) {
	var req struct {
		RecoveryToken             string `json:"recovery_token" binding:"required"`
		NewPassword               string `json:"new_password" binding:"required"`
		WrappedPrivateKey         string `json:"wrapped_private_key" binding:"required"`
		KeyDerivationSalt         string `json:"key_derivation_salt" binding:"required"`
		KeyDerivationAlg          string `json:"key_derivation_alg" binding:"required"`
		RecoveryWrappedPrivateKey string `json:"recovery_wrapped_private_key"`
		RecoveryKeySalt           string `json:"recovery_key_salt"`
		RecoveryWrappedPrefsKey   string `json:"recovery_wrapped_prefs_key"`
		RecoveryPrefsKeySalt      string `json:"recovery_prefs_key_salt"`
		CredentialFields
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	claims, recoveryUsedKey := h.validateAndConsumeRecoveryToken(c, req.RecoveryToken, true)
	if claims == nil {
		return
	}
	senderID, ok := h.parseRecoverySenderID(c, claims, recoveryUsedKey)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	passwordHash, wrappedKey, kdSalt, err := h.prepareRecoveryPassword(ctx, c, req.CredentialDescriptor, req.NewPassword, req.WrappedPrivateKey, req.KeyDerivationSalt, recoveryUsedKey)
	if err != nil {
		return
	}

	// #2201 review: decode the OPTIONAL recovery-key fields BEFORE the fence
	// side-effect. A bad-base64 field is client input; decoding it after
	// beginRecoveryFence (as before) let the early return strand the published
	// blocked: marker, fail-closing this user's HTTP/WS auth for the full 5m
	// blockedTTL. No transaction has started here, so validating first leaves
	// the fence untouched on bad input.
	var recoveryKeyOp *recoveryTxOp
	if req.RecoveryWrappedPrivateKey != "" && req.RecoveryKeySalt != "" {
		recKey, recSalt, recPrefsKey, recPrefsSalt, decErr := decodeOptionalRecoveryKeys(
			req.RecoveryWrappedPrivateKey, req.RecoveryKeySalt, req.RecoveryWrappedPrefsKey, req.RecoveryPrefsKeySalt)
		if decErr != "" {
			h.redis.Del(ctx, recoveryUsedKey)
			c.JSON(http.StatusBadRequest, gin.H{"error": decErr})
			return
		}
		recoveryKeyOp = &recoveryTxOp{
			`INSERT INTO user_recovery_keys (user_id, recovery_wrapped_private_key, recovery_key_salt, recovery_wrapped_prefs_key, recovery_prefs_key_salt)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (user_id) DO UPDATE SET
			     recovery_wrapped_private_key = EXCLUDED.recovery_wrapped_private_key,
			     recovery_key_salt = EXCLUDED.recovery_key_salt,
			     recovery_wrapped_prefs_key = EXCLUDED.recovery_wrapped_prefs_key,
			     recovery_prefs_key_salt = EXCLUDED.recovery_prefs_key_salt,
			     updated_at = NOW()`,
			[]interface{}{claims.UserID, recKey, recSalt, recPrefsKey, recPrefsSalt}, "Failed to upsert recovery key"}
	}

	// senderID.String(), never the raw claim (#3362). credepoch.Begin builds
	// Key(userID) INTERNALLY, so this is a key-builder call site that no grep for
	// `credepoch.Key(` reveals — and the recovery routes are UNAUTHENTICATED, so
	// AuthRequired's canonicalization structurally cannot reach them. This rail
	// states the invariant itself. senderID is the already-parsed uuid from
	// parseRecoverySenderID above.
	fenceOp, ok := h.beginRecoveryFence(c, senderID.String(), recoveryUsedKey, errFailedResetPwd)
	if !ok {
		return
	}

	ops := make([]recoveryTxOp, 0, 4)
	ops = append(ops,
		recoveryTxOp{`UPDATE user_keys SET wrapped_private_key = $1, key_derivation_salt = $2, key_derivation_alg = $3,
		         key_version = key_version + 1, updated_at = NOW() WHERE user_id = $4`,
			[]interface{}{wrappedKey, kdSalt, req.KeyDerivationAlg, claims.UserID}, "Failed to update user keys"},
	)
	if recoveryKeyOp != nil {
		ops = append(ops, *recoveryKeyOp)
	}

	ops = append(ops, recoveryPresenceOverrideResetOps(claims.UserID)...)
	ops = append(ops, recoveryTxOp{
		`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
		[]interface{}{claims.UserID}, "Failed to revoke refresh tokens"})

	// The reset keeps the key, so it supersedes no binding.
	if _, err := h.runRecoveryTransaction(
		c, senderID, recoveryUsedKey, errFailedResetPwd, fenceOp,
		h.recoveryWork(senderID, fenceOp, req.Change(passwordHash, req.KeyDerivationAlg, kdSalt), ops, claims, false),
	); err != nil {
		return
	}

	h.log.Info("Password reset via recovery", "operation", "forced_security_clear")
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonRecoveryReset, AuthMethod: securityevent.AuthRecovery, RouteTemplate: securityevent.RouteRecoveryResetPassword})
	c.JSON(http.StatusOK, gin.H{"message": "Password reset successfully. Please sign in with your new password."})
}

// RecoveryResetAccount performs a full account reset (new keys, all encrypted data lost).
func (h *Handler) RecoveryResetAccount(c *gin.Context) {
	var req struct {
		RecoveryToken       string `json:"recovery_token" binding:"required"`
		NewPassword         string `json:"new_password" binding:"required"`
		WrappedPrivateKey   string `json:"wrapped_private_key" binding:"required"`
		KeyDerivationSalt   string `json:"key_derivation_salt" binding:"required"`
		KeyDerivationAlg    string `json:"key_derivation_alg" binding:"required"`
		PublicKey           string `json:"public_key" binding:"required"`
		AcknowledgeDataLoss bool   `json:"acknowledge_data_loss"`
		CredentialFields
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	if !req.AcknowledgeDataLoss {
		c.JSON(http.StatusBadRequest, gin.H{"error": "You must acknowledge that all encrypted message history will be permanently lost"})
		return
	}

	claims, recoveryUsedKey := h.validateAndConsumeRecoveryToken(c, req.RecoveryToken, false)
	if claims == nil {
		return
	}
	senderID, ok := h.parseRecoverySenderID(c, claims, recoveryUsedKey)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	passwordHash, wrappedKey, kdSalt, err := h.prepareRecoveryPassword(ctx, c, req.CredentialDescriptor, req.NewPassword, req.WrappedPrivateKey, req.KeyDerivationSalt, recoveryUsedKey)
	if err != nil {
		return
	}

	publicKey, decErr := base64.StdEncoding.DecodeString(req.PublicKey)
	if decErr != nil {
		h.redis.Del(ctx, recoveryUsedKey)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid public_key format"})
		return
	}
	if err := ValidateE2EEPublicKey(publicKey); err != nil {
		h.redis.Del(ctx, recoveryUsedKey)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// senderID.String(), never the raw claim (#3362) — see the sibling call in
	// the password-reset flow above for why this rail cannot inherit the
	// invariant from AuthRequired.
	fenceOp, fok := h.beginRecoveryFence(c, senderID.String(), recoveryUsedKey, errFailedResetAccount)
	if !fok {
		return
	}

	ops := make([]recoveryTxOp, 0, 8)
	ops = append(ops,
		recoveryTxOp{`UPDATE user_keys SET wrapped_private_key = $1, key_derivation_salt = $2, key_derivation_alg = $3,
		         key_version = key_version + 1, updated_at = NOW() WHERE user_id = $4`,
			[]interface{}{wrappedKey, kdSalt, req.KeyDerivationAlg, claims.UserID}, "Failed to update user keys"},
		recoveryTxOp{`UPDATE public_keys SET public_key = $1, key_version = key_version + 1, created_at = NOW() WHERE user_id = $2`,
			[]interface{}{publicKey, claims.UserID}, "Failed to update public key"},
		recoveryTxOp{`DELETE FROM user_recovery_keys WHERE user_id = $1`,
			[]interface{}{claims.UserID}, "Failed to delete recovery keys"},
		recoveryTxOp{`DELETE FROM channel_initial_key_distributions WHERE creator_id = $1`,
			[]interface{}{claims.UserID}, "Failed to clear incomplete channel distributions"},
		recoveryTxOp{`DELETE FROM channel_keys WHERE user_id = $1`,
			[]interface{}{claims.UserID}, "Failed to delete channel keys"},
		recoveryTxOp{`DELETE FROM dm_channel_keys WHERE user_id = $1`,
			[]interface{}{claims.UserID}, "Failed to delete DM channel keys"},
	)
	ops = append(ops, recoveryPresenceOverrideResetOps(claims.UserID)...)
	ops = append(ops, recoveryTxOp{
		`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
		[]interface{}{claims.UserID}, "Failed to revoke refresh tokens",
	})

	// The account reset replaces the key, so it supersedes a bound binding.
	result, err := h.runRecoveryTransaction(
		c, senderID, recoveryUsedKey, errFailedResetAccount, fenceOp,
		h.recoveryWork(senderID, fenceOp, req.Change(passwordHash, req.KeyDerivationAlg, kdSalt), ops, claims, true),
	)
	if err != nil {
		// A rollback or an ambiguous commit: the supersede may not have
		// landed, so it raises nothing.
		return
	}
	// A nil error is a definite commit, so the binding is superseded. The
	// evidence is the binding's request id, never the account id.
	if supersededRequestID := result.SupersededRequestID; supersededRequestID != "" {
		h.emitSecurityEvent(ctx, securityevent.Event{
			EventType:   securityevent.EventSecurityControl,
			Outcome:     securityevent.OutcomeSuccess,
			Severity:    securityevent.SeverityHigh,
			ReasonCode:  securityevent.ReasonAuthorityKeyBindingSuperseded,
			EvidenceRef: supersededRequestID,
		})
	}

	h.log.Info("Account reset via recovery (data loss acknowledged)", "operation", "forced_security_clear")
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonRecoveryReset, AuthMethod: securityevent.AuthRecovery, RouteTemplate: securityevent.RouteRecoveryResetAccount})
	c.JSON(http.StatusOK, gin.H{"message": "Account reset successfully. All encrypted message history has been permanently lost. Please sign in with your new password."})
}

// ── Trusted Device Recovery Endpoints ───────────────────────────────────────

// writeRecoveryPolicyError classifies policy failures before any protected response.
func writeRecoveryPolicyError(c *gin.Context, err error) bool {
	if errors.Is(err, ErrRecoveryPolicyUnavailable) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Recovery policy is temporarily unavailable"})
		return true
	}
	if errors.Is(err, ErrRecoveryProofInvalid) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidExpiredRecoveryToken})
		return true
	}
	return false
}

func (h *Handler) recoveryGuard(claims *RecoveryClaims) devicerecovery.RecoveryGuard {
	return func(ctx context.Context, tx *sql.Tx) error {
		if h.mfaChecker == nil {
			return ErrRecoveryPolicyUnavailable
		}
		return h.mfaChecker.ValidateRecoveryClaimsTx(ctx, tx, claims)
	}
}

// CreateDeviceRecoveryRequest accepts only the complete v2 requester context.
func (h *Handler) CreateDeviceRecoveryRequest(c *gin.Context) {
	req, err := devicerecovery.ParseCreate(c)
	if err != nil {
		devicerecovery.WriteError(c, err)
		return
	}
	claims := h.validateDeviceRecoveryToken(c, req.RecoveryToken)
	if claims == nil {
		return
	}
	row, err := devicerecovery.Create(c.Request.Context(), h.db, claims.UserID, claims.JTI, claims.ExpiresAt, req, h.recoveryGuard(claims))
	if err != nil {
		if writeRecoveryPolicyError(c, err) {
			return
		}
		devicerecovery.WriteError(c, err)
		return
	}
	c.JSON(http.StatusOK, row.Wire())
}

// recoveryTokenUsedKey names the spent marker a reset reserves for a token jti.
func recoveryTokenUsedKey(jti string) string {
	return "recovery_token_used:" + jti
}

// recoveryTokenSpent reads the spent marker without setting, deleting or
// extending it. A missing client or any Redis error is an error, never false.
func (h *Handler) recoveryTokenSpent(ctx context.Context, jti string) (bool, error) {
	if h.redis == nil {
		return false, errors.New("recovery spent state unavailable")
	}
	n, err := h.redis.Exists(ctx, recoveryTokenUsedKey(jti)).Result()
	if err != nil {
		return false, fmt.Errorf("read recovery spent state: %w", err)
	}
	return n > 0, nil
}

// Device routes use Bearer recovery-purpose authentication only and never spend
// the token, but refuse one a reset has spent. The spent read stays outside SQL
// because the epoch comparison in recoveryGuard is the linearization point: a
// reset that reserves the marker after this read either commits first, so the
// guard sees the rotated epoch, or commits after the device operation.
func (h *Handler) validateDeviceRecoveryToken(c *gin.Context, token string) *RecoveryClaims {
	if token == "" || len(token) > 4096 {
		devicerecovery.WriteError(c, devicerecovery.ErrUnauthorized)
		return nil
	}
	if h.mfaChecker == nil {
		devicerecovery.WriteError(c, errors.New("recovery unavailable"))
		return nil
	}
	claims, err := h.mfaChecker.ValidateRecoveryToken(c.Request.Context(), token)
	if writeRecoveryPolicyError(c, err) {
		return nil
	}
	if err != nil || claims == nil || !devicerecovery.CanonicalUUID(claims.UserID) || claims.JTI == "" || claims.ExpiresAt.IsZero() {
		devicerecovery.WriteError(c, devicerecovery.ErrUnauthorized)
		return nil
	}
	spent, err := h.recoveryTokenSpent(c.Request.Context(), claims.JTI)
	if err != nil {
		h.log.Error("Failed to read recovery token spent state", "error_class", "token_usage_check")
		writeRecoveryPolicyError(c, ErrRecoveryPolicyUnavailable)
		return nil
	}
	if spent {
		devicerecovery.WriteError(c, devicerecovery.ErrUnauthorized)
		return nil
	}
	return claims
}
func (h *Handler) deviceBearerClaims(c *gin.Context) *RecoveryClaims {
	header := c.GetHeader("Authorization")
	if !strings.HasPrefix(header, bearerPrefix) {
		devicerecovery.WriteError(c, devicerecovery.ErrUnauthorized)
		return nil
	}
	return h.validateDeviceRecoveryToken(c, strings.TrimSpace(strings.TrimPrefix(header, bearerPrefix)))
}

// extractRecoveryTokenParam extracts a recovery token from the Authorization: Bearer header.
// Returns empty string if not found.
func extractRecoveryTokenParam(c *gin.Context) string {
	if authHeader := c.GetHeader("Authorization"); strings.HasPrefix(authHeader, bearerPrefix) {
		return strings.TrimSpace(strings.TrimPrefix(authHeader, bearerPrefix))
	}
	return ""
}

// validateRecoveryTokenParam extracts, validates, and returns recovery claims.
// On failure writes the HTTP response and returns nil.
func (h *Handler) validateRecoveryTokenParam(c *gin.Context) *RecoveryClaims {
	recoveryToken := extractRecoveryTokenParam(c)
	if recoveryToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Recovery token is required in Authorization: Bearer header"})
		return nil
	}
	if h.mfaChecker == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryNotConfigured})
		return nil
	}
	claims, err := h.mfaChecker.ValidateRecoveryToken(c.Request.Context(), recoveryToken)
	if writeRecoveryPolicyError(c, err) {
		return nil
	}
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidExpiredRecoveryToken})
		return nil
	}
	return claims
}

// PollDeviceRecoveryRequest returns only owned immutable context or terminal metadata.
func (h *Handler) PollDeviceRecoveryRequest(c *gin.Context) {
	claims := h.deviceBearerClaims(c)
	if claims == nil {
		return
	}
	row, err := devicerecovery.Poll(c.Request.Context(), h.db, claims.UserID, claims.JTI, c.Param("id"), h.recoveryGuard(claims))
	if err != nil {
		if writeRecoveryPolicyError(c, err) {
			return
		}
		devicerecovery.WriteError(c, err)
		return
	}
	c.JSON(http.StatusOK, row.Wire())
}

// CompleteDeviceRecoveryRequest acknowledges client import without spending the reset token.
func (h *Handler) CompleteDeviceRecoveryRequest(c *gin.Context) {
	req, err := devicerecovery.ParseComplete(c)
	if err != nil {
		devicerecovery.WriteError(c, err)
		return
	}
	claims := h.deviceBearerClaims(c)
	if claims == nil {
		return
	}
	result, err := devicerecovery.Complete(c.Request.Context(), h.db, claims.UserID, claims.JTI, c.Param("id"), req, h.recoveryGuard(claims))
	if err != nil {
		if writeRecoveryPolicyError(c, err) {
			return
		}
		devicerecovery.WriteError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

// beginRecoveryPolicyTx holds policy authority through the protected work.
func (h *Handler) beginRecoveryPolicyTx(c *gin.Context, claims *RecoveryClaims) *sql.Tx {
	tx, err := h.db.BeginTx(c.Request.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		writeRecoveryPolicyError(c, ErrRecoveryPolicyUnavailable)
		return nil
	}
	if err := h.mfaChecker.ValidateRecoveryClaimsTx(c.Request.Context(), tx, claims); err != nil {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			h.log.Error("Recovery policy transaction rollback failed", "error_class", "rollback")
		}
		if !writeRecoveryPolicyError(c, err) {
			writeRecoveryPolicyError(c, ErrRecoveryPolicyUnavailable)
		}
		return nil
	}
	return tx
}

func (h *Handler) rollbackRecoveryPolicyTx(tx *sql.Tx) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		h.log.Error("Recovery policy transaction rollback failed", "error_class", "rollback")
	}
}

// ── Social Recovery Request Endpoints ────────────────────────────────────────

// CreateSocialRecoveryRequest creates a social recovery request for Shamir secret sharing.
// This is an unauthenticated endpoint — the caller provides a valid recovery token.
func (h *Handler) CreateSocialRecoveryRequest(c *gin.Context) {
	var req struct {
		RecoveryToken      string `json:"recovery_token" binding:"required"`
		EphemeralPublicKey string `json:"ephemeral_public_key" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "recovery_token and ephemeral_public_key are required"})
		return
	}

	// Validate recovery token
	if h.mfaChecker == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errRecoveryNotConfigured})
		return
	}
	claims, err := h.mfaChecker.ValidateRecoveryToken(c.Request.Context(), req.RecoveryToken)
	if writeRecoveryPolicyError(c, err) {
		return
	}
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidExpiredRecoveryToken})
		return
	}

	ctx := c.Request.Context()
	tx := h.beginRecoveryPolicyTx(c, claims)
	if tx == nil {
		return
	}
	defer h.rollbackRecoveryPolicyTx(tx)

	// Find user's recovery circle
	var circleID string
	var thresholdK int
	err = tx.QueryRowContext(ctx,
		`SELECT id, threshold_k FROM recovery_circles WHERE user_id = $1`, claims.UserID,
	).Scan(&circleID, &thresholdK)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No social recovery circle configured"})
		return
	}

	// Base64-decode ephemeral public key
	ephPubKey, err := base64.StdEncoding.DecodeString(req.EphemeralPublicKey)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ephemeral_public_key format (must be base64)"})
		return
	}

	// Insert social recovery request with 24-hour expiry
	var requestID string
	err = tx.QueryRowContext(ctx, `
		INSERT INTO recovery_circle_requests (circle_id, user_id, recovery_token_jti, ephemeral_public_key, expires_at)
		VALUES ($1, $2, $3, $4, NOW() + INTERVAL '24 hours')
		RETURNING id
	`, circleID, claims.UserID, claims.JTI, ephPubKey).Scan(&requestID)
	if err != nil {
		h.log.Error(errFailedCreateSocialRecoveryRequest, "error", err, "user_id", claims.UserID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errFailedCreateSocialRecoveryRequest})
		return
	}

	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errFailedCreateSocialRecoveryRequest})
		return
	}
	h.log.Info("Social recovery request created", "user_id", claims.UserID, "request_id", requestID, "threshold_k", thresholdK)
	c.JSON(http.StatusOK, gin.H{"request_id": requestID, "threshold_k": thresholdK})
}

// socialRecoveryResponseEntry represents a single guardian's share response.
type socialRecoveryResponseEntry struct {
	ContactID      string `json:"contact_id"`
	EncryptedShare string `json:"encrypted_share"`
}

// fetchSocialRecoveryResponses loads all guardian share responses for a completed request.
func (h *Handler) fetchSocialRecoveryResponses(ctx context.Context, tx *sql.Tx, requestID string) (responses []socialRecoveryResponseEntry, returnErr error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT contact_id, encrypted_share
		FROM recovery_circle_responses
		WHERE request_id = $1
	`, requestID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil && returnErr == nil {
			responses = nil
			returnErr = fmt.Errorf("close social recovery responses: %w", err)
		}
	}()

	for rows.Next() {
		var r socialRecoveryResponseEntry
		var encShare []byte
		if err := rows.Scan(&r.ContactID, &encShare); err != nil {
			return nil, fmt.Errorf("scan social recovery response: %w", err)
		}
		r.EncryptedShare = base64.StdEncoding.EncodeToString(encShare)
		responses = append(responses, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return responses, nil
}

// PollSocialRecoveryRequest polls the status of a social recovery request.
// This is an unauthenticated endpoint — the caller provides a valid recovery token.
func (h *Handler) PollSocialRecoveryRequest(c *gin.Context) {
	requestID := c.Param("id")

	claims := h.validateRecoveryTokenParam(c)
	if claims == nil {
		return
	}

	ctx := c.Request.Context()
	tx := h.beginRecoveryPolicyTx(c, claims)
	if tx == nil {
		return
	}
	defer h.rollbackRecoveryPolicyTx(tx)

	// Fetch the social recovery request (JTI-scoped to prevent cross-token access)
	var status string
	var sharesReceived, thresholdK int
	var expiresAt time.Time
	err := tx.QueryRowContext(ctx, `
		SELECT rr.status, rr.shares_received, rc.threshold_k, rr.expires_at
		FROM recovery_circle_requests rr
		JOIN recovery_circles rc ON rc.id = rr.circle_id
		WHERE rr.id = $1 AND rr.user_id = $2 AND rr.recovery_token_jti = $3
	`, requestID, claims.UserID, claims.JTI).Scan(&status, &sharesReceived, &thresholdK, &expiresAt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Social recovery request not found"})
		return
	}

	if time.Now().After(expiresAt) && status == "pending" {
		c.JSON(http.StatusOK, gin.H{"status": "expired"})
		return
	}

	response := gin.H{
		"status":          status,
		"shares_received": sharesReceived,
		"threshold_k":     thresholdK,
	}

	if status == "complete" {
		responses, err := h.fetchSocialRecoveryResponses(ctx, tx, requestID)
		if err != nil {
			h.log.Error("Failed to load social recovery responses", "error", err, "request_id", requestID)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load recovery responses"})
			return
		}
		response["responses"] = responses
	}

	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load recovery responses"})
		return
	}
	c.JSON(http.StatusOK, response)
}

// listSSOProviders returns the provider names linked to a user, ordered by
// created_at ASC (earliest-linked first). Used by the /login short-circuit
// when an account has password_login_disabled=TRUE. // pragma: allowlist secret
func (h *Handler) listSSOProviders(ctx context.Context, userID string) ([]string, error) {
	rows, err := h.db.QueryContext(ctx,
		`SELECT provider FROM user_sso_identities
		 WHERE user_id = $1 ORDER BY created_at ASC`, userID)
	if err != nil {
		return nil, fmt.Errorf("listSSOProviders: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []string{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows: %w", err)
	}
	return out, nil
}

// writeStaleCodeRefusal answers a confirm whose accepted code no longer
// matches the pending row: the code was replaced, or its recipient changed.
// The stale record is removed, and the answer is the one a wrong code gets.
func (h *Handler) writeStaleCodeRefusal(ctx context.Context, c *gin.Context, pendingID uuid.UUID, proof *registrationCodeProof) {
	if cleanupErr := h.deleteVerificationMaterialIfCurrent(ctx, pendingID, proof.raw); cleanupErr != nil {
		h.log.Error("confirm: stale verification cleanup failed", "error", cleanupErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
		return
	}
	c.JSON(http.StatusUnauthorized, gin.H{
		"code":               "invalid_code",
		"attempts_remaining": max(0, MaxCodeAttempts-proof.attempts),
	})
}

// writeResendFailure maps a failed resend transaction to its HTTP answer.
func (h *Handler) writeResendFailure(c *gin.Context, err, issuanceErr, prepareErr error) {
	if issuanceErr != nil {
		h.writeRegistrationIssuanceError(c, issuanceErr)
		return
	}
	if prepareErr != nil && !errors.Is(err, ErrPendingExpired) {
		h.log.Error("resend: code preparation failed", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationSendFailed})
		return
	}
	switch {
	case errors.Is(err, ErrPendingNotFound):
		c.JSON(http.StatusNotFound, gin.H{"code": "pending_not_found"})
	case errors.Is(err, ErrResendsExhausted):
		c.JSON(http.StatusTooManyRequests, gin.H{"code": "resends_exhausted"})
	case errors.Is(err, ErrResendCooldown):
		c.JSON(http.StatusTooManyRequests, gin.H{
			"code":                "cooldown_active",
			"retry_after_seconds": int(ResendCooldown.Seconds()),
		})
	case errors.Is(err, ErrPendingExpired):
		c.JSON(http.StatusGone, gin.H{"code": "pending_expired"})
	default:
		h.log.Error("resend: increment failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
	}
}

// writeChangeEmailFailure maps a failed change-email transaction to its HTTP answer.
func (h *Handler) writeChangeEmailFailure(c *gin.Context, err, prepareErr error) {
	if prepareErr != nil && !errors.Is(err, ErrPendingExpired) {
		h.log.Error("change-email: code preparation failed", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send verification code to new email"})
		return
	}
	switch {
	case errors.Is(err, ErrPendingNotFound):
		c.JSON(http.StatusNotFound, gin.H{"code": "pending_not_found"})
	case errors.Is(err, ErrPendingExpired):
		c.JSON(http.StatusGone, gin.H{"code": "pending_expired"})
	case errors.Is(err, ErrEmailAlreadyRegister):
		c.JSON(http.StatusConflict, gin.H{"code": "email_already_registered"})
	case errors.Is(err, ErrEmailPending):
		c.JSON(http.StatusConflict, gin.H{"code": "registration_pending"})
	case errors.Is(err, ErrResendsExhausted):
		c.JSON(http.StatusTooManyRequests, gin.H{"code": "resends_exhausted"})
	case errors.Is(err, ErrResendCooldown):
		c.JSON(http.StatusTooManyRequests, gin.H{"code": "cooldown_active", "retry_after_seconds": int(ResendCooldown.Seconds())})
	default:
		h.log.Error("change-email: update failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
	}
}
