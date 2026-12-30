package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	errCodeEmailNotAccepted     = "email_not_accepted"
	errCodeEmailRecoveryBlocked = "email_recovery_disabled"
	errCodeEmailLoginDisabled   = "email_login_disabled"
)

// SetRegistrationPolicy configures the deployment's email and age policies.
func (h *Handler) SetRegistrationPolicy(emailPolicy, agePolicy string) {
	h.emailPolicy = config.EffectiveEmailPolicy(h.instanceType, emailPolicy)
	h.agePolicy = config.EffectiveAgePolicy(h.instanceType, agePolicy)
	if h.pending != nil {
		h.pending.SetAgePolicy(h.agePolicy)
	}
}

// dummyLoginPasswordHash is a precomputed valid Argon2id hash used to equalize
// response timing when a login identifier does not match any account. Its
// password is random, so no guess can match it.
var dummyLoginPasswordHash = func() string {
	h, err := HashPassword(rand.Text())
	if err != nil {
		panic("auth: failed to compute dummy login password hash: " + err.Error())
	}
	return h
}()

func (h *Handler) effectiveEmailPolicy() string {
	return config.EffectiveEmailPolicy(h.instanceType, h.emailPolicy)
}

func (h *Handler) effectiveAgePolicy() string {
	return config.EffectiveAgePolicy(h.instanceType, h.agePolicy)
}

func validateRegistrationEmailPolicy(email, emailPolicy string) (code string, err error) {
	switch emailPolicy {
	case config.EmailPolicyDisabled:
		if email != "" {
			return errCodeEmailNotAccepted, fmt.Errorf("email addresses are not accepted on this instance")
		}
	case config.EmailPolicyOptional:
		if email != "" && !isValidRegistrationEmail(email) {
			return "invalid_email", fmt.Errorf("valid email is required")
		}
	default:
		if email == "" || !isValidRegistrationEmail(email) {
			return "invalid_email", fmt.Errorf("valid email is required")
		}
	}
	return "", nil
}

func (h *Handler) validateRegistrationPolicy(req *RegisterRequest) (email, code string, err error) {
	email = strings.ToLower(strings.TrimSpace(req.Email))
	if code, err = validateRegistrationEmailPolicy(email, h.effectiveEmailPolicy()); err != nil {
		return "", code, err
	}
	if h.effectiveAgePolicy() == config.AgePolicyEnabled && !req.AgeConfirmation {
		return "", "age_confirmation_required", fmt.Errorf("You must be at least 16 years old to create an account") //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	if !config.IsSelfHostedInstance(h.instanceType) && (!req.TermsAccepted || !req.PrivacyAccepted) {
		return "", "legal_acceptance_required", fmt.Errorf("You must accept the Terms of Service and Privacy Policy to create an account") //nolint:staticcheck // ST1005: user-facing message rendered directly in UI
	}
	if err := ValidateUsername(req.Username); err != nil {
		return "", "invalid_username", err
	}
	if err := ValidatePasswordStrength(req.Password); err != nil {
		return "", "weak_password", err
	}
	if req.KeyDerivationAlg != "" && req.KeyDerivationAlg != splitcredential.LegacyAlg {
		return "", "", splitcredential.ErrInvalid
	}
	return email, "", nil
}

// registrationEmail keeps the rule the request binding applied before the
// address became optional: a routable domain, no address literal.
type registrationEmail struct {
	Addr string `binding:"required,email"`
}

func isValidRegistrationEmail(addr string) bool {
	return len(addr) <= 254 && binding.Validator.ValidateStruct(&registrationEmail{Addr: addr}) == nil
}

// unknownLoginLockoutKey hashes an unresolved login identifier so Redis keys
// never store raw usernames or email addresses for unknown accounts.
func unknownLoginLockoutKey(identifier string) string {
	sum := sha256Hex(strings.ToLower(strings.TrimSpace(identifier)))
	return "unknown:" + sum
}

func sha256Hex(s string) string {
	return HashRefreshToken(s)
}

// typedLoginIdentifier is the submitted identifier in the spelling that was typed.
func typedLoginIdentifier(req *LoginRequest) string {
	if ident := strings.TrimSpace(req.Identifier); ident != "" {
		return ident
	}
	return strings.TrimSpace(req.Email)
}

func (h *Handler) resolveLoginIdentifier(req *LoginRequest) (identifier string, isEmail bool, errCode string, err error) {
	rawIdent := strings.TrimSpace(req.Identifier)
	rawEmail := strings.TrimSpace(req.Email)
	if rawIdent != "" && rawEmail != "" && !strings.EqualFold(rawIdent, rawEmail) {
		return "", false, "invalid_request", errors.New("identifier and email must match when both are provided")
	}
	chosen := typedLoginIdentifier(req)
	if chosen == "" {
		return "", false, "invalid_request", errors.New("identifier or email is required")
	}

	if h.effectiveEmailPolicy() == config.EmailPolicyDisabled {
		if strings.Contains(chosen, "@") {
			return "", false, errCodeEmailLoginDisabled, errors.New("email sign-in is disabled on this instance; use your username")
		}
		return strings.ToLower(chosen), false, "", nil
	}

	lower := strings.ToLower(chosen)
	if !config.IsSelfHostedInstance(h.instanceType) && !isValidRegistrationEmail(lower) {
		return "", false, "invalid_request", errors.New("valid email is required")
	}
	return lower, strings.Contains(lower, "@"), "", nil
}

func (h *Handler) lookupUserForLoginByIdentifier(identifier string, isEmail bool) (models.User, string, sql.NullTime, error) {
	if isEmail {
		return h.lookupUserForLogin(identifier)
	}
	var user models.User
	var email sql.NullString
	var credEpoch sql.NullString
	var mfaEnabledAt sql.NullTime
	err := h.db.QueryRow(
		`SELECT id, email, username, password_hash, display_name, bio, avatar_url, COALESCE(links, '[]'::jsonb),
		        email_verified, age_verified, created_at, updated_at, password_login_disabled, disabled, credential_epoch,
		        mfa_enabled_at
		 FROM users WHERE LOWER(username) = LOWER($1)`,
		identifier,
	).Scan(
		&user.ID, &email, &user.Username, &user.PasswordHash,
		&user.DisplayName, &user.Bio, &user.AvatarURL, &user.Links,
		&user.EmailVerified, &user.AgeVerified,
		&user.CreatedAt, &user.UpdatedAt, &user.PasswordLoginDisabled, &user.Disabled, &credEpoch,
		&mfaEnabledAt,
	)
	user.Email = email.String
	return user, credEpoch.String, mfaEnabledAt, err
}

type directAccountInsert struct {
	userID       string
	username     string
	passwordHash string
	req          *RegisterRequest
	publicKey    []byte
	wrappedKey   []byte
	salt         []byte
	now          time.Time
}

func (h *Handler) insertDirectAccountTx(ctx context.Context, tx *sql.Tx, in directAccountInsert) error {
	var setupCompletedAt interface{} = in.now
	if h.requireMFAAtSignup {
		setupCompletedAt = nil
	}
	var termsAt, privacyAt, ageAckAt interface{}
	if in.req.TermsAccepted {
		termsAt = in.now
	}
	if in.req.PrivacyAccepted {
		privacyAt = in.now
	}
	ageVerified := h.effectiveAgePolicy() == config.AgePolicyEnabled && in.req.AgeConfirmation
	if h.effectiveAgePolicy() == config.AgePolicyDisabled && in.req.AgeAcknowledged {
		ageAckAt = in.now
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users (id, email, username, password_hash, email_verified, age_verified, age_acknowledged_at, setup_completed_at, terms_accepted_at, privacy_accepted_at)
		 VALUES ($1, NULL, $2, $3, FALSE, $4, $5, $6, $7, $8)`,
		in.userID, in.username, in.passwordHash, ageVerified, ageAckAt, setupCompletedAt, termsAt, privacyAt,
	); err != nil {
		return err
	}
	kdAlg := in.req.KeyDerivationAlg
	if kdAlg == "" {
		kdAlg = "argon2id"
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_keys (user_id, wrapped_private_key, key_derivation_salt, key_derivation_alg, key_version)
		 VALUES ($1, $2, $3, $4, 1)`,
		in.userID, in.wrappedKey, in.salt, kdAlg,
	); err != nil {
		return err
	}
	if err := insertRegistrationPublicKeyTx(ctx, tx, in.userID, in.publicKey); err != nil {
		return err
	}
	if h.pending != nil && h.pending.authorityConfigured {
		return keystatus.MarkRegisteredTx(ctx, tx, in.userID)
	}
	return nil
}

func (h *Handler) registerDirectNoEmail(
	c *gin.Context,
	req *RegisterRequest,
	normalizedUsername string,
	publicKey, wrappedKey, salt []byte,
) {
	ctx := c.Request.Context()
	newUserID := uuid.New().String()
	// Resolve tier BEFORE opening the DB transaction (#2450 pool-deadlock invariant).
	tier := h.entCache.GetTier(ctx, newUserID)

	passwordHash, err := HashPassword(req.Password)
	if err != nil {
		h.log.Error("Failed to hash password", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
		return
	}

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		h.log.Error("Failed to start direct registration transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
		return
	}
	defer func() { _ = tx.Rollback() }()

	// Validate and reserve the service invite before inserting users so a bad
	// or already-consumed invite returns 403 rather than a 409 username oracle.
	ownerDigest, err := h.reserveDirectServiceInviteTx(ctx, tx, req.ServiceInviteCode, newUserID)
	if err != nil {
		h.writeDirectInviteError(c, err)
		return
	}

	now := time.Now().UTC()
	if err := h.insertDirectAccountTx(ctx, tx, directAccountInsert{
		userID:       newUserID,
		username:     normalizedUsername,
		passwordHash: passwordHash,
		req:          req,
		publicKey:    publicKey,
		wrappedKey:   wrappedKey,
		salt:         salt,
		now:          now,
	}); err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			c.JSON(http.StatusConflict, gin.H{"error": "Username already taken"})
			return
		}
		h.log.Error("Failed to insert no-email account", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
		return
	}

	if err := h.consumeReservedDirectInviteTx(ctx, tx, ownerDigest, newUserID); err != nil {
		h.writeDirectInviteError(c, err)
		return
	}

	tokens, expiresAt, err := h.mintDirectSessionTx(ctx, tx, c, newUserID, tier)
	if err != nil {
		h.log.Error("Failed to mint session for direct registration", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit direct registration", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
		return
	}

	SetRefreshCookie(c, tokens.refresh, 30*24*60*60)
	c.JSON(http.StatusCreated, gin.H{
		"pending_verification": false,
		"access_token":         tokens.access,
		"refresh_token":        tokens.refresh,
		"session_id":           tokens.sessionID,
		"expires_at":           expiresAt,
		"expires_in":           900,
		"mfa_setup_required":   h.requireMFAAtSignup,
		"user": gin.H{
			"id":                 newUserID,
			"username":           normalizedUsername,
			"email_verified":     false,
			"has_email":          false,
			"mfa_setup_required": h.requireMFAAtSignup,
			"created_at":         now,
		},
	})
}

func (h *Handler) writeDirectInviteError(c *gin.Context, err error) {
	if errors.Is(err, serviceinvites.ErrInvalidInvite) || errors.Is(err, serviceinvites.ErrInviteRequired) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgServiceInviteRequired, "code": "service_invite_required"})
		return
	}
	h.log.Error("Failed to consume service invite for direct registration", "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateAccount})
}

func (h *Handler) reserveDirectServiceInviteTx(ctx context.Context, tx *sql.Tx, rawCode, userID string) ([]byte, error) {
	if h.serviceInvites == nil {
		return nil, nil
	}
	resID := uuid.New()
	ownerDigest := serviceinvites.OwnerDigest(serviceInviteLocalPendingDomain, "direct:"+userID)
	if _, err := h.serviceInvites.ReserveTx(ctx, tx, serviceinvites.ReserveInput{
		Code:            rawCode,
		ReservationID:   resID,
		ReservationKind: serviceinvites.ReservationLocalPending,
		OwnerDigest:     ownerDigest,
		ExpiresAt:       time.Now().Add(5 * time.Minute),
	}); err != nil {
		return nil, err
	}
	return ownerDigest, nil
}

func (h *Handler) consumeReservedDirectInviteTx(ctx context.Context, tx *sql.Tx, ownerDigest []byte, userID string) error {
	if h.serviceInvites == nil || len(ownerDigest) == 0 {
		return nil
	}
	uid, err := uuid.Parse(userID)
	if err != nil {
		return err
	}
	_, err = h.serviceInvites.ConsumeReservationTx(ctx, tx, serviceinvites.ConsumeInput{
		OwnerDigest: ownerDigest,
		UserID:      uid,
		Via:         serviceinvites.ConsumedLocalRegister,
	})
	return err
}

func (h *Handler) mintDirectSessionTx(ctx context.Context, tx *sql.Tx, c *gin.Context, userID, tier string) (confirmSessionTokens, time.Time, error) {
	userAuthority, err := lockMintUserTx(ctx, tx, userID)
	if err != nil {
		return confirmSessionTokens{}, time.Time{}, err
	}
	tokenID := uuid.New().String()
	family, err := loginfamily.CreateFamilyTx(ctx, tx, userAuthority, "")
	if err != nil {
		return confirmSessionTokens{}, time.Time{}, err
	}
	prepared, err := prepareFamilyAccessTxWithOpts(ctx, tx, family, familyAccessOpts{
		sid:           tokenID,
		emailVerified: false,
		noEmail:       true,
		tier:          tier,
		primaryAuth:   true,
	})
	if err != nil {
		return confirmSessionTokens{}, time.Time{}, err
	}
	accessToken, err := prepared.Sign(h.jwtSecret)
	if err != nil {
		return confirmSessionTokens{}, time.Time{}, err
	}
	refreshToken, err := GenerateRefreshToken()
	if err != nil {
		return confirmSessionTokens{}, time.Time{}, err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, device_name, ip_address, user_agent, expires_at, remember_me, machine_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		tokenID, userID, HashRefreshToken(refreshToken), c.GetHeader(headerDeviceName),
		c.ClientIP(), truncateUserAgent(c.GetHeader(headerUserAgent)),
		time.Now().Add(30*24*time.Hour), true, nilIfEmpty(c.GetHeader(headerMachineID)),
	)
	if err != nil {
		return confirmSessionTokens{}, time.Time{}, err
	}
	return confirmSessionTokens{access: accessToken, refresh: refreshToken, sessionID: tokenID}, prepared.ExpiresAt(), nil
}
