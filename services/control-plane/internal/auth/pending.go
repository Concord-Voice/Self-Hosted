package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/google/uuid"
)

// Policy constants for pending registrations.
const (
	PendingRegistrationTTL = 15 * time.Minute
	PendingCleanupInterval = 2 * time.Minute
	MaxResends             = 4
	ResendCooldown         = 2 * time.Minute
	VerifyCodeTTLNew       = 10 * time.Minute
	MaxCodeAttempts        = 4
)

// Sentinel errors for pending registration operations.
var (
	ErrPendingNotFound          = errors.New("pending registration not found")
	ErrPendingExpired           = errors.New("pending registration expired")
	ErrResendCooldown           = errors.New("resend cooldown active")
	ErrResendsExhausted         = errors.New("resend limit reached")
	ErrEmailAlreadyRegister     = errors.New("email already registered")
	ErrEmailPending             = errors.New("email pending verification")
	ErrUsernameTaken            = errors.New("username taken")
	ErrVerificationEmailChanged = errors.New("verification recipient no longer matches pending registration")
	ErrVerificationCodeReplaced = errors.New("verification code was replaced")

	// errPromoteNeedsCodeCheck refuses a Promote call made without the
	// current-code check.
	errPromoteNeedsCodeCheck = errors.New("promote requires a current-code check")
)

// PendingRegistration holds an in-progress registration awaiting email verification.
type PendingRegistration struct {
	ID                string
	Email             string
	Username          string
	PasswordHash      string
	WrappedPrivateKey []byte
	KeyDerivationSalt []byte
	KeyDerivationAlg  string
	PublicKey         []byte
	Descriptor        string // empty for a legacy sign-up
	AgeVerified       bool
	ResendCount       int
	LastResendAt      *time.Time
	ExpiresAt         time.Time
	CreatedAt         time.Time
}

// PendingRepo provides database operations for pending registrations.
type PendingRepo struct {
	db                 *sql.DB
	requireMFAAtSignup bool
	agePolicy          string
	// authorityConfigured makes Promote write the registration marker, so the
	// new account may later enroll its key with the account authority. It is
	// set only while the authority client is configured.
	authorityConfigured bool
	// serviceInvites enforces one-time admission invites on self-hosted instances.
	serviceInvites *serviceinvites.Service
}

// SetAgePolicy configures whether newly promoted accounts are marked age_verified.
func (r *PendingRepo) SetAgePolicy(policy string) {
	r.agePolicy = policy
}

func (r *PendingRepo) promotesAgeVerified() bool {
	return r.agePolicy != "disabled"
}

// SetServiceInvites attaches the service-admission invite service (Self-Hosted#115).
func (r *PendingRepo) SetServiceInvites(svc *serviceinvites.Service) {
	r.serviceInvites = svc
}

// NewPendingRepo constructs a PendingRepo backed by the given database.
func NewPendingRepo(db *sql.DB) *PendingRepo { return &PendingRepo{db: db} }

// SetRequireMFAAtSignup configures whether newly promoted accounts start with
// setup_completed_at = NULL (#110).
func (r *PendingRepo) SetRequireMFAAtSignup(required bool) {
	r.requireMFAAtSignup = required
}

// InsertParams holds the fields needed to create a new pending registration.
type InsertParams struct {
	Email             string
	Username          string
	PasswordHash      string
	WrappedPrivateKey []byte
	KeyDerivationSalt []byte
	KeyDerivationAlg  string
	PublicKey         []byte
	TermsAccepted     bool
	PrivacyAccepted   bool
	ServiceInviteCode string
	Descriptor        string // empty for a legacy sign-up
}

// Lookups of a pending row by one of its two names, locked for a takeover.
const (
	lockPendingByEmail    = `SELECT id, password_hash, credential_descriptor IS NOT NULL FROM pending_registrations WHERE LOWER(email) = $1 FOR UPDATE`
	lockPendingByUsername = `SELECT id, password_hash, credential_descriptor IS NOT NULL FROM pending_registrations WHERE LOWER(username) = $1 FOR UPDATE`
)

// locateTakeover returns the ID of the pending row that query finds, or "" when
// there is none. It returns refusal when the proof does not match the row, or
// when only one of the two sign-ups is split.
func locateTakeover(ctx context.Context, tx *sql.Tx, query, name, proof string, wantSplit bool, refusal error) (string, error) {
	var existingID, existingHash string
	var split bool
	err := tx.QueryRowContext(ctx, query, name).Scan(&existingID, &existingHash, &split)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if split != wantSplit {
		return "", refusal
	}
	ok, err := VerifyPassword(proof, existingHash)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", refusal
	}
	return existingID, nil
}

// checkPendingUniqueness returns an error if the submitted email or username is
// already held by a different pending registration. Pass excludeID == "" when
// there is no takeover in progress; the WHERE clause treats an empty string as
// "don't exclude anything" (a UUID column never equals "").
func checkPendingUniqueness(
	ctx context.Context,
	tx *sql.Tx,
	lowerEmail, lowerUsername, excludeID string,
) error {
	var usernameTaken bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM pending_registrations
			 WHERE LOWER(username) = $1
			   AND ($2 = '' OR id::text <> $2)
		 )`,
		lowerUsername, excludeID,
	).Scan(&usernameTaken); err != nil {
		return err
	}
	if usernameTaken {
		return ErrUsernameTaken
	}

	var emailTaken bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM pending_registrations
			 WHERE LOWER(email) = $1
			   AND ($2 = '' OR id::text <> $2)
		 )`,
		lowerEmail, excludeID,
	).Scan(&emailTaken); err != nil {
		return err
	}
	if emailTaken {
		return ErrEmailPending
	}
	return nil
}

// checkUsersUniqueness verifies that neither the email nor username is already
// registered in the users table. Returns ErrEmailAlreadyRegister or ErrUsernameTaken.
func checkUsersUniqueness(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, lowerEmail, lowerUsername string) error {
	var emailExists bool
	if err := q.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE LOWER(email) = $1)`, lowerEmail,
	).Scan(&emailExists); err != nil {
		return err
	}
	if emailExists {
		return ErrEmailAlreadyRegister
	}

	var usernameExists bool
	if err := q.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE LOWER(username) = $1)`, lowerUsername,
	).Scan(&usernameExists); err != nil {
		return err
	}
	if usernameExists {
		return ErrUsernameTaken
	}
	return nil
}

// InsertOrTakeover creates a new pending registration, or replaces an existing one
// if the caller can prove ownership with proof: the password, or for a split
// sign-up the auth text of the existing row's own descriptor. It returns the new
// pending ID, its expiry, and (if a previous row was replaced) the old pending ID.
func (r *PendingRepo) InsertOrTakeover(
	ctx context.Context,
	params InsertParams,
	proof string,
) (id string, expiresAt time.Time, deletedPendingID string, err error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, "", err
	}
	defer func() { _ = tx.Rollback() }()

	lowerEmail := strings.ToLower(params.Email)
	lowerUsername := strings.ToLower(params.Username)

	if err := AcquireEmailAddressLockTx(ctx, tx, lowerEmail); err != nil {
		return "", time.Time{}, "", err
	}

	// --- Phase 1: locate takeover candidate (read + lock, do NOT delete yet) ---
	// We must perform all collision checks before any destructive operation so that
	// a later collision rejection cannot leave the user's previous pending row deleted.
	split := params.Descriptor != ""
	var takeoverID string
	takeoverID, err = locateTakeover(ctx, tx, lockPendingByEmail, lowerEmail, proof, split, ErrEmailPending)
	if err != nil {
		return "", time.Time{}, "", err
	}

	if takeoverID == "" {
		// No email match — try username match.
		takeoverID, err = locateTakeover(ctx, tx, lockPendingByUsername, lowerUsername, proof, split, ErrUsernameTaken)
		if err != nil {
			return "", time.Time{}, "", err
		}
	}

	// --- Phase 2: cross-table uniqueness checks ---
	if err = checkUsersUniqueness(ctx, tx, lowerEmail, lowerUsername); err != nil {
		return "", time.Time{}, "", err
	}
	if err = CheckAddressAvailableTx(ctx, tx, lowerEmail, "", takeoverID); err != nil {
		if errors.Is(err, ErrEmailAddressTaken) {
			return "", time.Time{}, "", ErrEmailAlreadyRegister
		}
		return "", time.Time{}, "", err
	}

	// --- Phase 2b: pending-table collision checks, excluding the takeover target ---
	// A *different* pending row holding the submitted email/username would cause a
	// unique-constraint 500 on INSERT. Return the proper sentinel (409) instead.
	// takeoverID is "" when there is no takeover; checkPendingUniqueness handles both cases.
	if err = checkPendingUniqueness(ctx, tx, lowerEmail, lowerUsername, takeoverID); err != nil {
		return "", time.Time{}, "", err
	}

	// --- Phase 3: commit — delete the old row (if any) then insert the new one ---
	// A takeover carries the old row's resend state into the new one, so
	// re-registering cannot refund the resend cap or the cooldown.
	resendCount := 0
	var lastResendAt sql.NullTime
	if takeoverID != "" {
		if err = tx.QueryRowContext(ctx,
			`DELETE FROM pending_registrations WHERE id = $1 RETURNING resend_count, last_resend_at`, takeoverID,
		).Scan(&resendCount, &lastResendAt); err != nil {
			return "", time.Time{}, "", err
		}
	}

	kdAlg := params.KeyDerivationAlg
	if kdAlg == "" {
		kdAlg = "argon2id"
	}

	newID := uuid.New().String()
	expiresAtTarget := time.Now().Add(PendingRegistrationTTL)
	if r.serviceInvites != nil {
		// Release any prior reservation owned by the takeover target before reserving.
		if takeoverID != "" {
			oldOwner := serviceinvites.OwnerDigest("local-pending-v1", takeoverID)
			if err = r.serviceInvites.ReleaseByOwnerDigestTx(ctx, tx, oldOwner); err != nil {
				return "", time.Time{}, "", err
			}
		}
		if _, err = r.serviceInvites.ReserveTx(ctx, tx, serviceinvites.ReserveInput{
			Code:            params.ServiceInviteCode,
			ReservationID:   uuid.New(),
			ReservationKind: serviceinvites.ReservationLocalPending,
			OwnerDigest:     serviceinvites.OwnerDigest("local-pending-v1", newID),
			ExpiresAt:       expiresAtTarget,
		}); err != nil {
			return "", time.Time{}, "", err
		}
	}
	if err = tx.QueryRowContext(ctx,
		`INSERT INTO pending_registrations
			(id, email, username, password_hash, wrapped_private_key, key_derivation_salt,
			 key_derivation_alg, public_key, age_verified, terms_accepted, privacy_accepted, resend_count, last_resend_at, expires_at,
			 credential_descriptor)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, TRUE, $9, $10, $11, $12, $13, NULLIF($14, ''))
		RETURNING expires_at`,
		newID,
		params.Email,
		params.Username,
		params.PasswordHash,
		params.WrappedPrivateKey,
		params.KeyDerivationSalt,
		kdAlg,
		params.PublicKey,
		params.TermsAccepted,
		params.PrivacyAccepted,
		resendCount,
		lastResendAt,
		expiresAtTarget,
		params.Descriptor,
	).Scan(&expiresAt); err != nil {
		return "", time.Time{}, "", err
	}

	if err = tx.Commit(); err != nil {
		return "", time.Time{}, "", err
	}

	return newID, expiresAt, takeoverID, nil
}

// GetByID retrieves a pending registration by ID. Returns ErrPendingNotFound if
// none exists, or ErrPendingExpired (and deletes the row) if past its TTL.
func (r *PendingRepo) GetByID(ctx context.Context, id string) (*PendingRegistration, error) {
	p := &PendingRegistration{}
	var lastResendAt sql.NullTime

	err := r.db.QueryRowContext(ctx,
		`SELECT id, email, username, password_hash, wrapped_private_key, key_derivation_salt,
		        key_derivation_alg, public_key, age_verified,
		        resend_count, last_resend_at, expires_at, created_at,
		        COALESCE(credential_descriptor, '')
		   FROM pending_registrations
		  WHERE id = $1`,
		id,
	).Scan(
		&p.ID, &p.Email, &p.Username, &p.PasswordHash,
		&p.WrappedPrivateKey, &p.KeyDerivationSalt, &p.KeyDerivationAlg, &p.PublicKey,
		&p.AgeVerified,
		&p.ResendCount, &lastResendAt, &p.ExpiresAt, &p.CreatedAt, &p.Descriptor,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrPendingNotFound
		}
		return nil, err
	}

	if lastResendAt.Valid {
		t := lastResendAt.Time
		p.LastResendAt = &t
	}

	if time.Now().After(p.ExpiresAt) {
		_, _ = r.db.ExecContext(ctx, `DELETE FROM pending_registrations WHERE id = $1`, id)
		return nil, ErrPendingExpired
	}

	return p, nil
}

// IncrementResend increments the resend counter for a pending registration, enforcing
// cooldown and max-resend limits. It returns the recipient read under the same
// row lock as the reservation. publish runs before that lock is released, so a
// delayed resend cannot overwrite a newer change-email verification code.
func (r *PendingRepo) IncrementResend(ctx context.Context, id string, publish func(*sql.Tx, string) error) (int, time.Time, string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, time.Time{}, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var count int
	var lastResendAt sql.NullTime
	var expiresAt time.Time
	var email string

	if err = tx.QueryRowContext(ctx,
		`SELECT resend_count, last_resend_at, expires_at, email
		   FROM pending_registrations
		  WHERE id = $1
		  FOR UPDATE`,
		id,
	).Scan(&count, &lastResendAt, &expiresAt, &email); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, time.Time{}, "", ErrPendingNotFound
		}
		return 0, time.Time{}, "", err
	}

	if time.Now().After(expiresAt) {
		return 0, time.Time{}, "", ErrPendingExpired
	}

	if count >= MaxResends {
		return 0, time.Time{}, "", ErrResendsExhausted
	}

	if lastResendAt.Valid && time.Since(lastResendAt.Time) < ResendCooldown {
		return 0, time.Time{}, "", ErrResendCooldown
	}
	var reservedAt time.Time
	if err = tx.QueryRowContext(ctx,
		`UPDATE pending_registrations
		    SET resend_count = resend_count + 1, last_resend_at = NOW()
		  WHERE id = $1
		  RETURNING last_resend_at`,
		id,
	).Scan(&reservedAt); err != nil {
		return 0, time.Time{}, "", err
	}
	if publish != nil {
		if err = publish(tx, email); err != nil {
			return 0, time.Time{}, "", err
		}
	}

	if err = tx.Commit(); err != nil {
		return 0, time.Time{}, "", err
	}

	return count + 1, reservedAt, email, nil
}

// RevertResend decrements the resend counter by one (minimum 0) and clears the
// last_resend_at timestamp. Used to undo an increment when a send fails.
func (r *PendingRepo) RevertResend(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE pending_registrations
		    SET resend_count = GREATEST(resend_count - 1, 0), last_resend_at = NULL
		  WHERE id = $1`,
		id,
	)
	return err
}

// RevertResendIfCurrent reverses only the reservation identified by its count
// and timestamp, so a delayed email failure cannot undo a later resend. It
// returns the count and keeps last_resend_at: a send that failed, or timed out
// after it was delivered, still starts the cooldown, so a failing mail path
// cannot be driven at full speed by retrying.
func (r *PendingRepo) RevertResendIfCurrent(ctx context.Context, id string, count int, reservedAt time.Time) (bool, error) {
	result, err := r.db.ExecContext(ctx,
		`UPDATE pending_registrations
		    SET resend_count = GREATEST(resend_count - 1, 0)
		  WHERE id = $1 AND resend_count = $2 AND last_resend_at = $3`,
		id, count, reservedAt,
	)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows == 1, nil
}

// UpdateEmail replaces the email on a pending registration and consumes the
// same row-locked resend budget as an ordinary resend.
func (r *PendingRepo) UpdateEmail(ctx context.Context, id, newEmail string) error {
	_, _, err := r.updateEmail(ctx, id, newEmail, nil)
	return err
}

func (r *PendingRepo) updateEmail(ctx context.Context, id, newEmail string, publish func(*sql.Tx, string) error) (int, time.Time, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, time.Time{}, err
	}
	defer func() { _ = tx.Rollback() }()

	lowerEmail := strings.ToLower(strings.TrimSpace(newEmail))
	if err = AcquireEmailAddressLockTx(ctx, tx, lowerEmail); err != nil {
		return 0, time.Time{}, err
	}

	count, err := pendingResendCount(ctx, tx, id)
	if err != nil {
		return 0, time.Time{}, err
	}

	// Uniqueness check: pending table (excluding self)
	var pendingExists bool
	if err = tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM pending_registrations WHERE LOWER(email) = $1 AND id <> $2)`,
		lowerEmail, id,
	).Scan(&pendingExists); err != nil {
		return 0, time.Time{}, err
	}
	if pendingExists {
		return 0, time.Time{}, ErrEmailPending
	}

	// Uniqueness check: users table
	var userExists bool
	if err = tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE LOWER(email) = $1)`,
		lowerEmail,
	).Scan(&userExists); err != nil {
		return 0, time.Time{}, err
	}
	if userExists {
		return 0, time.Time{}, ErrEmailAlreadyRegister
	}
	if err = CheckAddressAvailableTx(ctx, tx, lowerEmail, "", id); err != nil {
		if errors.Is(err, ErrEmailAddressTaken) {
			return 0, time.Time{}, ErrEmailAlreadyRegister
		}
		return 0, time.Time{}, err
	}
	var reservedAt time.Time
	if err = tx.QueryRowContext(ctx,
		`UPDATE pending_registrations
		    SET email = $1, resend_count = resend_count + 1, last_resend_at = NOW()
		  WHERE id = $2
		  RETURNING last_resend_at`,
		lowerEmail, id,
	).Scan(&reservedAt); err != nil {
		return 0, time.Time{}, err
	}
	if publish != nil {
		if err = publish(tx, lowerEmail); err != nil {
			return 0, time.Time{}, fmt.Errorf("publish new verification code: %w", err)
		}
	}

	if err = tx.Commit(); err != nil {
		return 0, time.Time{}, err
	}
	return count + 1, reservedAt, nil
}

func pendingResendCount(ctx context.Context, tx *sql.Tx, id string) (int, error) {
	var count int
	var lastResendAt sql.NullTime
	var expiresAt time.Time
	err := tx.QueryRowContext(ctx,
		`SELECT resend_count, last_resend_at, expires_at FROM pending_registrations WHERE id = $1 FOR UPDATE`,
		id,
	).Scan(&count, &lastResendAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrPendingNotFound
	}
	if err != nil {
		return 0, err
	}
	if time.Now().After(expiresAt) {
		return 0, ErrPendingExpired
	}
	if count >= MaxResends {
		return 0, ErrResendsExhausted
	}
	if lastResendAt.Valid && time.Since(lastResendAt.Time) < ResendCooldown {
		return 0, ErrResendCooldown
	}
	return count, nil
}

// Promote atomically converts a pending registration into a full user account,
// inserting rows into users, user_keys, and public_keys, then deleting the
// pending row. Returns the new user ID.
//
// The accepted code is evidence for one recipient, so with the row locked
// Promote refuses unless the row still names expectedEmail and
// verifyCodeCurrent confirms the accepted code is still the current one.
// Every code record faces both checks, whichever binary wrote it: there is no
// exempt record shape. Both arguments are required, so a caller cannot skip
// either check by passing an empty email or a nil func.
func (r *PendingRepo) Promote(ctx context.Context, id, expectedEmail string, verifyCodeCurrent func() error) (userID string, err error) {
	return r.PromoteWithTx(ctx, id, expectedEmail, verifyCodeCurrent, nil)
}

// PromoteWithTx atomically promotes a pending registration and runs afterInsert
// inside the same PostgreSQL transaction before commit (Self-Hosted#115:
// consume service invite + mint session tokens atomically with account creation).
func (r *PendingRepo) PromoteWithTx(
	ctx context.Context,
	id, expectedEmail string,
	verifyCodeCurrent func() error,
	afterInsert func(tx *sql.Tx, newUserID string) error,
) (userID string, err error) {
	if verifyCodeCurrent == nil {
		return "", errPromoteNeedsCodeCheck
	}
	expectedEmail = strings.TrimSpace(expectedEmail)
	if expectedEmail == "" {
		return "", ErrVerificationEmailChanged
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	if err := AcquireEmailAddressLockTx(ctx, tx, expectedEmail); err != nil {
		return "", err
	}

	// Step 1: lock the pending row
	p := &PendingRegistration{}
	var lastResendAt sql.NullTime
	var termsAccepted, privacyAccepted bool
	if err = tx.QueryRowContext(ctx,
		`SELECT id, email, username, password_hash, wrapped_private_key, key_derivation_salt,
		        key_derivation_alg, public_key, age_verified, terms_accepted, privacy_accepted,
		        resend_count, last_resend_at, expires_at, created_at,
		        COALESCE(credential_descriptor, '')
		   FROM pending_registrations
		  WHERE id = $1
		  FOR UPDATE`,
		id,
	).Scan(
		&p.ID, &p.Email, &p.Username, &p.PasswordHash,
		&p.WrappedPrivateKey, &p.KeyDerivationSalt, &p.KeyDerivationAlg, &p.PublicKey,
		&p.AgeVerified, &termsAccepted, &privacyAccepted,
		&p.ResendCount, &lastResendAt, &p.ExpiresAt, &p.CreatedAt, &p.Descriptor,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrPendingNotFound
		}
		return "", err
	}

	if time.Now().After(p.ExpiresAt) {
		return "", ErrPendingExpired
	}
	if !strings.EqualFold(strings.TrimSpace(p.Email), expectedEmail) {
		return "", ErrVerificationEmailChanged
	}
	if err = verifyCodeCurrent(); err != nil {
		return "", err
	}
	if err = CheckAddressAvailableTx(ctx, tx, p.Email, "", id); err != nil {
		return "", err
	}

	// Step 2: insert into users
	newUserID := uuid.New().String()
	var setupCompletedAt any
	if !r.requireMFAAtSignup {
		setupCompletedAt = time.Now().UTC()
	}
	var termsAt, privacyAt any
	if termsAccepted {
		termsAt = time.Now().UTC()
	}
	if privacyAccepted {
		privacyAt = time.Now().UTC()
	}
	credential := splitcredential.New(p.Descriptor)
	if _, err = tx.ExecContext(ctx,
		`INSERT INTO users (id, email, username, password_hash, email_verified, age_verified, setup_completed_at, terms_accepted_at, privacy_accepted_at,
		                    credential_protocol, credential_descriptor, credential_generation)
		 VALUES ($1, $2, $3, $4, TRUE, $5, $6, $7, $8, $9, NULLIF($10, ''), $11)`,
		newUserID, p.Email, p.Username, p.PasswordHash, r.promotesAgeVerified(), setupCompletedAt, termsAt, privacyAt,
		credential.Protocol, p.Descriptor, credential.Generation,
	); err != nil {
		return "", err
	}

	// Step 3: insert into user_keys — forward key_derivation_alg from pending row.
	kdAlg := p.KeyDerivationAlg
	if kdAlg == "" {
		kdAlg = "argon2id"
	}
	if _, err = tx.ExecContext(ctx,
		`INSERT INTO user_keys (user_id, wrapped_private_key, key_derivation_salt, key_derivation_alg, key_version)
		 VALUES ($1, $2, $3, $4, 1)`,
		newUserID, p.WrappedPrivateKey, p.KeyDerivationSalt, kdAlg,
	); err != nil {
		return "", err
	}

	// Step 4: insert into public_keys
	if err = insertRegistrationPublicKeyTx(ctx, tx, newUserID, p.PublicKey); err != nil {
		return "", err
	}

	// Step 4b: the registration marker, after the key row. A failed marker
	// fails the sign-up, so no account exists half-marked.
	if r.authorityConfigured {
		if err = keystatus.MarkRegisteredTx(ctx, tx, newUserID); err != nil {
			return "", err
		}
	}

	// Step 5: delete the pending row
	if _, err = tx.ExecContext(ctx,
		`DELETE FROM pending_registrations WHERE id = $1`, id,
	); err != nil {
		return "", err
	}

	if afterInsert != nil {
		if err = afterInsert(tx, newUserID); err != nil {
			return "", err
		}
	}

	if err = tx.Commit(); err != nil {
		return "", err
	}

	return newUserID, nil
}

// insertRegistrationPublicKeyTx writes the initial public_keys row for both
// pending-registration promotion and direct no-email registration so the
// account-authority writer inventory stays anchored to pending.go.
func insertRegistrationPublicKeyTx(ctx context.Context, tx *sql.Tx, userID string, publicKey []byte) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO public_keys (user_id, public_key, key_version)
		 VALUES ($1, $2, 1)`,
		userID, publicKey,
	)
	return err
}

// Delete removes a pending registration by ID. Returns true if a row was deleted.
func (r *PendingRepo) Delete(ctx context.Context, id string) (bool, error) {
	result, err := r.db.ExecContext(ctx,
		`DELETE FROM pending_registrations WHERE id = $1`, id,
	)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

// DeleteExpired removes all pending registrations past their expiry. Returns the
// number of rows deleted.
func (r *PendingRepo) DeleteExpired(ctx context.Context) (int64, error) {
	result, err := r.db.ExecContext(ctx,
		`DELETE FROM pending_registrations WHERE expires_at < NOW()`,
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// DeleteExpiredTickets removes credential upgrade tickets one day after they
// expire. Until then a used ticket still answers a client that lost the answer.
func (r *PendingRepo) DeleteExpiredTickets(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM credential_upgrade_tickets WHERE expires_at < NOW() - INTERVAL '24 hours'`,
	)
	return err
}
