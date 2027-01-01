package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/redis/go-redis/v9"
)

const (
	phoneOperationTTL      = 5 * time.Minute
	phoneOperationCooldown = 30 * time.Second
	// Verify can be configured to reuse a code for 24h. Allow its last
	// request to finish even if the local caller lost the response.
	phoneOperationFence     = 24*time.Hour + 5*time.Minute
	phoneOperationMaxSends  = 3
	phoneOperationMaxChecks = 5
	phoneServiceNamespace   = "phone-mfa"
)

var (
	// ErrPhoneMFAUnavailable indicates that this deployment cannot authorize a phone operation.
	ErrPhoneMFAUnavailable = errors.New("phone MFA unavailable")
	// ErrPhoneMFAConflict means a prior ceremony still owns this destination.
	ErrPhoneMFAConflict = errors.New("phone MFA destination unavailable")
	// ErrPhoneMFACooldown reports a local or provider limit on this request.
	ErrPhoneMFACooldown = errors.New("phone MFA cooldown")
	// ErrPhoneMFAInvalid rejects a proof outside its authorized scope.
	ErrPhoneMFAInvalid = errors.New("phone MFA proof invalid")
	// ErrPhoneMFAUncertain means the provider outcome cannot safely be retried.
	ErrPhoneMFAUncertain = errors.New("phone MFA verification result uncertain")
)

// PhoneOperationPurpose binds each provider ceremony to one local effect.
type PhoneOperationPurpose string

const (
	// PhonePurposeEnrollment binds a verification to its account settings session.
	PhonePurposeEnrollment PhoneOperationPurpose = "enrollment"
	// PhonePurposeLogin covers eligible password, SSO and SSO-link continuations.
	PhonePurposeLogin PhoneOperationPurpose = "login"
	// PhonePurposeRecovery is available only after a verified recovery email.
	PhonePurposeRecovery PhoneOperationPurpose = "recovery_challenge"
	// PhonePurposeSecondaryMFA covers risky-device secondary MFA challenges for
	// primary email and password changes.
	PhonePurposeSecondaryMFA PhoneOperationPurpose = "secondary_mfa"
	// PhonePurposeTOTPRotate binds a sole-TOTP rotation recovery code to the
	// caller's login family, reusing the pre-provisioned 'mfa_upgrade'
	// slot in phone_mfa_operations_purpose_check so no CHECK migration is needed.
	PhonePurposeTOTPRotate PhoneOperationPurpose = "mfa_upgrade"
)

// PhoneOperations owns account-bound reservations and their Verify requests.
type PhoneOperations struct {
	db            *sql.DB
	keyring       *Keyring
	phone         config.PhoneMFAConfig
	policy        PhonePolicy
	provider      phoneverify.Provider
	generationID  string
	limits        *redis.Client
	writeEvidence func(name string, line []byte) error
}

// PhoneStartRequest carries a candidate contact from authenticated settings.
type PhoneStartRequest struct {
	UserID, ChallengeJTI, CredentialEpoch, SessionID, Phone, ConsentVersion string
	Purpose                                                                 PhoneOperationPurpose
	Route                                                                   config.PhoneMFARoute
}

// PhoneChallengeStart identifies a signed continuation and its chosen route.
type PhoneChallengeStart struct {
	UserID, ChallengeJTI, CredentialEpoch string
	Purpose                               PhoneOperationPurpose
	Route                                 config.PhoneMFARoute
}

// PhoneTOTPRotateStart identifies an authenticated sole-TOTP rotation phone send.
// LoginFamily, not the sid, binds it: a token refresh between the send and the
// check replaces the sid.
type PhoneTOTPRotateStart struct {
	UserID, LoginFamily, ChallengeJTI, CredentialEpoch string
	Route                                              config.PhoneMFARoute
}

// PhoneTOTPRotateCheck verifies a sole-TOTP rotation phone code in its session.
type PhoneTOTPRotateCheck struct {
	UserID, LoginFamily, ChallengeJTI, CredentialEpoch, Code string
	// ApprovedCodeHash is the SHA-256 of the code the provider approved
	// earlier, "" for none. Only that code resumes the approval.
	ApprovedCodeHash string
}

// PhoneOperation is the owner-visible result of a dispatch.
type PhoneOperation struct {
	ID, MaskedPhone       string
	ExpiresAt, RetryAfter time.Time
	Route                 config.PhoneMFARoute
	ResendExhausted       bool
}

// PhoneChallengeCheck resolves a code through its signed continuation.
type PhoneChallengeCheck struct {
	UserID, ChallengeJTI, CredentialEpoch, Code string
	Purpose                                     PhoneOperationPurpose
	ApprovedCodeHash                            string // as in PhoneTOTPRotateCheck, for a saved recovery approval
}

// PhoneEnrollmentCheck binds activation to the original settings session.
type PhoneEnrollmentCheck struct {
	UserID, SessionID, CredentialEpoch, OperationID, Code string
}

// PhoneProof identifies an approval awaiting consumption inside a locked transaction.
type PhoneProof struct {
	OperationID, UserID, ChallengeJTI, CredentialEpoch, FactorID, FactorRevision string
	Purpose                                                                      PhoneOperationPurpose
}

// PhoneStatus is the masked contact projection for the authenticated owner.
type PhoneStatus struct {
	Enabled, EnrollmentAllowed  bool
	MaskedPhone, ConsentVersion string
	Routes                      []config.PhoneMFARoute
}

// PhoneFactor holds verified contact metadata and consented routes.
type PhoneFactor struct {
	ID, Revision, DestinationDigest, ConsentVersion string
	Enabled                                         bool
	Routes                                          []config.PhoneMFARoute
}

// NewPhoneOperations connects a process to its verified deployment generation.
func NewPhoneOperations(db *sql.DB, keyring *Keyring, phone config.PhoneMFAConfig, provider phoneverify.Provider, generationID string, limits *redis.Client) (*PhoneOperations, error) {
	return NewPhoneOperationsWithPolicy(db, keyring, phone, provider, generationID, limits, PhonePolicy{})
}

// NewPhoneOperationsWithPolicy connects a process to its verified deployment
// generation and optional account policy.
func NewPhoneOperationsWithPolicy(
	db *sql.DB,
	keyring *Keyring,
	phone config.PhoneMFAConfig,
	provider phoneverify.Provider,
	generationID string,
	limits *redis.Client,
	policy PhonePolicy,
) (*PhoneOperations, error) {
	if db == nil || keyring == nil || (phone.Available() && (provider == nil || generationID == "" || limits == nil)) {
		return nil, ErrPhoneMFAUnavailable
	}
	return &PhoneOperations{
		db: db, keyring: keyring, phone: phone, policy: policy, provider: provider,
		generationID: generationID, limits: limits, writeEvidence: appendPhoneEvidence,
	}, nil
}

// PhoneAvailable reports whether this process can attempt phone verification.
func (p *PhoneOperations) PhoneAvailable() bool {
	return p != nil && p.phone.Available() && p.provider != nil && p.generationID != ""
}

func (p *PhoneOperations) requireAvailable() error {
	if !p.PhoneAvailable() {
		return ErrPhoneMFAUnavailable
	}
	return nil
}

func (p *PhoneOperations) route(route config.PhoneMFARoute) (phoneverify.Channel, error) {
	if !slices.Contains(p.phone.Routes, route) {
		return "", ErrPhoneMFAInvalid
	}
	switch route {
	case config.PhoneMFARouteText:
		return phoneverify.ChannelText, nil
	case config.PhoneMFARouteWhatsApp:
		return phoneverify.ChannelWhatsApp, nil
	default:
		return "", ErrPhoneMFAInvalid
	}
}

func (p *PhoneOperations) generationActiveTx(ctx context.Context, tx *sql.Tx) error {
	// Hold a shared lock until dispatch reservation or protected effect commits.
	// A completed disable or service change fences every earlier process.
	if !p.PhoneAvailable() {
		return ErrPhoneMFAUnavailable
	}
	return RequirePhoneGenerationTx(ctx, tx, p.generationID, p.phone)
}

func (p *PhoneOperations) beginTx(ctx context.Context) (*sql.Tx, error) {
	return p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

func rollbackPhone(tx *sql.Tx) { _ = tx.Rollback() }

func (p *PhoneOperations) reserveDestinationTx(ctx context.Context, tx *sql.Tx, f phoneMaterial, operationID string, r phoneSendRequest) error {
	digest := f.digest
	// The unique namespace/digest key serializes inserts including a missing
	// row. A claim has no account FK, so deletion cannot shorten its deadline.
	res, err := tx.ExecContext(ctx, `INSERT INTO phone_mfa_destination_claims
		(service_namespace,destination_digest,owner_operation_id,owner_generation,safe_reuse_after)
		VALUES ($1,$2,$3,$4,clock_timestamp()+$5*interval '1 second')
		ON CONFLICT (service_namespace,destination_digest) DO UPDATE
		SET owner_operation_id=EXCLUDED.owner_operation_id, owner_generation=EXCLUDED.owner_generation,
			claimed_at=clock_timestamp(),safe_reuse_after=EXCLUDED.safe_reuse_after,updated_at=clock_timestamp()
		WHERE phone_mfa_destination_claims.safe_reuse_after <= clock_timestamp()`,
		phoneServiceNamespace, digest, operationID, p.generationID, int(phoneOperationFence.Seconds()))
	if err != nil {
		return fmt.Errorf("reserve phone destination: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if r.purpose == PhonePurposeLogin || r.purpose == PhonePurposeTOTPRotate || r.purpose == PhonePurposeSecondaryMFA {
			return p.replaceExpiredApprovalTx(ctx, tx, f, operationID, r)
		}
		return ErrPhoneMFAConflict
	}
	if r.purpose != PhonePurposeEnrollment {
		return nil
	}
	// Check in a new READ COMMITTED statement after acquiring the claim.
	// A concurrent activation publishes the factor and releases that same
	// claim in one transaction. A conflict rolls back our tentative claim.
	var owned bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM user_mfa_phone_factors
		WHERE destination_digest=$1 AND enabled AND user_id<>$2
	)`, digest, r.userID).Scan(&owned); err != nil {
		return fmt.Errorf("check verified phone destination: %w", err)
	}
	if owned {
		return ErrPhoneMFAConflict
	}
	return nil
}
