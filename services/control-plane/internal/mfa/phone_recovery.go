package mfa

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/lib/pq"
)

// PhoneRecoveryProof is the stable phone-factor provenance signed into a
// completed recovery token. The values are opaque UUID strings, never phone
// destinations or provider identifiers.
type PhoneRecoveryProof struct {
	FactorID       string
	FactorRevision string
}

type recoveryProofValidationRequest struct {
	userID          string
	recoveryJTI     string
	credentialEpoch string
	consumed        bool
	expected        PhoneRecoveryProof
	currentInline   []string
}

// hasEnabledRecoveryPhone keeps the historical email-only recovery path
// available when phone MFA is not configured. Once a phone operations service
// is wired, an unreadable factor store fails recovery closed.
func (h *Handler) hasEnabledRecoveryPhone(ctx context.Context, userID string) (bool, error) {
	if h.phone == nil {
		return false, nil
	}
	return h.phone.HasEnabledRecoveryPhone(ctx, userID)
}

// hasEnabledRecoveryPhoneTx reads the factor state on the transaction that
// holds the users row. It is the authoritative recovery-policy predicate used
// while minting or consuming recovery authority.
func (h *Handler) hasEnabledRecoveryPhoneTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	if h.phone == nil {
		return false, nil
	}
	return h.phone.HasEnabledRecoveryPhoneTx(ctx, tx, userID)
}

// stageRecoveryInlineProof records a TOTP or WebAuthn proof without consuming
// the recovery challenge. The challenge stays usable for the separate phone
// proof, and all durable state remains tied to that one signed JTI.
func (h *Handler) stageRecoveryInlineProof(ctx context.Context, userID, recoveryJTI, method string) (staged, ready bool, err error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, false, fmt.Errorf("%w: begin recovery inline proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	defer func() { _ = tx.Rollback() }()

	methods, credentialEpoch, err := h.lockRecoveryPolicyTx(ctx, tx, userID)
	if err != nil {
		return false, false, err
	}
	compound, err := h.recoveryPhoneProofPresentTx(ctx, tx, userID, recoveryJTI, credentialEpoch)
	if err != nil {
		return false, false, err
	}
	if !compound && !containsStr(methods, "sms") {
		return false, false, nil
	}
	if h.phone == nil {
		return true, false, auth.ErrRecoveryPolicyUnavailable
	}
	if method == "sms" || !containsStr(methods, method) {
		return true, false, auth.ErrRecoveryProofInvalid
	}
	if err := h.phone.RecordRecoveryInlineProofTx(ctx, tx, userID, recoveryJTI, credentialEpoch, method); err != nil {
		return true, false, err
	}
	ready, err = h.phone.RecoveryProofReadyTx(ctx, tx, userID, recoveryJTI, credentialEpoch)
	if err != nil {
		return true, false, err
	}
	if err := tx.Commit(); err != nil {
		return true, false, fmt.Errorf("%w: commit recovery inline proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	return true, ready, nil
}

// RecoveryEmailFingerprint binds the email proof that started recovery to the
// current primary address without persisting that address in recovery state.
func (p *PhoneOperations) RecoveryEmailFingerprint(email string) (string, error) {
	if p == nil || len(p.phone.DestinationHMACKey) < 32 {
		return "", auth.ErrRecoveryPolicyUnavailable
	}
	canonical := strings.ToLower(strings.TrimSpace(email))
	if canonical == "" {
		return "", auth.ErrRecoveryProofInvalid
	}
	mac := hmac.New(sha256.New, []byte(p.phone.DestinationHMACKey))
	_, _ = mac.Write([]byte("concord/phone-mfa/recovery-email/v1\x00"))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// BeginRecoveryPhoneProof persists the already-consumed email proof before a
// phone challenge may start. It has its own transaction because recovery email
// verification completes before the MFA challenge is handed to the client.
func (p *PhoneOperations) BeginRecoveryPhoneProof(ctx context.Context, userID, recoveryJTI, verifiedEmail, credentialEpoch string, expiresAt time.Time, requiredInline []string) error {
	if p == nil || p.db == nil || userID == "" || recoveryJTI == "" || verifiedEmail == "" || !expiresAt.After(time.Now()) {
		return auth.ErrRecoveryProofInvalid
	}
	if !validRecoveryInlineMethods(requiredInline) {
		return auth.ErrRecoveryProofInvalid
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("%w: begin phone recovery proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	defer rollbackPhone(tx)
	if err := lockUserForMFAWriteTx(ctx, tx, userID); err != nil {
		return fmt.Errorf("%w: lock recovery user: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}

	var rawEmail sql.NullString
	var currentEpoch, factorID, factorRevision string
	if err := tx.QueryRowContext(ctx, `SELECT email, COALESCE(credential_epoch, '') FROM users WHERE id = $1`, userID).Scan(&rawEmail, &currentEpoch); err != nil {
		return fmt.Errorf("%w: read recovery email: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	email := rawEmail.String
	if err := tx.QueryRowContext(ctx, `SELECT factor_id::text, factor_revision::text
		FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled FOR UPDATE`, userID).Scan(&factorID, &factorRevision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.ErrRecoveryProofInvalid
		}
		return fmt.Errorf("%w: lock recovery phone factor: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	verifiedEmailFingerprint, err := p.matchRecoveryIdentity(verifiedEmail, email, credentialEpoch, currentEpoch)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO mfa_recovery_phone_proofs
		(recovery_jti, user_id, factor_id, factor_revision, credential_epoch,
		 required_inline_methods, email_fingerprint, email_proof_id, email_proved_at, expires_at)
		VALUES ($1,$2,$3::uuid,$4::uuid,$5,$6,$7,$8,clock_timestamp(),$9) ON CONFLICT DO NOTHING`,
		recoveryJTI, userID, factorID, factorRevision, currentEpoch, pq.Array(requiredInline), verifiedEmailFingerprint, recoveryJTI, expiresAt)
	if err != nil {
		return fmt.Errorf("%w: persist phone recovery email proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("%w: inspect phone recovery email proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	} else if affected != 1 {
		return auth.ErrRecoveryProofInvalid
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit phone recovery email proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	return nil
}

func (p *PhoneOperations) matchRecoveryIdentity(verifiedEmail, email, credentialEpoch, currentEpoch string) (string, error) {
	verifiedEmailFingerprint, err := p.RecoveryEmailFingerprint(verifiedEmail)
	if err != nil {
		return "", err
	}
	currentEmailFingerprint, err := p.RecoveryEmailFingerprint(email)
	if err != nil {
		return "", err
	}
	if !sameRecoveryEpoch(credentialEpoch, currentEpoch) ||
		subtle.ConstantTimeCompare([]byte(verifiedEmailFingerprint), []byte(currentEmailFingerprint)) != 1 {
		return "", auth.ErrRecoveryProofInvalid
	}
	return verifiedEmailFingerprint, nil
}

func validRecoveryInlineMethods(methods []string) bool {
	seen := make(map[string]struct{}, len(methods))
	for _, method := range methods {
		if (method != "totp" && method != "webauthn") || method == "" {
			return false
		}
		if _, exists := seen[method]; exists {
			return false
		}
		seen[method] = struct{}{}
	}
	return true
}

// RecordRecoveryInlineProofTx saves one required local factor for the one
// recovery ceremony. The caller holds the users row before this proof row.
func (p *PhoneOperations) RecordRecoveryInlineProofTx(ctx context.Context, tx *sql.Tx, userID, recoveryJTI, credentialEpoch, method string) error {
	if tx == nil || !validRecoveryInlineMethods([]string{method}) {
		return auth.ErrRecoveryProofInvalid
	}
	var storedEpoch string
	var required, proved []string
	if err := tx.QueryRowContext(ctx, `SELECT credential_epoch, required_inline_methods, proved_inline_methods
		FROM mfa_recovery_phone_proofs
		WHERE recovery_jti = $1 AND user_id = $2 AND consumed_at IS NULL AND expires_at > clock_timestamp()
		FOR UPDATE`, recoveryJTI, userID).Scan(&storedEpoch, pq.Array(&required), pq.Array(&proved)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.ErrRecoveryProofInvalid
		}
		return fmt.Errorf("%w: lock recovery inline proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if !sameRecoveryEpoch(storedEpoch, credentialEpoch) || !containsStr(required, method) {
		return auth.ErrRecoveryProofInvalid
	}
	if !containsStr(proved, method) {
		proved = append(proved, method)
	}
	complete := recoveryInlineAlternativeSatisfied(proved, required)
	if _, err := tx.ExecContext(ctx, `UPDATE mfa_recovery_phone_proofs
		SET proved_inline_methods = $1, inline_proved_at = CASE WHEN $2 THEN clock_timestamp() ELSE NULL END,
			updated_at = clock_timestamp()
		WHERE recovery_jti = $3 AND user_id = $4 AND consumed_at IS NULL`, pq.Array(proved), complete, recoveryJTI, userID); err != nil {
		return fmt.Errorf("%w: record recovery inline proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	return nil
}

// RecoveryProofReadyTx reports only whether all already-persisted proof legs
// are present; it deliberately does not consume the proof or challenge.
func (p *PhoneOperations) RecoveryProofReadyTx(ctx context.Context, tx *sql.Tx, userID, recoveryJTI, credentialEpoch string) (bool, error) {
	ready, _, err := p.recoveryProofProgressTx(ctx, tx, userID, recoveryJTI, credentialEpoch)
	return ready, err
}

// recoveryProofProgressTx reads the outstanding inline alternatives under the
// same lock used for deciding completion. A proved alternative clears the group.
func (p *PhoneOperations) recoveryProofProgressTx(ctx context.Context, tx *sql.Tx, userID, recoveryJTI, credentialEpoch string) (bool, []string, error) {
	if tx == nil {
		return false, nil, auth.ErrRecoveryProofInvalid
	}
	var storedEpoch string
	var required, proved []string
	var emailProved, phoneProved bool
	if err := tx.QueryRowContext(ctx, `SELECT credential_epoch, required_inline_methods, proved_inline_methods,
		email_proved_at IS NOT NULL, phone_proved_at IS NOT NULL
		FROM mfa_recovery_phone_proofs
		WHERE recovery_jti = $1 AND user_id = $2 AND consumed_at IS NULL AND expires_at > clock_timestamp()
		FOR UPDATE`, recoveryJTI, userID).Scan(&storedEpoch, pq.Array(&required), pq.Array(&proved), &emailProved, &phoneProved); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil, auth.ErrRecoveryProofInvalid
		}
		return false, nil, fmt.Errorf("%w: read recovery proof readiness: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if !sameRecoveryEpoch(storedEpoch, credentialEpoch) {
		return false, nil, auth.ErrRecoveryProofInvalid
	}
	if !emailProved {
		return false, nil, auth.ErrRecoveryProofInvalid
	}
	if !recoveryInlineAlternativeSatisfied(proved, required) {
		return false, required, nil
	}
	return phoneProved, nil, nil
}

// recoveryInlineAlternativeSatisfied preserves the long-standing recovery
// policy semantics: TOTP and WebAuthn are one alternative group, not two
// cumulative proofs. Empty means no additional inline factor is required.
func recoveryInlineAlternativeSatisfied(proved, required []string) bool {
	if len(required) == 0 {
		return true
	}
	for _, method := range required {
		if containsStr(proved, method) {
			return true
		}
	}
	return false
}

// The user and deployment are locked by check. Recover only an approval for
// the same signed recovery challenge. Recording and issuing independently
// revalidate the operation under their own locks before they can use it.
func (p *PhoneOperations) approvedRecoveryTx(ctx context.Context, tx *sql.Tx, r phoneCheckRequest) (PhoneProof, error) {
	if r.approvedHash == "" || subtle.ConstantTimeCompare([]byte(r.approvedHash), []byte(sha256Hex(r.code))) != 1 {
		return PhoneProof{}, ErrPhoneMFAInvalid
	}
	proof := PhoneProof{UserID: r.userID, Purpose: PhonePurposeRecovery, ChallengeJTI: r.challengeJTI, CredentialEpoch: r.credentialEpoch}
	err := tx.QueryRowContext(ctx, `SELECT o.operation_id, o.factor_id, o.factor_revision
		FROM phone_mfa_operations o
		JOIN mfa_recovery_phone_proofs r ON r.recovery_jti=o.challenge_jti AND r.user_id=o.user_id
			AND r.credential_epoch=o.credential_epoch AND r.factor_id=o.factor_id AND r.factor_revision=o.factor_revision
		WHERE o.user_id=$1 AND o.challenge_jti=$2 AND o.credential_epoch=$3 AND o.provider_generation=$4
			AND o.purpose='recovery_challenge' AND o.state='approved' AND o.dispatch_state='completed'
			AND o.expires_at>clock_timestamp() AND r.expires_at>clock_timestamp()
			AND r.email_proved_at IS NOT NULL AND r.consumed_at IS NULL
			AND (r.operation_id IS NULL OR r.operation_id=o.operation_id)`,
		r.userID, r.challengeJTI, r.credentialEpoch, p.generationID).Scan(&proof.OperationID, &proof.FactorID, &proof.FactorRevision)
	if err != nil {
		return PhoneProof{}, phoneLookupErr(err)
	}
	if err := p.authorizeProofTx(ctx, tx, proof, PhonePolicyUse); err != nil {
		return PhoneProof{}, err
	}
	return proof, nil
}

// RecordRecoveryPhoneProofTx converts a local, provider-approved recovery
// operation into only the phone leg of a composite recovery proof. Provider
// approval itself never mints recovery authority.
func (p *PhoneOperations) RecordRecoveryPhoneProofTx(ctx context.Context, tx *sql.Tx, proof PhoneProof) error {
	if tx == nil || proof.UserID == "" || proof.ChallengeJTI == "" || proof.OperationID == "" ||
		proof.FactorID == "" || proof.FactorRevision == "" || proof.Purpose != PhonePurposeRecovery {
		return auth.ErrRecoveryProofInvalid
	}
	if err := lockUserForMFAWriteTx(ctx, tx, proof.UserID); err != nil {
		return fmt.Errorf("%w: lock phone recovery user: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	var factorID, factorRevision, storedEpoch string
	if err := tx.QueryRowContext(ctx, `SELECT factor_id::text, factor_revision::text, credential_epoch
		FROM mfa_recovery_phone_proofs
		WHERE recovery_jti = $1 AND user_id = $2 AND consumed_at IS NULL AND expires_at > clock_timestamp()
		FOR UPDATE`, proof.ChallengeJTI, proof.UserID).Scan(&factorID, &factorRevision, &storedEpoch); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.ErrRecoveryProofInvalid
		}
		return fmt.Errorf("%w: lock phone recovery proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if !sameRecoveryEpoch(storedEpoch, proof.CredentialEpoch) ||
		subtle.ConstantTimeCompare([]byte(factorID), []byte(proof.FactorID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(factorRevision), []byte(proof.FactorRevision)) != 1 {
		return auth.ErrRecoveryProofInvalid
	}
	if err := p.validateRecoveryOperationTx(ctx, tx, proof, "approved"); err != nil {
		return err
	}
	// A later token transaction may have rolled back after this leg committed.
	// Never replace a different operation or refresh the original proof time.
	result, err := tx.ExecContext(ctx, `UPDATE mfa_recovery_phone_proofs
		SET operation_id = $1::uuid, phone_proved_at = COALESCE(phone_proved_at, clock_timestamp()), updated_at = clock_timestamp()
		WHERE recovery_jti = $2 AND user_id = $3 AND consumed_at IS NULL AND expires_at > clock_timestamp()
			AND ((operation_id IS NULL AND phone_proved_at IS NULL) OR operation_id = $1::uuid)`,
		proof.OperationID, proof.ChallengeJTI, proof.UserID)
	if err != nil {
		return fmt.Errorf("%w: record phone recovery proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("%w: inspect phone recovery proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	} else if affected != 1 {
		return auth.ErrRecoveryProofInvalid
	}
	return nil
}

// recoveryTokenIssueRequest carries the challenge and policy observed under
// the user lock. Issuance always validates an unconsumed proof.
type recoveryTokenIssueRequest struct {
	userID          string
	recoveryJTI     string
	credentialEpoch string
	currentInline   []string
	verifiedFactor  string
}

// issueRecoveryTokenWithProofTx validates every durable proof anchor while the
// caller holds the user lock, creates final recovery authority, then consumes
// exactly the proof and approved operation under the final JWT's signed expiry.
// Keeping these stages in one transaction prevents a final token from outliving
// either durable guard, without extending unfinished challenges.
func (p *PhoneOperations) issueRecoveryTokenWithProofTx(ctx context.Context, tx *sql.Tx, req recoveryTokenIssueRequest, jwtSecret JWTSecret) (string, string, error) {
	proof, operationID, err := p.validateRecoveryProofTx(ctx, tx, recoveryProofValidationRequest{
		userID:          req.userID,
		recoveryJTI:     req.recoveryJTI,
		credentialEpoch: req.credentialEpoch,
		currentInline:   req.currentInline,
	})
	if err != nil {
		return "", "", err
	}
	token, jti, recoveryTokenExpiresAt, err := generateRecoveryTokenWithProofExpiry(req.userID, req.verifiedFactor, jwtSecret, CredEpoch(req.credentialEpoch), req.recoveryJTI, proof)
	if err != nil {
		return "", "", err
	}
	if err := p.consumeValidatedRecoveryPhoneProofTx(ctx, tx, req.userID, req.recoveryJTI, operationID, recoveryTokenExpiresAt); err != nil {
		return "", "", err
	}
	return token, jti, nil
}

// consumeValidatedRecoveryPhoneProofTx spends the rows already locked and
// validated by validateRecoveryProofTx. The final JWT is generated after its
// proof fields are known but before this call, so both durable records receive
// precisely the signed final-authority deadline in this same transaction.
func (p *PhoneOperations) consumeValidatedRecoveryPhoneProofTx(ctx context.Context, tx *sql.Tx, userID, recoveryJTI, operationID string, recoveryTokenExpiresAt time.Time) error {
	if !recoveryTokenExpiresAt.After(time.Now()) {
		return auth.ErrRecoveryProofInvalid
	}
	result, err := tx.ExecContext(ctx, `UPDATE phone_mfa_operations
		SET state = 'consumed', consumed_at = clock_timestamp(), expires_at = $2, updated_at = clock_timestamp()
		WHERE operation_id = $1::uuid AND state = 'approved'
		  AND expires_at > clock_timestamp() AND $2 > clock_timestamp()`, operationID, recoveryTokenExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: consume recovery phone operation: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("%w: inspect recovery phone operation consumption: %w", auth.ErrRecoveryPolicyUnavailable, err)
	} else if affected != 1 {
		return auth.ErrRecoveryProofInvalid
	}
	var destinationDigest string
	if err := tx.QueryRowContext(ctx, `SELECT destination_digest FROM phone_mfa_operations
		WHERE operation_id = $1::uuid AND state = 'consumed'`, operationID).Scan(&destinationDigest); err != nil {
		return fmt.Errorf("%w: read consumed recovery phone destination: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	result, err = tx.ExecContext(ctx, `UPDATE mfa_recovery_phone_proofs
		SET consumed_at = clock_timestamp(), expires_at = $3, updated_at = clock_timestamp()
		WHERE recovery_jti = $1 AND user_id = $2 AND consumed_at IS NULL
		  AND expires_at > clock_timestamp() AND $3 > clock_timestamp()`, recoveryJTI, userID, recoveryTokenExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: consume recovery phone proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("%w: inspect recovery phone proof consumption: %w", auth.ErrRecoveryPolicyUnavailable, err)
	} else if affected != 1 {
		return auth.ErrRecoveryProofInvalid
	}
	if err := p.releaseConsumedDestinationTx(ctx, tx, operationID, destinationDigest); err != nil {
		return fmt.Errorf("%w: release consumed recovery phone destination: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	return nil
}

// ValidateConsumedRecoveryPhoneProofTx is the non-mutating guard used by
// every recovery-token consumer. It makes a completed token unusable after a
// factor replacement, factor disable, email change, epoch rotation, expiry,
// or a malformed/mismatched durable recovery transaction.
func (p *PhoneOperations) ValidateConsumedRecoveryPhoneProofTx(ctx context.Context, tx *sql.Tx, userID, recoveryJTI, credentialEpoch string, expected PhoneRecoveryProof, currentInline []string) error {
	_, _, err := p.validateRecoveryProofTx(ctx, tx, recoveryProofValidationRequest{
		userID:          userID,
		recoveryJTI:     recoveryJTI,
		credentialEpoch: credentialEpoch,
		consumed:        true,
		expected:        expected,
		currentInline:   currentInline,
	})
	return err
}

func (p *PhoneOperations) validateRecoveryProofTx(ctx context.Context, tx *sql.Tx, request recoveryProofValidationRequest) (PhoneRecoveryProof, string, error) {
	if tx == nil || request.userID == "" || request.recoveryJTI == "" || !validRecoveryInlineMethods(request.currentInline) {
		return PhoneRecoveryProof{}, "", auth.ErrRecoveryProofInvalid
	}
	const query = `SELECT factor_id::text, factor_revision::text, credential_epoch, email_fingerprint, email_proof_id,
		operation_id::text, required_inline_methods, proved_inline_methods,
		email_proved_at IS NOT NULL, phone_proved_at IS NOT NULL
		FROM mfa_recovery_phone_proofs
		WHERE recovery_jti = $1 AND user_id = $2 AND (consumed_at IS NOT NULL) = $3
		AND expires_at > clock_timestamp() FOR UPDATE`
	operationState := "approved"
	if request.consumed {
		operationState = "consumed"
	}
	var proof PhoneRecoveryProof
	var storedEpoch, emailFingerprint, emailProofID, operationID string
	var required, proved []string
	var emailProved, phoneProved bool
	if err := tx.QueryRowContext(ctx, query, request.recoveryJTI, request.userID, request.consumed).Scan(&proof.FactorID, &proof.FactorRevision,
		&storedEpoch, &emailFingerprint, &emailProofID, &operationID, pq.Array(&required), pq.Array(&proved), &emailProved, &phoneProved); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PhoneRecoveryProof{}, "", auth.ErrRecoveryProofInvalid
		}
		return PhoneRecoveryProof{}, "", fmt.Errorf("%w: lock completed phone recovery proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if !sameRecoveryEpoch(storedEpoch, request.credentialEpoch) || emailProofID == "" || operationID == "" || !emailProved || !phoneProved || !recoveryInlineAlternativeSatisfied(proved, required) || !recoveryInlineAlternativeSatisfied(proved, request.currentInline) {
		return PhoneRecoveryProof{}, "", auth.ErrRecoveryProofInvalid
	}
	if request.expected.FactorID != "" && (subtle.ConstantTimeCompare([]byte(proof.FactorID), []byte(request.expected.FactorID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(proof.FactorRevision), []byte(request.expected.FactorRevision)) != 1) {
		return PhoneRecoveryProof{}, "", auth.ErrRecoveryProofInvalid
	}
	if err := p.validateRecoveryCurrentStateTx(ctx, tx, request.userID, proof, emailFingerprint); err != nil {
		return PhoneRecoveryProof{}, "", err
	}
	phoneProof := PhoneProof{OperationID: operationID, UserID: request.userID, ChallengeJTI: request.recoveryJTI,
		CredentialEpoch: request.credentialEpoch, FactorID: proof.FactorID, FactorRevision: proof.FactorRevision, Purpose: PhonePurposeRecovery}
	if err := p.validateRecoveryOperationTx(ctx, tx, phoneProof, operationState); err != nil {
		return PhoneRecoveryProof{}, "", err
	}
	return proof, operationID, nil
}

func (p *PhoneOperations) validateRecoveryCurrentStateTx(ctx context.Context, tx *sql.Tx, userID string, proof PhoneRecoveryProof, storedEmailFingerprint string) error {
	var rawEmail sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&rawEmail); err != nil {
		return fmt.Errorf("%w: read current recovery email: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if !rawEmail.Valid || rawEmail.String == "" {
		return auth.ErrRecoveryProofInvalid
	}
	currentEmailFingerprint, err := p.RecoveryEmailFingerprint(rawEmail.String)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(currentEmailFingerprint), []byte(storedEmailFingerprint)) != 1 {
		return auth.ErrRecoveryProofInvalid
	}
	var currentFactor PhoneRecoveryProof
	if err := tx.QueryRowContext(ctx, `SELECT factor_id::text, factor_revision::text
		FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled`, userID).Scan(&currentFactor.FactorID, &currentFactor.FactorRevision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.ErrRecoveryProofInvalid
		}
		return fmt.Errorf("%w: read current recovery phone factor: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if subtle.ConstantTimeCompare([]byte(currentFactor.FactorID), []byte(proof.FactorID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(currentFactor.FactorRevision), []byte(proof.FactorRevision)) != 1 {
		return auth.ErrRecoveryProofInvalid
	}
	return nil
}

func (p *PhoneOperations) validateRecoveryOperationTx(ctx context.Context, tx *sql.Tx, proof PhoneProof, expectedState string) error {
	// Callers hold the users lock before reaching this point. Keep deployment,
	// factor, consent, and provider-challenge locks after it so disabling a
	// generation or withdrawing consent fences an otherwise consumed token.
	if err := p.activeGenerationReadTx(ctx, tx); err != nil {
		return fmt.Errorf("%w: validate recovery generation: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	var factor PhoneFactor
	var routes []string
	var operationID, factorID, factorRevision, generationID, operationConsent, purpose, challengeJTI, epoch string
	var route config.PhoneMFARoute
	err := tx.QueryRowContext(ctx, `SELECT f.factor_id::text, f.factor_revision::text, f.destination_digest,
			f.consent_version, f.enabled, COALESCE(ARRAY(
				SELECT DISTINCT ce.route FROM phone_mfa_consent_events ce
				WHERE ce.factor_id = f.factor_id AND ce.user_id = f.user_id
					AND ce.action = 'grant' AND ce.retained_until IS NULL
			), '{}'),
			o.operation_id::text, o.factor_id::text, o.factor_revision::text, o.provider_generation::text,
			o.consent_version, o.purpose, o.challenge_jti, o.credential_epoch, c.route
		FROM phone_mfa_operations o
		JOIN user_mfa_phone_factors f ON f.factor_id = o.factor_id AND f.user_id = o.user_id
		JOIN phone_mfa_challenges c ON c.operation_id = o.operation_id
			AND c.provider_generation = o.provider_generation AND c.provider_state = 'approved'
		WHERE o.operation_id = $1::uuid AND o.user_id = $2 AND o.challenge_jti = $3 AND o.credential_epoch = $4
			AND o.factor_id = $5::uuid AND o.factor_revision = $6::uuid AND o.purpose = $7 AND o.state = $8
			AND o.provider_generation = $9::uuid AND o.dispatch_state = 'completed' AND o.expires_at > clock_timestamp()
		FOR UPDATE OF o, f, c`, proof.OperationID, proof.UserID, proof.ChallengeJTI, proof.CredentialEpoch,
		proof.FactorID, proof.FactorRevision, string(PhonePurposeRecovery), expectedState, p.generationID).Scan(
		&factor.ID, &factor.Revision, &factor.DestinationDigest, &factor.ConsentVersion, &factor.Enabled, pq.Array(&routes),
		&operationID, &factorID, &factorRevision, &generationID, &operationConsent, &purpose, &challengeJTI, &epoch, &route)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.ErrRecoveryProofInvalid
		}
		return fmt.Errorf("%w: validate recovery phone operation: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	factor.Routes = phoneFactorRoutes(routes)
	if !p.factorEligible(factor) || !slices.Contains(factor.Routes, route) ||
		operationConsent != p.phone.ConsentVersion ||
		subtle.ConstantTimeCompare([]byte(operationID), []byte(proof.OperationID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(factorID), []byte(proof.FactorID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(factorRevision), []byte(proof.FactorRevision)) != 1 ||
		subtle.ConstantTimeCompare([]byte(generationID), []byte(p.generationID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(purpose), []byte(string(PhonePurposeRecovery))) != 1 ||
		subtle.ConstantTimeCompare([]byte(challengeJTI), []byte(proof.ChallengeJTI)) != 1 ||
		!sameRecoveryEpoch(epoch, proof.CredentialEpoch) {
		return auth.ErrRecoveryProofInvalid
	}
	if err := p.authorizeProofTx(ctx, tx, proof, PhonePolicyUse); err != nil {
		return fmt.Errorf("%w: authorize phone recovery proof: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	return nil
}
