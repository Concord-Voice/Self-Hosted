package mfa

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

var phoneVerificationCode = regexp.MustCompile(`^[A-Za-z0-9]{4,10}$`)

// Only the settings transaction may look for a previously approved enrollment.
var errNoPendingEnrollment = fmt.Errorf("no pending phone enrollment: %w", ErrPhoneMFAInvalid)

type phoneCheckRequest struct {
	userID          string
	challengeJTI    string
	credentialEpoch string
	sessionID       string
	operationID     string
	code            string
	approvedHash    string // PhoneTOTPRotateCheck.ApprovedCodeHash
	purpose         PhoneOperationPurpose
}

type pendingPhoneCheckResult struct {
	PhoneProof
	dispatchID  string
	providerSID string
}

// CheckEnrollment checks a candidate in its original settings session.
func (p *PhoneOperations) CheckEnrollment(ctx context.Context, r PhoneEnrollmentCheck) (PhoneProof, error) {
	if id, err := uuid.Parse(r.OperationID); err != nil || id.String() != r.OperationID || r.SessionID == "" {
		return PhoneProof{}, ErrPhoneMFAInvalid
	}
	return p.check(ctx, phoneCheckRequest{
		userID:          r.UserID,
		purpose:         PhonePurposeEnrollment,
		credentialEpoch: r.CredentialEpoch,
		sessionID:       r.SessionID,
		operationID:     r.OperationID,
		code:            r.Code,
	})
}

// CheckChallenge checks the verification pinned to the signed continuation.
func (p *PhoneOperations) CheckChallenge(ctx context.Context, r PhoneChallengeCheck) (PhoneProof, error) {
	if r.ChallengeJTI == "" || (r.Purpose != PhonePurposeLogin && r.Purpose != PhonePurposeRecovery && r.Purpose != PhonePurposeSecondaryMFA) {
		return PhoneProof{}, ErrPhoneMFAInvalid
	}
	return p.check(ctx, phoneCheckRequest{
		userID:          r.UserID,
		purpose:         r.Purpose,
		challengeJTI:    r.ChallengeJTI,
		credentialEpoch: r.CredentialEpoch,
		code:            r.Code,
		approvedHash:    r.ApprovedCodeHash,
	})
}

// ApproveTOTPRotate verifies a sole-TOTP rotation phone code in the caller's
// login family, leaving the operation in state 'approved'. The caller consumes
// the proof atomically inside its locked password-verified transaction via
// ConsumeTOTPRotateTx so a wrong password never burns a valid phone approval.
func (p *PhoneOperations) ApproveTOTPRotate(ctx context.Context, r PhoneTOTPRotateCheck) (PhoneProof, error) {
	if r.UserID == "" || r.LoginFamily == "" || r.ChallengeJTI == "" {
		return PhoneProof{}, ErrPhoneMFAInvalid
	}
	return p.check(ctx, phoneCheckRequest{
		userID:          r.UserID,
		purpose:         PhonePurposeTOTPRotate,
		challengeJTI:    r.ChallengeJTI,
		credentialEpoch: r.CredentialEpoch,
		sessionID:       r.LoginFamily,
		code:            r.Code,
		approvedHash:    r.ApprovedCodeHash,
	})
}

// ConsumeTOTPRotateTx spends an approved sole-TOTP rotation phone operation of
// this login family inside the caller's transaction, under the same checks as a
// sign-in, and frees the number for the next code.
func (p *PhoneOperations) ConsumeTOTPRotateTx(ctx context.Context, tx *sql.Tx, proof PhoneProof, loginFamily string) error {
	if loginFamily == "" || proof.Purpose != PhonePurposeTOTPRotate {
		return ErrPhoneMFAInvalid
	}
	return p.consumeProofTx(ctx, tx, proof, loginFamily)
}

// A missing pending operation is the only point where a saved approval may
// be considered. A login, rejected code or uncertain provider call cannot resume.
func (p *PhoneOperations) noPendingCheckTx(ctx context.Context, tx *sql.Tx, request phoneCheckRequest) (PhoneProof, error) {
	switch request.purpose {
	case PhonePurposeEnrollment:
		return PhoneProof{}, errNoPendingEnrollment
	case PhonePurposeRecovery:
		return p.approvedRecoveryTx(ctx, tx, request)
	case PhonePurposeTOTPRotate:
		return p.approvedTOTPRotateTx(ctx, tx, request)
	default:
		return PhoneProof{}, ErrPhoneMFAInvalid
	}
}

// approvedTOTPRotateTx resumes an approval that this login family earned and
// has not used, because the rotation's own transaction refused after it. The
// provider judges a code only once, so it cannot be asked again: the code must
// be the one it approved. The caller has verified the password, and the approval
// still expires with its operation.
func (p *PhoneOperations) approvedTOTPRotateTx(ctx context.Context, tx *sql.Tx, r phoneCheckRequest) (PhoneProof, error) {
	if r.approvedHash == "" || subtle.ConstantTimeCompare([]byte(r.approvedHash), []byte(sha256Hex(r.code))) != 1 {
		return PhoneProof{}, ErrPhoneMFAInvalid
	}
	proof := PhoneProof{UserID: r.userID, Purpose: r.purpose, ChallengeJTI: r.challengeJTI, CredentialEpoch: r.credentialEpoch}
	err := tx.QueryRowContext(ctx, `SELECT operation_id, factor_id, factor_revision
		FROM public.phone_mfa_operations
		WHERE user_id=$1 AND purpose=$2 AND challenge_jti=$3 AND credential_epoch=$4 AND provider_generation=$5
			AND auth_session_id=$6 AND state='approved' AND dispatch_state='completed' AND expires_at>clock_timestamp()`,
		r.userID, r.purpose, r.challengeJTI, r.credentialEpoch, p.generationID, r.sessionID).
		Scan(&proof.OperationID, &proof.FactorID, &proof.FactorRevision)
	if err != nil {
		return PhoneProof{}, phoneLookupErr(err)
	}
	return proof, nil
}

func (p *PhoneOperations) check(ctx context.Context, request phoneCheckRequest) (PhoneProof, error) {
	if err := p.requireAvailable(); err != nil {
		return PhoneProof{}, err
	}
	if request.userID == "" || !phoneVerificationCode.MatchString(request.code) {
		return PhoneProof{}, ErrPhoneMFAInvalid
	}
	tx, err := p.beginTx(ctx)
	if err != nil {
		return PhoneProof{}, fmt.Errorf("begin phone verification: %w", err)
	}
	defer rollbackPhone(tx)
	if err := p.lockCheckOwnerTx(ctx, tx, request); err != nil {
		return PhoneProof{}, err
	}

	var id, factorID, factorRevision, providerSID, digest string
	var sentRoutes []string
	var ciphertext, nonce []byte
	var keyVersion, attempts int
	var deadline time.Time
	const readOperation = `
SELECT o.operation_id, COALESCE(o.factor_id::text, ''), o.factor_revision::text, o.destination_digest,
       CASE WHEN o.purpose='enrollment' THEN o.phone_ciphertext ELSE f.phone_ciphertext END,
       CASE WHEN o.purpose='enrollment' THEN o.phone_nonce ELSE f.phone_nonce END,
       CASE WHEN o.purpose='enrollment' THEN o.encryption_key_version ELSE f.encryption_key_version END,
       c.provider_verification_sid, c.routes, o.check_attempts, LEAST(o.expires_at,clock_timestamp()+interval '10 seconds')
  FROM phone_mfa_operations o
  LEFT JOIN user_mfa_phone_factors f ON f.factor_id=o.factor_id AND f.factor_revision=o.factor_revision AND f.enabled
  JOIN LATERAL (
       SELECT MIN(provider_verification_sid) AS provider_verification_sid, array_agg(route ORDER BY route) AS routes
         FROM phone_mfa_challenges WHERE operation_id=o.operation_id AND provider_state='pending'
       HAVING COUNT(DISTINCT provider_verification_sid)=1 AND COUNT(provider_verification_sid)=COUNT(*)
  ) c ON true
 WHERE o.user_id=$1 AND o.purpose=$2 AND COALESCE(o.credential_epoch,'')=$3
   AND o.state='pending' AND o.expires_at>clock_timestamp()
   AND o.provider_generation=$4
   AND (($5='' AND o.operation_id::text=$6) OR ($5<>'' AND o.challenge_jti=$5))
   AND ($7='' OR o.auth_session_id=$7)
   AND (o.purpose='enrollment' OR f.factor_id IS NOT NULL)
   AND (o.purpose<>'login' OR EXISTS (
       SELECT 1 FROM users u WHERE u.id=o.user_id AND NOT ('sms'=ANY(COALESCE(u.recovery_only_methods,'{}')))
   ))
 FOR UPDATE OF o`
	if err := tx.QueryRowContext(ctx, readOperation, request.userID, request.purpose, request.credentialEpoch, p.generationID, request.challengeJTI, request.operationID, request.sessionID).Scan(&id, &factorID, &factorRevision, &digest, &ciphertext, &nonce, &keyVersion, &providerSID, pq.Array(&sentRoutes), &attempts, &deadline); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return p.noPendingCheckTx(ctx, tx, request)
		}
		return PhoneProof{}, fmt.Errorf("lock phone verification: %w", err)
	}
	dispatchID, allowedChannels, err := p.reserveCheckTx(ctx, tx, PhonePolicyRequest{
		OperationID: id, UserID: request.userID, Purpose: request.purpose,
		DestinationDigest: digest, Phase: PhonePolicyCheck,
	}, sentRoutes, attempts)
	if err != nil {
		return PhoneProof{}, err
	}
	isEnrollment := request.purpose == PhonePurposeEnrollment
	if isEnrollment {
		factorID = id
	}
	phone, err := p.keyring.openPhone(request.userID, factorID, isEnrollment, ciphertext, nonce, keyVersion)
	if err != nil {
		return PhoneProof{}, fmt.Errorf("open phone verification destination: %w", err)
	}
	// Bounded like a send: this runs under the account lock.
	limitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := p.charge(limitCtx, "check", request.userID, digest); err != nil {
		return PhoneProof{}, err
	}
	if err := tx.Commit(); err != nil {
		return PhoneProof{}, fmt.Errorf("commit phone verification reservation: %w", err)
	}
	candidate := pendingPhoneCheckResult{
		PhoneProof: PhoneProof{
			OperationID:     id,
			UserID:          request.userID,
			Purpose:         request.purpose,
			ChallengeJTI:    request.challengeJTI,
			CredentialEpoch: request.credentialEpoch,
			FactorID:        factorID,
			FactorRevision:  factorRevision,
		},
		dispatchID:  dispatchID,
		providerSID: providerSID,
	}
	return p.runReservedCheck(ctx, deadline, candidate, phoneverify.CheckRequest{
		VerificationSID: providerSID, To: phone, Code: request.code, AllowedChannels: allowedChannels,
	})
}

func (p *PhoneOperations) reserveCheckTx(ctx context.Context, tx *sql.Tx, request PhonePolicyRequest, sentRoutes []string, attempts int) (string, []phoneverify.Channel, error) {
	if attempts >= phoneOperationMaxChecks {
		return "", nil, ErrPhoneMFAInvalid
	}
	allowedChannels, err := p.dispatchedChannels(sentRoutes)
	if err != nil {
		return "", nil, err
	}
	if err := p.policy.checkRoutes(ctx, tx, request, sentRoutes); err != nil {
		return "", nil, err
	}
	dispatchID := uuid.NewString()
	reservation, err := tx.ExecContext(ctx, `UPDATE phone_mfa_operations SET check_attempts=check_attempts+1,dispatch_generation=$2,dispatch_state='in_flight',updated_at=clock_timestamp() WHERE operation_id=$1 AND dispatch_state='completed'`, request.OperationID, dispatchID)
	if err != nil {
		return "", nil, fmt.Errorf("record phone verification attempt: %w", err)
	}
	reserved, err := reservation.RowsAffected()
	if err != nil {
		return "", nil, fmt.Errorf("count phone verification reservation: %w", err)
	}
	if reserved != 1 {
		return "", nil, ErrPhoneMFAInvalid
	}
	return dispatchID, allowedChannels, nil
}

func (p *PhoneOperations) lockCheckOwnerTx(ctx context.Context, tx *sql.Tx, request phoneCheckRequest) error {
	currentEpoch, err := lockPhoneOwner(ctx, tx, request.userID, request.purpose, request.sessionID)
	if err != nil {
		return err
	}
	if currentEpoch != request.credentialEpoch {
		return ErrPhoneMFAInvalid
	}
	return RequirePhoneGenerationTx(ctx, tx, p.generationID, p.phone)
}

// runReservedCheck starts after the reservation commits. No transaction
// spans provider I/O. A late approval cannot establish a local proof.
func (p *PhoneOperations) runReservedCheck(ctx context.Context, deadline time.Time, candidate pendingPhoneCheckResult, request phoneverify.CheckRequest) (PhoneProof, error) {
	netCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	var result phoneverify.CheckResult
	checkErr := netCtx.Err()
	if checkErr == nil {
		result, checkErr = p.provider.Check(netCtx, request)
		if checkErr == nil && result.Status == phoneverify.StatusApproved {
			checkErr = netCtx.Err()
		}
	}
	cancel()
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	if checkErr != nil {
		return p.markUncertainCheck(recordCtx, candidate.OperationID, candidate.dispatchID, checkErr)
	}
	return p.recordCheckResult(recordCtx, candidate, result)
}

func (p *PhoneOperations) dispatchedChannels(sentRoutes []string) ([]phoneverify.Channel, error) {
	// A route switch can retain the Verify SID. Bind its check to the routes
	// already dispatched for that verification in this operation.
	allowedChannels := make([]phoneverify.Channel, 0, len(sentRoutes))
	for _, route := range sentRoutes {
		channel, err := p.route(config.PhoneMFARoute(route))
		if err != nil {
			return nil, ErrPhoneMFAInvalid
		}
		allowedChannels = append(allowedChannels, channel)
	}
	return allowedChannels, nil
}

func (p *PhoneOperations) recordCheckResult(ctx context.Context, candidate pendingPhoneCheckResult, result phoneverify.CheckResult) (PhoneProof, error) {
	switch result.Status {
	case phoneverify.StatusCanceled, phoneverify.StatusExpired, phoneverify.StatusFailed, phoneverify.StatusDeleted, phoneverify.StatusMaxed:
		if err := p.recordTerminalVerification(ctx, candidate.OperationID, candidate.dispatchID, candidate.providerSID, result.Status); err != nil {
			return PhoneProof{}, err
		}
		return PhoneProof{}, ErrPhoneMFAInvalid
	case phoneverify.StatusPending, phoneverify.StatusApproved:
		// These can still yield a local proof and must retain the claim.
	default:
		return p.markUncertainCheck(ctx, candidate.OperationID, candidate.dispatchID, phoneverify.ErrInvalidResponse)
	}
	tx, err := p.beginTx(ctx)
	if err != nil {
		return PhoneProof{}, fmt.Errorf("begin phone check result: %w", err)
	}
	defer rollbackPhone(tx)
	if err := p.generationActiveTx(ctx, tx); err != nil {
		return PhoneProof{}, err
	}
	if result.Status == phoneverify.StatusPending {
		if _, err := tx.ExecContext(ctx, `UPDATE phone_mfa_operations SET dispatch_state='completed',updated_at=clock_timestamp() WHERE operation_id=$1 AND dispatch_generation=$2 AND state='pending' AND dispatch_state='in_flight'`, candidate.OperationID, candidate.dispatchID); err != nil {
			return PhoneProof{}, fmt.Errorf("complete pending phone check: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return PhoneProof{}, fmt.Errorf("commit rejected phone check: %w", err)
		}
		return PhoneProof{}, ErrPhoneMFAInvalid
	}
	if err := p.approveCheckTx(ctx, tx, candidate); err != nil {
		return PhoneProof{}, err
	}
	if err := tx.Commit(); err != nil && !p.approvalRecorded(ctx, candidate) {
		return PhoneProof{}, fmt.Errorf("commit approved phone check: %w", err)
	}
	return candidate.PhoneProof, nil
}

// approvalRecorded is rotationApplied for an approved check.
func (p *PhoneOperations) approvalRecorded(ctx context.Context, candidate pendingPhoneCheckResult) bool {
	var recorded bool
	err := readAfterLostCommit(ctx, p.db, &recorded, `SELECT state='approved' FROM public.phone_mfa_operations WHERE operation_id=$1 AND dispatch_generation=$2 FOR SHARE`, candidate.OperationID, candidate.dispatchID)
	return err == nil && recorded
}

func (p *PhoneOperations) approveCheckTx(ctx context.Context, tx *sql.Tx, candidate pendingPhoneCheckResult) error {
	res, err := tx.ExecContext(ctx, `UPDATE phone_mfa_operations SET state='approved',dispatch_state='completed',updated_at=clock_timestamp() WHERE operation_id=$1 AND dispatch_generation=$2 AND state='pending' AND provider_generation=$3 AND dispatch_state='in_flight' AND expires_at>clock_timestamp()`, candidate.OperationID, candidate.dispatchID, p.generationID)
	if err != nil {
		return fmt.Errorf("approve phone operation: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("count phone approval: %w", err)
	}
	if n != 1 {
		return ErrPhoneMFAInvalid
	}
	if _, err := tx.ExecContext(ctx, `UPDATE phone_mfa_challenges SET provider_state='approved',approved_at=clock_timestamp(),updated_at=clock_timestamp() WHERE operation_id=$1 AND provider_verification_sid=$2 AND provider_state='pending'`, candidate.OperationID, candidate.providerSID); err != nil {
		return fmt.Errorf("approve provider phone check: %w", err)
	}
	// Both updates are provisional. If the grant changed during provider I/O,
	// roll them back together and retain the in-flight destination fence.
	return p.authorizeProofTx(ctx, tx, candidate.PhoneProof, PhonePolicyApprove)
}

func (p *PhoneOperations) markUncertainCheck(ctx context.Context, operationID, dispatchID string, cause error) (PhoneProof, error) {
	tx, err := p.beginTx(ctx)
	if err != nil {
		return PhoneProof{}, fmt.Errorf("begin uncertain phone check: %w", err)
	}
	defer rollbackPhone(tx)
	if _, err := tx.ExecContext(ctx, `UPDATE phone_mfa_operations SET state='send_unknown',dispatch_state='unknown',quarantine_until=clock_timestamp()+$3*interval '1 second',updated_at=clock_timestamp() WHERE operation_id=$1 AND dispatch_generation=$2 AND state='pending' AND dispatch_state='in_flight'`, operationID, dispatchID, int(phoneOperationFence.Seconds())); err != nil {
		return PhoneProof{}, fmt.Errorf("fence uncertain phone check: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return PhoneProof{}, fmt.Errorf("commit uncertain phone check: %w", err)
	}
	return PhoneProof{}, fmt.Errorf("%w: %w", ErrPhoneMFAUncertain, cause)
}
