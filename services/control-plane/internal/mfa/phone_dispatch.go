package mfa

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
)

// A dispatch is reserved in PostgreSQL before a single network request. The
// dispatch ID distinguishes retries even when Verify returns the same SID.
type phoneDispatch struct {
	revision                                      int64
	priorReuse                                    *time.Time
	cancel                                        *phoneverify.CancelRequest
	id, nonce, userID, phone, digest, expectedSID string
	route                                         config.PhoneMFARoute
	expires, deadline                             time.Time
}

type phoneSendRequest struct {
	revision                                                       int64
	userID, sessionID, jti, epoch, operationID, candidate, consent string
	route                                                          config.PhoneMFARoute
	purpose                                                        PhoneOperationPurpose
}

// enrollmentNumber normalizes raw and refuses a number this server does not
// serve. Verify's own country block does not cover WhatsApp.
func (p *PhoneOperations) enrollmentNumber(raw string) (string, error) {
	number, err := phoneNormalizeE164(raw)
	if err != nil {
		return "", ErrPhoneMFAInvalid
	}
	if p.phone.USNumbersOnly && !phoneverify.IsUSNumber(number) {
		return "", &phoneverify.Rejection{Reason: phoneverify.ReasonNumberUnsupported}
	}
	return number, nil
}

// StartEnrollment records consent before sending the first verification.
func (p *PhoneOperations) StartEnrollment(ctx context.Context, r PhoneStartRequest) (PhoneOperation, error) {
	if r.Purpose != PhonePurposeEnrollment || r.SessionID == "" || r.ConsentVersion != p.phone.ConsentVersion {
		return PhoneOperation{}, ErrPhoneMFAInvalid
	}
	number, err := p.enrollmentNumber(r.Phone)
	if err != nil {
		return PhoneOperation{}, err
	}
	return p.send(ctx, phoneSendRequest{userID: r.UserID, sessionID: r.SessionID, epoch: r.CredentialEpoch,
		candidate: number, consent: r.ConsentVersion, purpose: PhonePurposeEnrollment, route: r.Route})
}

// RetryEnrollment charges the same operation and requires consent for a new route.
func (p *PhoneOperations) RetryEnrollment(ctx context.Context, userID, sessionID, operationID string, route config.PhoneMFARoute, consent ...string) (PhoneOperation, error) {
	if _, err := uuid.Parse(operationID); err != nil || sessionID == "" || len(consent) > 1 {
		return PhoneOperation{}, ErrPhoneMFAInvalid
	}
	version := ""
	if len(consent) == 1 {
		version = consent[0]
	}
	return p.send(ctx, phoneSendRequest{userID: userID, sessionID: sessionID, operationID: operationID,
		purpose: PhonePurposeEnrollment, route: route, consent: version})
}

// StartChallenge resolves the enrolled contact server-side for a signed challenge.
func (p *PhoneOperations) StartChallenge(ctx context.Context, r PhoneChallengeStart) (PhoneOperation, error) {
	if r.ChallengeJTI == "" || (r.Purpose != PhonePurposeLogin && r.Purpose != PhonePurposeRecovery && r.Purpose != PhonePurposeSecondaryMFA) {
		return PhoneOperation{}, ErrPhoneMFAInvalid
	}
	return p.send(ctx, phoneSendRequest{userID: r.UserID, jti: r.ChallengeJTI, epoch: r.CredentialEpoch, purpose: r.Purpose, route: r.Route})
}

// StartTOTPRotate sends a verification code to the user's enrolled, consented
// phone factor for sole-TOTP rotation recovery, bound to their login family.
// Accepts recovery-only phone factors because rotating a sole TOTP app is a
// recovery effort.
func (p *PhoneOperations) StartTOTPRotate(ctx context.Context, r PhoneTOTPRotateStart) (PhoneOperation, error) {
	if r.UserID == "" || r.LoginFamily == "" || r.ChallengeJTI == "" {
		return PhoneOperation{}, ErrPhoneMFAInvalid
	}
	return p.send(ctx, phoneSendRequest{
		userID:    r.UserID,
		sessionID: r.LoginFamily,
		jti:       r.ChallengeJTI,
		epoch:     r.CredentialEpoch,
		purpose:   PhonePurposeTOTPRotate,
		route:     r.Route,
	})
}

// phoneConsentID links a temporary grant to its exact enrollment and route.
// It is an identifier only and never grants proof of possession.
func phoneConsentID(operationID string, route config.PhoneMFARoute) string {
	return uuid.NewHash(sha256.New(), uuid.MustParse(operationID), []byte(route), 8).String()
}

func (p *PhoneOperations) send(ctx context.Context, r phoneSendRequest) (PhoneOperation, error) {
	if err := p.requireAvailable(); err != nil {
		return PhoneOperation{}, err
	}
	channel, err := p.route(r.route)
	if err != nil {
		return PhoneOperation{}, err
	}
	canceler, canCancel := p.provider.(phoneverify.Canceler)
	d, err := p.reserveSend(ctx, r, canCancel && r.jti != "")
	if err != nil {
		return PhoneOperation{}, err
	}
	if d.cancel != nil {
		if err := p.cancelExpiredChallenge(ctx, canceler, d); err != nil {
			return PhoneOperation{}, err
		}
		// Revalidate the challenge, current consent, policy and budget after I/O.
		r.revision = d.revision
		d, err = p.reserveSend(ctx, r, false)
	}
	if err != nil {
		return PhoneOperation{}, err
	}
	return p.dispatchReserved(ctx, d, channel)
}

// dispatchReserved owns one committed permit. Only this worker knows whether
// Start was invoked. Once invoked, even a context error can mean delivery.
func (p *PhoneOperations) dispatchReserved(ctx context.Context, d phoneDispatch, channel phoneverify.Channel) (PhoneOperation, error) {
	// Bounded by the deadline alone: cut short by a client that leaves, the
	// outcome is unknown and holds the number for a day.
	netCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), d.deadline)
	started := ctx.Err() == nil && netCtx.Err() == nil
	var result phoneverify.Verification
	var sendErr error
	if started {
		result, sendErr = p.provider.Start(netCtx, phoneverify.StartRequest{To: d.phone, Channel: channel})
	}
	cancel()

	// Give result persistence and permit cleanup independent time limits.
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	var op PhoneOperation
	var err error
	var rejection *phoneverify.Rejection
	switch {
	case !started:
		err = p.releaseSend(recordCtx, d, nil)
	case errors.As(sendErr, &rejection):
		// Preserve the refusal time without charging file I/O against the
		// reconciliation or permit cleanup budget. A refusal is never proof
		// that local cleanup has completed.
		defer p.recordProviderRefusal(time.Now(), d.route, rejection)
		err = p.releaseSend(recordCtx, d, rejection)
	default:
		op, err = p.recordSend(recordCtx, d, channel, result, sendErr)
	}
	stop()
	finishCtx, finish := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer finish()
	if p.finishPermit(finishCtx, d) != nil {
		return PhoneOperation{}, ErrPhoneMFAUncertain
	}
	return op, err
}

const (
	phoneFinishAttempts = 3
	phoneFinishBackoff  = 100 * time.Millisecond
)

// finishPermit removes the send's permit, retrying briefly. A permit that
// stays keeps a closed gate from confirming or reopening (fail closed) until
// an operator runs `phone-mfa resolve`, so the failure names what that needs.
func (p *PhoneOperations) finishPermit(ctx context.Context, d phoneDispatch) error {
	var err error
	for attempt := 1; ; attempt++ {
		if err = phonedispatch.Finish(ctx, p.db, d.nonce, d.revision); err == nil {
			return nil
		}
		if attempt == phoneFinishAttempts {
			break
		}
		wait := time.NewTimer(time.Duration(attempt) * phoneFinishBackoff)
		select {
		case <-ctx.Done():
			wait.Stop()
		case <-wait.C:
		}
		if ctx.Err() != nil {
			break
		}
	}
	p.recordUnfinishedPermit(d.nonce, d.revision)
	return err
}

func (p *PhoneOperations) reserveSend(ctx context.Context, r phoneSendRequest, canCancel bool) (phoneDispatch, error) {
	var d phoneDispatch
	tx, err := p.beginTx(ctx)
	if err != nil {
		return d, err
	}
	defer rollbackPhone(tx)
	epoch, err := lockPhoneOwner(ctx, tx, r.userID, r.purpose, r.sessionID)
	if err != nil {
		return d, err
	}
	if r.operationID == "" && epoch != r.epoch {
		return d, ErrPhoneMFAInvalid
	}
	if err = p.generationActiveTx(ctx, tx); err != nil {
		return d, err
	}
	d.revision, err = phonedispatch.OpenRevision(ctx, tx)
	if err != nil {
		return d, phoneGateError(err, "phone_dispatch_open_revision")
	}
	if r.revision != 0 && r.revision != d.revision {
		return d, ErrPhoneMFAUnavailable
	}
	d.userID, d.route, d.nonce = r.userID, r.route, uuid.NewString()
	if err = p.reserveOperationTx(ctx, tx, r, epoch, &d, canCancel); err != nil {
		return d, err
	}
	if d.cancel == nil {
		if err = p.admitSend(ctx, tx, d, r.purpose); err != nil {
			return d, err
		}
	}
	return d, tx.Commit()
}

// reserveOperationTx reserves a retry of an existing operation or a first send.
func (p *PhoneOperations) reserveOperationTx(ctx context.Context, tx *sql.Tx, r phoneSendRequest, epoch string, d *phoneDispatch, canCancel bool) error {
	// For signed challenges the server resolves the existing operation, including
	// on a resend. Only an authenticated settings owner can supply an ID.
	if r.jti != "" {
		err := tx.QueryRowContext(ctx, `SELECT operation_id FROM phone_mfa_operations WHERE user_id=$1 AND challenge_jti=$2 AND purpose=$3`, r.userID, r.jti, r.purpose).Scan(&r.operationID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	if r.operationID != "" {
		return p.reserveRetryTx(ctx, tx, r, epoch, d)
	}
	return p.reserveFirstSendTx(ctx, tx, r, epoch, d, canCancel)
}

func phoneLookupErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPhoneMFAInvalid
	}
	return err
}

// Settings requests carry the signed access identity from auth middleware.
// Reserve provider work only while that exact login family is still live. An
// enrollment is also bound to the sid. A rotation stores the family itself, so
// here GuardFamilyTx alone decides.
func lockPhoneOwner(ctx context.Context, tx *sql.Tx, userID string, purpose PhoneOperationPurpose, sessionID string) (string, error) {
	sessionBound := purpose == PhonePurposeEnrollment || purpose == PhonePurposeTOTPRotate
	if sessionBound {
		identity, ok := loginfamily.AccessIdentityFromContext(ctx)
		if !ok || identity.UserID.String() != userID ||
			(purpose == PhonePurposeEnrollment && identity.SID.String() != sessionID) {
			return "", ErrPhoneMFAInvalid
		}
		if err := loginfamily.EnsureWriterBarrierTx(ctx, tx); err != nil {
			return "", err
		}
	}
	var epoch string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch,'') FROM users
		WHERE id=$1 AND NOT disabled FOR NO KEY UPDATE`, userID).Scan(&epoch); err != nil {
		return "", phoneLookupErr(err)
	}
	if sessionBound {
		if err := credepoch.GuardFamilyTx(ctx, tx, userID, epoch); err != nil {
			if errors.Is(err, credepoch.ErrEpochMismatch) {
				return "", ErrPhoneMFAInvalid
			}
			return "", err
		}
	}
	return epoch, nil
}

type phoneMaterial struct {
	id, revision, digest string
	ciphertext, nonce    []byte
	version              int
}

func (p *PhoneOperations) challengeContactTx(ctx context.Context, tx *sql.Tx, r phoneSendRequest) (phoneMaterial, error) {
	var f phoneMaterial
	// Active consent must include the chosen route and current disclosure.
	err := tx.QueryRowContext(ctx, `SELECT f.factor_id, f.factor_revision, f.destination_digest,
			f.phone_ciphertext,f.phone_nonce,f.encryption_key_version
		FROM user_mfa_phone_factors f JOIN users u ON u.id=f.user_id
		WHERE f.user_id=$1 AND f.enabled AND f.consent_version=$2
		AND EXISTS (SELECT 1 FROM phone_mfa_consent_events c WHERE c.factor_id=f.factor_id
			AND c.user_id=f.user_id AND c.action='grant' AND c.route=$3 AND c.consent_version=$2
			AND c.retained_until IS NULL)
		AND (($4='login' AND NOT ('sms'=ANY(COALESCE(u.recovery_only_methods,'{}'))))
			OR ($4='mfa_upgrade')
			OR ($4='recovery_challenge' AND EXISTS (SELECT 1 FROM mfa_recovery_phone_proofs e
				WHERE e.user_id=f.user_id AND e.recovery_jti=$5 AND e.factor_id=f.factor_id
				AND e.factor_revision=f.factor_revision AND e.email_proved_at IS NOT NULL
				AND e.credential_epoch=$6 AND e.expires_at>clock_timestamp() AND e.consumed_at IS NULL))
			OR ($4='secondary_mfa' AND EXISTS (SELECT 1 FROM account_change_challenges c
				WHERE c.id::text=$5 AND c.user_id=f.user_id AND c.credential_epoch=$6
				AND c.consumed_at IS NULL AND c.expires_at>clock_timestamp()
				AND 'phone'=ANY(COALESCE(c.allowed_secondary_methods,'{}')))))`,
		r.userID, p.phone.ConsentVersion, r.route, r.purpose, r.jti, r.epoch).Scan(&f.id, &f.revision, &f.digest, &f.ciphertext, &f.nonce, &f.version)
	return f, phoneLookupErr(err)
}

func (p *PhoneOperations) reserveFirstSendTx(ctx context.Context, tx *sql.Tx, r phoneSendRequest, epoch string, d *phoneDispatch, canCancel bool) error {
	d.id = uuid.NewString()
	var f phoneMaterial
	var storedVersion any
	var err error
	if r.purpose == PhonePurposeEnrollment {
		f.revision = uuid.NewString()
		d.phone = r.candidate
		f.digest, err = phoneDestinationDigest([]byte(p.phone.DestinationHMACKey), d.phone)
		if err != nil {
			return err
		}
		f.ciphertext, f.nonce, f.version, err = p.keyring.sealPhone(r.userID, d.id, true, d.phone)
		storedVersion = f.version
	} else {
		f, err = p.challengeContactTx(ctx, tx, r)
		if err != nil {
			return err
		}
		d.phone, err = p.keyring.openPhone(r.userID, f.id, false, f.ciphertext, f.nonce, f.version)
		// The enrolled row is the single owner of its routable contact data.
		f.ciphertext, f.nonce = nil, nil
	}
	if err != nil {
		return err
	}
	d.digest = f.digest
	if err = p.authorizeSend(ctx, tx, *d, r.purpose, PhonePolicyReserve); err != nil {
		return err
	}
	if err = p.reserveDestinationTx(ctx, tx, f, d.id, r); err != nil {
		if canCancel && errors.Is(err, ErrPhoneMFAConflict) {
			return p.reserveCancellationTx(ctx, tx, d, f, r.jti)
		}
		return err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO phone_mfa_operations
		(operation_id,user_id,purpose,challenge_jti,factor_id,factor_revision,destination_digest,provider_generation,
			credential_epoch,auth_session_id,state,send_attempts,expires_at,phone_ciphertext,phone_nonce,encryption_key_version,
			consent_version,terms_url,privacy_url,dispatch_generation,dispatch_state)
		VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')::uuid,$6,$7,$8,$9,NULLIF($10,''),
			'issuing',1,clock_timestamp()+$18*interval '1 second',$11,$12,$13,$14,$15,$16,$17,'in_flight')
		RETURNING expires_at,LEAST(expires_at,clock_timestamp()+interval '10 seconds')`,
		d.id, r.userID, r.purpose, r.jti, f.id, f.revision, d.digest, p.generationID, epoch, r.sessionID, f.ciphertext, f.nonce, storedVersion,
		p.phone.ConsentVersion, p.phone.TermsURL, p.phone.PrivacyURL, d.nonce, int(phoneOperationTTL.Seconds())).Scan(&d.expires, &d.deadline)
	if err != nil {
		return err
	}
	if r.purpose == PhonePurposeEnrollment {
		return p.recordEnrollmentConsentTx(ctx, tx, d)
	}
	return nil
}

func (p *PhoneOperations) recordEnrollmentConsentTx(ctx context.Context, tx *sql.Tx, d *phoneDispatch) error {
	consentID := phoneConsentID(d.id, d.route)
	ciphertext, nonce, version, err := p.keyring.sealConsentPhone(consentID, d.phone)
	if err != nil {
		return err
	}
	source := phoneSourceFrom(ctx)
	_, err = tx.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events
		(consent_id,user_id,destination_digest,action,route,consent_version,terms_url,privacy_url,retained_until,retention_days,
			phone_ciphertext,phone_nonce,encryption_key_version,ip_address,client_application,client_version)
		VALUES ($1,$2,$3,'grant',$4,$5,$6,$7,$8::timestamptz+$9*interval '1 day',$9,
			$10,$11,$12,NULLIF($13,'')::inet,NULLIF($14,''),NULLIF($15,''))
		ON CONFLICT(consent_id) DO NOTHING`, consentID, d.userID, d.digest, d.route, p.phone.ConsentVersion,
		p.phone.TermsURL, p.phone.PrivacyURL, d.expires, p.phone.ConsentRetentionDays,
		ciphertext, nonce, version, source.address(), source.application, source.version)
	return err
}

func (p *PhoneOperations) reserveRetryTx(ctx context.Context, tx *sql.Tx, r phoneSendRequest, epoch string, d *phoneDispatch) error {
	var f phoneMaterial
	var state string
	var cooldownSeconds int
	var sends int
	err := tx.QueryRowContext(ctx, `SELECT o.operation_id,o.state,COALESCE(CEIL(EXTRACT(EPOCH FROM (
		CASE WHEN o.send_attempts >= $9 THEN o.expires_at ELSE o.next_send_at END - clock_timestamp())))::int,0),o.send_attempts,o.expires_at,
			COALESCE(o.factor_id::text,''),o.factor_revision,o.destination_digest,
			o.phone_ciphertext,o.phone_nonce,COALESCE(o.encryption_key_version,0),
			COALESCE((SELECT provider_verification_sid FROM phone_mfa_challenges WHERE operation_id=o.operation_id
				AND provider_verification_sid IS NOT NULL ORDER BY sent_at DESC LIMIT 1),'')
		FROM phone_mfa_operations o WHERE operation_id=$1 AND user_id=$2 AND purpose=$3
			AND provider_generation=$4 AND credential_epoch=$5 AND expires_at>clock_timestamp()
			AND COALESCE(auth_session_id,'')=$6 AND COALESCE(challenge_jti,'')=$7 AND consent_version=$8
		FOR UPDATE OF o`, r.operationID, r.userID, r.purpose, p.generationID, epoch, r.sessionID, r.jti, p.phone.ConsentVersion, phoneOperationMaxSends).
		Scan(&d.id, &state, &cooldownSeconds, &sends, &d.expires, &f.id, &f.revision, &d.digest, &f.ciphertext, &f.nonce, &f.version, &d.expectedSID)
	if err != nil {
		return phoneLookupErr(err)
	}
	if err = p.authorizeSend(ctx, tx, *d, r.purpose, PhonePolicyReserve); err != nil {
		return err
	}
	if state != "pending" || d.expectedSID == "" {
		return ErrPhoneMFAConflict
	}
	if cooldownSeconds > 0 || sends >= phoneOperationMaxSends {
		return phoneRetryDelay(max(1, cooldownSeconds))
	}
	if d.phone, err = p.openRetryPhoneTx(ctx, tx, r, d, f); err != nil {
		return err
	}
	// Remember the exact fence for the earlier delivery under the claim lock.
	// A skipped retry must neither extend it nor expose that code to reuse.
	err = tx.QueryRowContext(ctx, `WITH prior AS (
		SELECT service_namespace, destination_digest, safe_reuse_after
		FROM phone_mfa_destination_claims
		WHERE service_namespace=$2 AND destination_digest=$3 AND owner_operation_id=$4 AND owner_generation=$5
			AND safe_reuse_after>clock_timestamp() FOR UPDATE
	)
	UPDATE phone_mfa_destination_claims c SET
		safe_reuse_after=clock_timestamp()+$1*interval '1 second',updated_at=clock_timestamp()
	FROM prior WHERE c.service_namespace=prior.service_namespace AND c.destination_digest=prior.destination_digest
	RETURNING prior.safe_reuse_after`, int(phoneOperationFence.Seconds()), phoneServiceNamespace,
		d.digest, d.id, p.generationID).Scan(&d.priorReuse)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPhoneMFAConflict
	}
	if err != nil {
		return err
	}
	err = tx.QueryRowContext(ctx, `UPDATE phone_mfa_operations SET state='issuing',dispatch_generation=$2,
		dispatch_state='in_flight',send_attempts=send_attempts+1,updated_at=clock_timestamp()
		WHERE operation_id=$1 AND dispatch_state='completed'
		RETURNING LEAST(expires_at,clock_timestamp()+interval '10 seconds')`, d.id, d.nonce).Scan(&d.deadline)
	return phoneLookupErr(err)
}

// openRetryPhoneTx opens the destination for a retry. Enrollment records the
// consent the earlier send lacked; a challenge requires the factor unchanged.
func (p *PhoneOperations) openRetryPhoneTx(ctx context.Context, tx *sql.Tx, r phoneSendRequest, d *phoneDispatch, f phoneMaterial) (string, error) {
	if r.purpose != PhonePurposeEnrollment {
		current, err := p.challengeContactTx(ctx, tx, r)
		if err != nil {
			return "", err
		}
		if current.id != f.id || current.revision != f.revision {
			return "", ErrPhoneMFAInvalid
		}
		return p.keyring.openPhone(r.userID, f.id, false, current.ciphertext, current.nonce, current.version)
	}
	number, err := p.keyring.openPhone(r.userID, d.id, true, f.ciphertext, f.nonce, f.version)
	if err != nil {
		return "", err
	}
	// The consent record stores the number, so open it first.
	d.phone = number
	var consented bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM phone_mfa_consent_events WHERE consent_id=$1 AND user_id=$2
		AND action='grant' AND route=$3 AND consent_version=$4)`, phoneConsentID(d.id, r.route), r.userID, r.route, p.phone.ConsentVersion).Scan(&consented)
	if err != nil {
		return "", err
	}
	if !consented {
		if r.consent != p.phone.ConsentVersion {
			return "", ErrPhoneMFAInvalid
		}
		if err = p.recordEnrollmentConsentTx(ctx, tx, d); err != nil {
			return "", err
		}
	}
	return number, nil
}

func (p *PhoneOperations) recordSend(ctx context.Context, d phoneDispatch, channel phoneverify.Channel, v phoneverify.Verification, sendErr error) (PhoneOperation, error) {
	tx, err := p.beginTx(ctx)
	if err != nil {
		return PhoneOperation{}, err
	}
	defer rollbackPhone(tx)
	if err = p.generationActiveTx(ctx, tx); err != nil {
		return PhoneOperation{}, err
	}
	if sendErr != nil || v.Status != phoneverify.StatusPending || v.SID == "" || v.Channel != channel || (d.expectedSID != "" && v.SID != d.expectedSID) {
		// Only a phoneverify.Rejection proves that nothing was sent, and it never
		// reaches here. Any other failure can leave a surviving code.
		_, err = tx.ExecContext(ctx, `UPDATE phone_mfa_operations SET state='send_unknown',dispatch_state='unknown',
			quarantine_until=clock_timestamp()+$3*interval '1 second',updated_at=clock_timestamp()
			WHERE operation_id=$1 AND dispatch_generation=$2 AND state='issuing' AND dispatch_state='in_flight'`, d.id, d.nonce, int(phoneOperationFence.Seconds()))
		if err != nil {
			return PhoneOperation{}, err
		}
		if err = tx.Commit(); err != nil {
			return PhoneOperation{}, err
		}
		if errors.Is(sendErr, phoneverify.ErrRateLimited) {
			return PhoneOperation{}, phoneRetryDelay(phoneOperationFence.Seconds())
		}
		return PhoneOperation{}, ErrPhoneMFAUncertain
	}
	var (
		retry time.Time
		sends int
	)
	err = tx.QueryRowContext(ctx, `UPDATE phone_mfa_operations SET state='pending',dispatch_state='completed',
		next_send_at=clock_timestamp()+$4*interval '1 second',updated_at=clock_timestamp()
		WHERE operation_id=$1 AND dispatch_generation=$2 AND provider_generation=$3 AND state='issuing'
			AND dispatch_state='in_flight' AND expires_at>clock_timestamp()
		RETURNING next_send_at, send_attempts`, d.id, d.nonce, p.generationID, int(phoneOperationCooldown.Seconds())).Scan(&retry, &sends)
	if err != nil {
		return PhoneOperation{}, phoneLookupErr(err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO phone_mfa_challenges(operation_id,provider_generation,provider_verification_sid,route,sent_at)
		VALUES($1,$2,$3,$4,clock_timestamp()) ON CONFLICT(operation_id,route) DO UPDATE SET
			provider_verification_sid=EXCLUDED.provider_verification_sid,provider_state='pending',
			sent_at=EXCLUDED.sent_at,updated_at=clock_timestamp()`, d.id, p.generationID, v.SID, d.route)
	if err != nil {
		return PhoneOperation{}, fmt.Errorf("pin phone verification: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return PhoneOperation{}, err
	}
	return PhoneOperation{
		ID:              d.id,
		ExpiresAt:       d.expires,
		RetryAfter:      retry,
		MaskedPhone:     phoneMaskE164(d.phone),
		Route:           d.route,
		ResendExhausted: sends >= phoneOperationMaxSends || !retry.Before(d.expires),
	}, nil
}

// releaseSend reconciles a send that delivered nothing: one that never started
// (rejection is nil) or one the provider definitely refused. Keep the attempt
// budget charged, but restore any prior verification and its original reuse
// deadline. A canceled first attempt releases the signed challenge for a fresh
// request. A refused retry stays counted and starts the normal cooldown.
func (p *PhoneOperations) releaseSend(ctx context.Context, d phoneDispatch, rejection *phoneverify.Rejection) error {
	unrecorded := func(error) error {
		slog.Default().Error("Phone dispatch cancellation not committed",
			"failure_class", "phone_dispatch_cancel_commit")
		return ErrPhoneMFAUncertain
	}
	tx, err := p.beginTx(ctx)
	if err != nil {
		return unrecorded(err)
	}
	defer rollbackPhone(tx)
	// Take the user row before the operation and its consent record, like
	// withdrawal, so an account erasure cannot deadlock with this release. An
	// account that is already gone has no row to lock.
	if _, err = tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id=$1 FOR KEY SHARE`, d.userID); err != nil {
		return unrecorded(err)
	}
	retry := d.priorReuse != nil
	result, err := tx.ExecContext(ctx, `UPDATE phone_mfa_operations SET
		state=CASE WHEN $4 THEN 'pending' ELSE 'canceled' END,
		dispatch_state='completed',
		send_attempts=CASE WHEN $5 THEN send_attempts ELSE send_attempts-1 END,
		next_send_at=CASE WHEN $4 AND $5 THEN clock_timestamp()+$6*interval '1 second' ELSE next_send_at END,
		challenge_jti=CASE WHEN $4 THEN challenge_jti END,
		phone_ciphertext=CASE WHEN $4 THEN phone_ciphertext END,
		phone_nonce=CASE WHEN $4 THEN phone_nonce END,
		encryption_key_version=CASE WHEN $4 THEN encryption_key_version END,
		updated_at=clock_timestamp()
		WHERE operation_id=$1 AND dispatch_generation=$2 AND provider_generation=$3
			AND state='issuing' AND dispatch_state='in_flight'`, d.id, d.nonce, p.generationID, retry,
		rejection != nil, int(phoneOperationCooldown.Seconds()))
	if err != nil {
		return unrecorded(err)
	}
	matched, err := result.RowsAffected()
	if err != nil {
		return unrecorded(err)
	}
	// Cleanup can remove an expired operation while its worker is asleep.
	// An unmatched live operation or a transferred claim must remain untouched.
	_, err = tx.ExecContext(ctx, `UPDATE phone_mfa_destination_claims SET
		safe_reuse_after=COALESCE($5::timestamptz,clock_timestamp()),updated_at=clock_timestamp()
		WHERE service_namespace=$1 AND destination_digest=$2 AND owner_operation_id=$3 AND owner_generation=$4
			AND ($6 OR NOT EXISTS (SELECT 1 FROM phone_mfa_operations WHERE operation_id=$3))`,
		phoneServiceNamespace, d.digest, d.id, p.generationID, d.priorReuse, matched == 1)
	if err != nil {
		return unrecorded(err)
	}
	if !retry {
		// Nothing was sent, and the number can be a typo that belongs to
		// someone else, so its consent record must not outlive the attempt.
		if _, err = tx.ExecContext(ctx, `DELETE FROM phone_mfa_consent_events
			WHERE consent_id=$1 AND action='grant' AND factor_id IS NULL`, phoneConsentID(d.id, d.route)); err != nil {
			return unrecorded(err)
		}
	}
	if err = tx.Commit(); err != nil {
		return unrecorded(err)
	}
	if rejection == nil {
		return ErrPhoneMFAUnavailable
	}
	if matched != 1 {
		// The operation was revoked or removed during the send. Its fence can
		// remain, so do not report that the number is free.
		return ErrPhoneMFAUncertain
	}
	if rejection.Reason == phoneverify.ReasonCredentials {
		return ErrPhoneMFAUnavailable
	}
	return rejection
}

// phoneGateError maps a dispatch gate read to ErrPhoneMFAUnavailable. A closed
// gate (sql.ErrNoRows) is policy and stays quiet; anything else is logged.
func phoneGateError(err error, failureClass string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPhoneMFAUnavailable
	}
	slog.Default().Error("Phone dispatch gate read failed", "failure_class", failureClass)
	return fmt.Errorf("%w: %w", ErrPhoneMFAUnavailable, err)
}
