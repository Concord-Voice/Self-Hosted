package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/lib/pq"
)

// replaceExpiredApprovalTx is called with the destination locked after a claim
// conflict. A provider approval is terminal, even if the local sign-in or
// app rotation (or account change) it was for never happened. Retire that expired operation and transfer its reservation in the
// same transaction as the fresh send. Never resume the old proof.
func (p *PhoneOperations) replaceExpiredApprovalTx(ctx context.Context, tx *sql.Tx, f phoneMaterial, operationID string, r phoneSendRequest) error {
	res, err := tx.ExecContext(ctx, `
		WITH prior AS (
			SELECT o.operation_id
			FROM phone_mfa_destination_claims d
			JOIN phone_mfa_operations o ON o.operation_id=d.owner_operation_id
				AND o.destination_digest=d.destination_digest AND o.provider_generation=d.owner_generation
			WHERE d.service_namespace=$1 AND d.destination_digest=$2 AND d.owner_generation=$3
				AND o.user_id=$4 AND o.factor_id=$5 AND o.factor_revision=$6
				AND o.purpose IN ('login','mfa_upgrade','secondary_mfa') AND o.challenge_jti<>$7 AND o.credential_epoch=$8
				AND o.expires_at<=clock_timestamp() AND o.state='approved' AND o.consumed_at IS NULL
				AND o.dispatch_state='completed' AND o.quarantine_until IS NULL
				AND EXISTS (
					SELECT 1 FROM phone_mfa_challenges c WHERE c.operation_id=o.operation_id
					HAVING COUNT(DISTINCT c.provider_verification_sid)=1
						AND COUNT(c.provider_verification_sid)=COUNT(*)
						AND bool_and(c.provider_generation=o.provider_generation AND c.provider_state='approved')
				)
			FOR UPDATE OF o SKIP LOCKED
		), retired AS (
			UPDATE phone_mfa_operations o SET state='expired',updated_at=clock_timestamp()
			FROM prior WHERE o.operation_id=prior.operation_id
			RETURNING o.operation_id
		)
		UPDATE phone_mfa_destination_claims d
		SET owner_operation_id=$9,claimed_at=clock_timestamp(),updated_at=clock_timestamp(),
			safe_reuse_after=clock_timestamp()+$10*interval '1 second'
		FROM retired WHERE d.service_namespace=$1 AND d.destination_digest=$2
			AND d.owner_generation=$3 AND d.owner_operation_id=retired.operation_id`,
		phoneServiceNamespace, f.digest, p.generationID, r.userID, f.id, f.revision,
		r.jti, r.epoch, operationID, int(phoneOperationFence.Seconds()))
	if err != nil {
		return fmt.Errorf("replace expired approved phone operation: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrPhoneMFAConflict
	}
	return nil
}

// reserveCancellationTx runs only for a new signed challenge, after resolving
// the current factor and consent. The failed claim upsert still holds the
// destination lock. Skip a busy operation instead of waiting in reverse order.
func (p *PhoneOperations) reserveCancellationTx(ctx context.Context, tx *sql.Tx, d *phoneDispatch, f phoneMaterial, jti string) error {
	var routes []string
	var sid string
	err := tx.QueryRowContext(ctx, `
        SELECT o.operation_id, c.sid, c.routes
        FROM phone_mfa_destination_claims d
        JOIN phone_mfa_operations o ON o.operation_id=d.owner_operation_id
          AND o.destination_digest=d.destination_digest AND o.provider_generation=d.owner_generation
        JOIN LATERAL (
            SELECT MIN(provider_verification_sid) AS sid, array_agg(route ORDER BY route) AS routes
            FROM phone_mfa_challenges WHERE operation_id=o.operation_id
            HAVING COUNT(DISTINCT provider_verification_sid)=1 AND COUNT(provider_verification_sid)=COUNT(*)
                AND bool_and(provider_generation=o.provider_generation AND provider_state='pending')
        ) c ON true
        WHERE d.service_namespace=$1 AND d.destination_digest=$2 AND d.owner_generation=$3
          AND d.safe_reuse_after>clock_timestamp()+interval '10 seconds'
          AND o.user_id=$4 AND o.factor_id=$5 AND o.factor_revision=$6
          AND o.purpose IN ('login','recovery_challenge','mfa_upgrade','secondary_mfa') AND o.challenge_jti<>$7
          AND o.expires_at<=clock_timestamp() AND o.state='pending' AND o.dispatch_state='completed'
        FOR UPDATE OF o SKIP LOCKED`,
		phoneServiceNamespace, f.digest, p.generationID, d.userID, f.id, f.revision, jti).
		Scan(&d.id, &sid, pq.Array(&routes))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPhoneMFAConflict
	}
	if err != nil {
		return fmt.Errorf("lock expired phone challenge: %w", err)
	}
	channels, err := p.dispatchedChannels(routes)
	if err != nil {
		return err
	}
	d.cancel = &phoneverify.CancelRequest{VerificationSID: sid, To: d.phone, AllowedChannels: channels}
	return tx.QueryRowContext(ctx, `UPDATE phone_mfa_operations SET dispatch_generation=$2,
        dispatch_state='in_flight',updated_at=clock_timestamp() WHERE operation_id=$1
        RETURNING clock_timestamp()+interval '10 seconds'`, d.id, d.nonce).Scan(&d.deadline)
}

func (p *PhoneOperations) cancelExpiredChallenge(ctx context.Context, canceler phoneverify.Canceler, d phoneDispatch) error {
	netCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), d.deadline)
	err := canceler.Cancel(netCtx, *d.cancel)
	cancel()
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	status := phoneverify.StatusCanceled
	switch err {
	case phoneverify.ErrVerificationGone:
		status = phoneverify.StatusDeleted
	case nil:
		// The adapter verified a matching canceled response.
	default:
		_, err = p.markUncertainCheck(recordCtx, d.id, d.nonce, err)
		return err
	}
	return p.recordTerminalVerification(recordCtx, d.id, d.nonce, d.cancel.VerificationSID, status)
}

// A confirmed terminal result ends only the pinned verification. Expiry of
// the local ceremony alone never releases the destination. A stale result or
// a partial storage failure leaves the entire reservation intact.
func (p *PhoneOperations) recordTerminalVerification(ctx context.Context, id, dispatchID, sid string, status phoneverify.Status) error {
	tx, err := p.beginTx(ctx)
	if err != nil {
		return err
	}
	defer rollbackPhone(tx)
	if err = p.generationActiveTx(ctx, tx); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE phone_mfa_operations SET state='expired',dispatch_state='completed',
        updated_at=clock_timestamp() WHERE operation_id=$1 AND dispatch_generation=$2
        AND state='pending' AND dispatch_state='in_flight' AND provider_generation=$3`, id, dispatchID, p.generationID)
	if err := requirePhoneTransition(res, err); err != nil {
		return fmt.Errorf("expire phone operation: %w", err)
	}
	res, err = tx.ExecContext(ctx, `UPDATE phone_mfa_challenges SET provider_state=$4,updated_at=clock_timestamp()
        WHERE operation_id=$1 AND provider_generation=$2 AND provider_verification_sid=$3
          AND provider_state='pending'`, id, p.generationID, sid, status)
	if err := requirePhoneTransition(res, err); err != nil {
		return fmt.Errorf("finish phone verification: %w", err)
	}
	res, err = tx.ExecContext(ctx, `UPDATE phone_mfa_destination_claims d
        SET safe_reuse_after=clock_timestamp(),updated_at=clock_timestamp()
        FROM phone_mfa_operations o
        WHERE o.operation_id=$1 AND o.provider_generation=$2 AND d.service_namespace=$3
          AND d.owner_operation_id=o.operation_id AND d.owner_generation=o.provider_generation
          AND d.destination_digest=o.destination_digest`, id, p.generationID, phoneServiceNamespace)
	if err := requirePhoneTransition(res, err); err != nil {
		return fmt.Errorf("release terminal phone destination: %w", err)
	}
	return tx.Commit()
}

func requirePhoneTransition(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrPhoneMFAInvalid
	}
	return nil
}
