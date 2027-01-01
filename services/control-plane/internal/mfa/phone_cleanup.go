package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

// PhoneMFACleanupBatch is deliberately small: cleanup is a periodic backstop,
// not a reason to hold a long transaction during a login or enrollment surge.
const PhoneMFACleanupBatch = 100

// PhoneMFACleanupResult records committed rows removed from the bounded pass.
// Destination claims are intentionally separate because their safe-reuse
// deadline can outlive both an operation and its account.
type PhoneMFACleanupResult struct {
	Operations        int64
	CandidateReceipts int64
	DestinationFences int64
	RecoveryProofs    int64
	ConsentReceipts   int64
}

// Total is the number of rows committed by this cleanup pass.
func (r PhoneMFACleanupResult) Total() int64 {
	return r.Operations + r.CandidateReceipts + r.DestinationFences + r.RecoveryProofs + r.ConsentReceipts
}

// CleanupExpiredPhoneMFA removes expired phone-MFA artifacts in bounded,
// independently committed batches. Each predicate uses PostgreSQL's clock so a
// host clock cannot make a live proof, consent receipt, or destination fence
// disappear early. It never deletes an enabled factor or its active consent.
func CleanupExpiredPhoneMFA(ctx context.Context, db *sql.DB, limit int) (PhoneMFACleanupResult, error) {
	if db == nil {
		return PhoneMFACleanupResult{}, fmt.Errorf("cleanup phone MFA artifacts: database is nil")
	}
	if limit < 1 {
		limit = PhoneMFACleanupBatch
	}

	// Consent records run first, because they hold numbers with a stated deadline
	// and the stages share one time budget. Every stage runs even if another fails.
	var result PhoneMFACleanupResult
	var operationsErr, proofsErr, consentsErr, fencesErr error
	result.ConsentReceipts, consentsErr = drainPhoneBatches(limit, func() (int64, error) {
		return deleteExpiredPhoneConsentReceipts(ctx, db, limit)
	})
	result.Operations, operationsErr = drainPhoneBatches(limit, func() (int64, error) {
		operations, receipts, err := cleanupExpiredPhoneOperations(ctx, db, limit)
		result.CandidateReceipts += receipts
		return operations, err
	})
	result.RecoveryProofs, proofsErr = drainPhoneBatches(limit, func() (int64, error) {
		return cleanupExpiredPhoneRecoveryProofs(ctx, db, limit)
	})
	result.DestinationFences, fencesErr = drainPhoneBatches(limit, func() (int64, error) {
		return cleanupExpiredPhoneDestinationFences(ctx, db, limit)
	})
	return result, errors.Join(operationsErr, proofsErr, consentsErr, fencesErr)
}

func cleanupExpiredPhoneOperations(ctx context.Context, db *sql.DB, limit int) (operations, candidateReceipts int64, err error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, 0, fmt.Errorf("begin expired phone operation cleanup: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && rollbackErr != sql.ErrTxDone {
			err = errors.Join(err, fmt.Errorf("rollback expired phone operation cleanup: %w", rollbackErr))
		}
	}()

	rows, err := tx.QueryContext(ctx, `
		SELECT operation_id::text, purpose
		FROM phone_mfa_operations o
		JOIN users u ON u.id = o.user_id
		WHERE expires_at <= clock_timestamp()
		  -- Retain the evidence for cancellation or a confirmed login
		  -- or rotation or secondary-factor approval only until its claim ends. This never extends authorization.
		  AND NOT (o.factor_id IS NOT NULL
		    AND ((o.purpose IN ('login','recovery_challenge','mfa_upgrade','secondary_mfa') AND o.state='pending'
		          AND o.dispatch_state IN ('completed','in_flight'))
		      OR (o.purpose IN ('login','mfa_upgrade','secondary_mfa') AND o.state='approved' AND o.dispatch_state='completed'))
		    AND EXISTS (SELECT 1 FROM phone_mfa_destination_claims d
		      WHERE d.service_namespace=$2 AND d.destination_digest=o.destination_digest
		        AND d.owner_operation_id=o.operation_id AND d.owner_generation=o.provider_generation
		        AND d.safe_reuse_after>clock_timestamp()))
		ORDER BY expires_at, operation_id
		LIMIT $1
		-- Skip an account that is being erased: its cascade takes these rows in
		-- the other order, and it deletes them anyway.
		FOR KEY SHARE OF u SKIP LOCKED
		FOR UPDATE OF o SKIP LOCKED`, limit, phoneServiceNamespace)
	if err != nil {
		return 0, 0, fmt.Errorf("select expired phone operations: %w", err)
	}
	type expiredOperation struct {
		id      string
		purpose PhoneOperationPurpose
	}
	var expired []expiredOperation
	for rows.Next() {
		var operation expiredOperation
		if err = rows.Scan(&operation.id, &operation.purpose); err != nil {
			_ = rows.Close()
			return 0, 0, fmt.Errorf("scan expired phone operation: %w", err)
		}
		expired = append(expired, operation)
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return 0, 0, fmt.Errorf("iterate expired phone operations: %w", err)
	}
	if err = rows.Close(); err != nil {
		return 0, 0, fmt.Errorf("close expired phone operations: %w", err)
	}

	for _, operation := range expired {
		if operation.purpose == PhonePurposeEnrollment {
			// A pending enrollment receipt is keyed to its operation and route.
			// It keeps the consent record, sealed number included, and its retention policy,
			// but an expired ceremony must no longer retain the account linkage.
			result, updateErr := tx.ExecContext(ctx, `UPDATE phone_mfa_consent_events
				SET user_id = NULL, factor_id = NULL
				WHERE consent_id IN ($1::uuid, $2::uuid)
				  AND action = 'grant' AND factor_id IS NULL AND retained_until IS NOT NULL`,
				phoneConsentID(operation.id, config.PhoneMFARouteText),
				phoneConsentID(operation.id, config.PhoneMFARouteWhatsApp))
			if updateErr != nil {
				return 0, 0, fmt.Errorf("unlink expired phone enrollment receipt: %w", updateErr)
			}
			n, countErr := result.RowsAffected()
			if countErr != nil {
				return 0, 0, fmt.Errorf("count unlinked expired phone enrollment receipt: %w", countErr)
			}
			candidateReceipts += n
		}
		result, deleteErr := tx.ExecContext(ctx, `DELETE FROM phone_mfa_operations WHERE operation_id = $1::uuid`, operation.id)
		if deleteErr != nil {
			return 0, 0, fmt.Errorf("delete expired phone operation: %w", deleteErr)
		}
		n, countErr := result.RowsAffected()
		if countErr != nil {
			return 0, 0, fmt.Errorf("count expired phone operation: %w", countErr)
		}
		if n != 1 {
			return 0, 0, fmt.Errorf("delete expired phone operation: expected one row, got %d", n)
		}
		operations += n
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("commit expired phone operation cleanup: %w", err)
	}
	return operations, candidateReceipts, nil
}

func cleanupExpiredPhoneRecoveryProofs(ctx context.Context, db *sql.DB, limit int) (int64, error) {
	res, err := db.ExecContext(ctx, `
		WITH expired AS (
			SELECT recovery_jti
			FROM mfa_recovery_phone_proofs
			WHERE expires_at <= clock_timestamp()
			ORDER BY expires_at, recovery_jti
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		DELETE FROM mfa_recovery_phone_proofs AS proof
		USING expired
		WHERE proof.recovery_jti = expired.recovery_jti`, limit)
	if err != nil {
		return 0, fmt.Errorf("delete expired phone recovery proofs: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired phone recovery proofs: %w", err)
	}
	return n, nil
}

// overduePhoneSQL gives every phone record the deadline that its own cleanup
// stage uses. A sign-in that a claim still protects ends with that claim.
const overduePhoneSQL = `
	SELECT count(*), COALESCE(extract(epoch FROM clock_timestamp() - min(ends_at)), 0) FROM (
		SELECT GREATEST(o.expires_at, d.safe_reuse_after) AS ends_at
		FROM phone_mfa_operations o
		LEFT JOIN phone_mfa_destination_claims d ON o.factor_id IS NOT NULL
			AND d.service_namespace = $1 AND d.destination_digest = o.destination_digest
			AND d.owner_operation_id = o.operation_id AND d.owner_generation = o.provider_generation
			AND ((o.purpose IN ('login','recovery_challenge','mfa_upgrade','secondary_mfa') AND o.state = 'pending'
					AND o.dispatch_state IN ('completed','in_flight'))
				OR (o.purpose IN ('login','mfa_upgrade','secondary_mfa') AND o.state = 'approved' AND o.dispatch_state = 'completed'))
		UNION ALL SELECT expires_at FROM mfa_recovery_phone_proofs
		UNION ALL SELECT safe_reuse_after FROM phone_mfa_destination_claims
		UNION ALL SELECT e.retained_until FROM phone_mfa_consent_events e
		WHERE NOT EXISTS (SELECT 1 FROM user_mfa_phone_factors f WHERE f.factor_id = e.factor_id AND f.enabled)
	) records WHERE ends_at <= clock_timestamp()`

// OverduePhoneMFA counts phone records that are stored past their own deadline,
// and how late the oldest is.
func OverduePhoneMFA(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, overduePhoneSQL, phoneServiceNamespace).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("count overdue phone records: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}

// drainPhoneBatches repeats full batches until none is left or the pass runs out
// of time. One batch an hour would let a surge outlive its stated deadline.
func drainPhoneBatches(limit int, batch func() (int64, error)) (total int64, err error) {
	for {
		n, err := batch()
		total += n
		if err != nil || n < int64(limit) {
			return total, err
		}
	}
}

func deleteExpiredPhoneConsentReceipts(ctx context.Context, db *sql.DB, limit int) (int64, error) {
	res, err := db.ExecContext(ctx, `
		WITH expired AS (
			SELECT event.consent_id
			FROM phone_mfa_consent_events AS event
			WHERE event.retained_until IS NOT NULL
			  AND event.retained_until <= clock_timestamp()
			  AND NOT EXISTS (
				SELECT 1
				FROM user_mfa_phone_factors AS factor
				WHERE factor.factor_id = event.factor_id AND factor.enabled
			  )
			ORDER BY event.retained_until, event.consent_id
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		DELETE FROM phone_mfa_consent_events AS event
		USING expired
		WHERE event.consent_id = expired.consent_id`, limit)
	if err != nil {
		return 0, fmt.Errorf("delete expired phone consent receipts: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired phone consent receipts: %w", err)
	}
	return n, nil
}

func cleanupExpiredPhoneDestinationFences(ctx context.Context, db *sql.DB, limit int) (int64, error) {
	res, err := db.ExecContext(ctx, `
		WITH expired AS (
			SELECT service_namespace, destination_digest
			FROM phone_mfa_destination_claims
			WHERE safe_reuse_after <= clock_timestamp()
			ORDER BY safe_reuse_after, service_namespace, destination_digest
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		DELETE FROM phone_mfa_destination_claims AS claim
		USING expired
		WHERE claim.service_namespace = expired.service_namespace
		  AND claim.destination_digest = expired.destination_digest`, limit)
	if err != nil {
		return 0, fmt.Errorf("delete expired phone destination fences: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired phone destination fences: %w", err)
	}
	return n, nil
}
