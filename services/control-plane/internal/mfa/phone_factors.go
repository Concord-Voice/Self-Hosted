package mfa

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/lib/pq"
)

// approvedEnrollmentTx recovers the revision after a provider approval survived
// a failed activation. The caller holds the owner lock and has rechecked email.
// CompleteEnrollmentTx locks and consumes the approval in this same transaction.
func (p *PhoneOperations) approvedEnrollmentTx(ctx context.Context, tx *sql.Tx, r PhoneEnrollmentCheck) (PhoneProof, error) {
	var revision string
	err := tx.QueryRowContext(ctx, `SELECT factor_revision FROM phone_mfa_operations
		WHERE operation_id=$1 AND user_id=$2 AND auth_session_id=$3 AND credential_epoch=$4
			AND purpose='enrollment' AND state='approved' AND dispatch_state='completed'
			AND provider_generation=$5 AND consent_version=$6 AND expires_at>clock_timestamp()`,
		r.OperationID, r.UserID, r.SessionID, r.CredentialEpoch, p.generationID, p.phone.ConsentVersion).Scan(&revision)
	if err != nil {
		return PhoneProof{}, phoneLookupErr(err)
	}
	return PhoneProof{
		OperationID: r.OperationID, UserID: r.UserID, CredentialEpoch: r.CredentialEpoch,
		Purpose: PhonePurposeEnrollment, FactorID: r.OperationID, FactorRevision: revision,
	}, nil
}

// CompleteEnrollmentTx runs on the settings transaction after its users lock
// and email-proof check. The old contact remains usable until this commits.
func (p *PhoneOperations) CompleteEnrollmentTx(ctx context.Context, tx *sql.Tx, proof PhoneProof, sessionID string) error {
	if tx == nil || proof.Purpose != PhonePurposeEnrollment || proof.OperationID == "" || proof.UserID == "" || sessionID == "" {
		return ErrPhoneMFAInvalid
	}
	if err := p.generationActiveTx(ctx, tx); err != nil {
		return err
	}
	var f phoneMaterial
	var route config.PhoneMFARoute
	err := tx.QueryRowContext(ctx, `SELECT o.phone_ciphertext,o.phone_nonce,o.encryption_key_version,o.destination_digest,
		o.factor_revision,c.route FROM phone_mfa_operations o
		JOIN users u ON u.id=o.user_id
		JOIN phone_mfa_challenges c ON c.operation_id=o.operation_id AND c.provider_state='approved'
		WHERE o.operation_id=$1 AND o.user_id=$2 AND o.factor_revision=$3 AND o.purpose='enrollment'
			AND o.consent_version=$4 AND o.provider_generation=$5 AND o.state='approved' AND o.dispatch_state='completed'
			AND o.credential_epoch=$6 AND o.credential_epoch=COALESCE(u.credential_epoch,'') AND o.expires_at>clock_timestamp()
			AND o.auth_session_id=$7 AND c.provider_generation=o.provider_generation
			AND EXISTS (SELECT 1 FROM login_family_sids s
				JOIN login_families lf ON lf.family_id=s.family_id AND lf.user_id=s.user_id
				WHERE s.sid::text=COALESCE(o.auth_session_id,'') AND s.user_id=o.user_id
					AND s.access_expires_at>clock_timestamp() AND lf.terminal_at IS NULL
					AND lf.credential_epoch=o.credential_epoch)
		ORDER BY c.sent_at DESC LIMIT 1 FOR UPDATE OF o`, proof.OperationID, proof.UserID, proof.FactorRevision,
		p.phone.ConsentVersion, p.generationID, proof.CredentialEpoch, sessionID).Scan(&f.ciphertext, &f.nonce, &f.version, &f.digest, &f.revision, &route)
	if err != nil {
		return phoneLookupErr(err)
	}
	// A saved provider approval can outlive enrollment eligibility. Recheck
	// the approved contact before changing the existing factor.
	if err := p.authorizeProofTx(ctx, tx, proof, PhonePolicyActivate, PhonePolicyUse); err != nil {
		return err
	}
	inline, err := stepup.InlineMFAMethods(ctx, tx, proof.UserID)
	if err != nil {
		return err
	}
	// The users.mfa_methods mirror cannot establish an alternative here: it can
	// deliberately lag Redis email state and raw legacy SMS never verifies a
	// sign-in proof. The inline tables are the only factor source protected by
	// this users-row transaction.
	if len(inline) == 0 {
		return ErrPhoneMFAInvalid
	}
	number, err := p.keyring.openPhone(proof.UserID, proof.OperationID, true, f.ciphertext, f.nonce, f.version)
	if err != nil {
		return err
	}
	f.id = proof.OperationID
	f.ciphertext, f.nonce, f.version, err = p.keyring.sealPhone(proof.UserID, f.id, false, number)
	if err != nil {
		return err
	}
	if err = p.retireFactorsTx(ctx, tx, proof.UserID, proof.OperationID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO user_mfa_phone_factors
		(factor_id,user_id,phone_ciphertext,phone_nonce,encryption_key_version,destination_digest,
			factor_revision,enabled,consent_version,consented_at,selected_route,enabled_at)
		SELECT $1,$2,$3,$4,$5,$6,$7,TRUE,consent_version,captured_at,$8,clock_timestamp()
		FROM phone_mfa_consent_events WHERE consent_id=$9 AND user_id=$2 AND action='grant' AND route=$8
			AND consent_version=$10 AND destination_digest=$6`, f.id, proof.UserID, f.ciphertext, f.nonce, f.version,
		f.digest, f.revision, route, phoneConsentID(f.id, route), p.phone.ConsentVersion)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE phone_mfa_consent_events SET factor_id=$1,retained_until=NULL
		WHERE user_id=$2 AND consent_id IN ($3,$4) AND consent_version=$5 AND action='grant'
			AND destination_digest=$6`, f.id, proof.UserID, phoneConsentID(f.id, config.PhoneMFARouteText),
		phoneConsentID(f.id, config.PhoneMFARouteWhatsApp), p.phone.ConsentVersion, f.digest)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n < 1 {
		return ErrPhoneMFAInvalid
	}
	_, err = tx.ExecContext(ctx, `UPDATE phone_mfa_operations SET state='consumed',consumed_at=clock_timestamp(),
		factor_id=$1,phone_ciphertext=NULL,phone_nonce=NULL,encryption_key_version=NULL,updated_at=clock_timestamp()
		WHERE operation_id=$1 AND state='approved'`, f.id)
	if err != nil {
		return err
	}
	return p.releaseConsumedDestinationTx(ctx, tx, f.id, f.digest)
}

// WithdrawTx is available even when the provider is disabled. The caller owns
// the account lock and step-up. No provider call is necessary to withdraw.
func (p *PhoneOperations) WithdrawTx(ctx context.Context, tx *sql.Tx, userID string) error {
	if tx == nil || userID == "" {
		return ErrPhoneMFAInvalid
	}
	return p.retireFactorsTx(ctx, tx, userID, "")
}

func (p *PhoneOperations) retireFactorsTx(ctx context.Context, tx *sql.Tx, userID, keepOperation string) error {
	// Revoke unfinished ceremonies, erase even expired candidate contact
	// material, and leave every outstanding destination quarantine intact.
	rows, err := tx.QueryContext(ctx, `UPDATE phone_mfa_operations SET
		state=CASE WHEN state='consumed' THEN state ELSE 'revoked' END,
		phone_ciphertext=NULL,phone_nonce=NULL,encryption_key_version=NULL,updated_at=clock_timestamp()
		WHERE user_id=$1 AND ($2='' OR operation_id::text<>$2)
		AND (phone_ciphertext IS NOT NULL OR state IN ('issuing','pending','approved','send_unknown'))
		RETURNING operation_id::text`, userID, keepOperation)
	if err != nil {
		return err
	}
	operationIDs := make([]string, 0)
	for rows.Next() {
		var operationID string
		if err := rows.Scan(&operationID); err != nil {
			if closeErr := rows.Close(); closeErr != nil {
				return errors.Join(err, closeErr)
			}
			return err
		}
		operationIDs = append(operationIDs, operationID)
	}
	if err := rows.Err(); err != nil {
		if closeErr := rows.Close(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(operationIDs) > 0 {
		consentIDs := make([]string, 0, len(operationIDs)*2)
		for _, operationID := range operationIDs {
			consentIDs = append(consentIDs,
				phoneConsentID(operationID, config.PhoneMFARouteText),
				phoneConsentID(operationID, config.PhoneMFARouteWhatsApp),
			)
		}
		// An unfinished enrollment has already captured a disclosure grant but
		// has no factor foreign key. Once its operation is terminated, retain
		// only the unlinked consent record for its originally captured duration.
		if _, err := tx.ExecContext(ctx, `UPDATE phone_mfa_consent_events SET
			user_id=NULL,retained_until=LEAST(retained_until,clock_timestamp()+retention_days*interval '1 day')
			WHERE user_id=$1 AND action='grant' AND factor_id IS NULL
				AND consent_id=ANY($2::uuid[])`, userID, pq.Array(consentIDs)); err != nil {
			return err
		}
	}
	var id, rev string
	err = tx.QueryRowContext(ctx, `SELECT factor_id,factor_revision FROM user_mfa_phone_factors
		WHERE user_id=$1 FOR UPDATE`, userID).Scan(&id, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// Each previously authorized route gets its own withdrawal record. It names
	// the grant, which alone holds the sealed number. The grant's deadline is set
	// after this one, so the number outlives the link.
	source := phoneSourceFrom(ctx)
	_, err = tx.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events
		(destination_digest,action,route,consent_version,terms_url,privacy_url,retained_until,retention_days,
			grant_consent_id,ip_address,client_application,client_version)
		SELECT destination_digest,'withdraw',route,consent_version,terms_url,privacy_url,
			clock_timestamp()+retention_days*interval '1 day',retention_days,
			consent_id,NULLIF($3,'')::inet,NULLIF($4,''),NULLIF($5,'') FROM phone_mfa_consent_events
		WHERE user_id=$1 AND factor_id=$2 AND action='grant' AND retained_until IS NULL`, userID, id,
		source.address(), source.application, source.version)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE phone_mfa_consent_events SET user_id=NULL,factor_id=NULL,
		retained_until=clock_timestamp()+retention_days*interval '1 day'
		WHERE user_id=$1 AND factor_id=$2 AND retained_until IS NULL`, userID, id)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM user_mfa_phone_factors
		WHERE user_id=$1 AND factor_id=$2 AND factor_revision=$3`, userID, id, rev)
	return err
}
