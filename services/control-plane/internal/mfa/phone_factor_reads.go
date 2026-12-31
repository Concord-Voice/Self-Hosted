package mfa

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/lib/pq"
)

// ReadFactor returns only durable, non-routable factor metadata. An account
// without a factor is an ordinary zero value; database or crypto failures are
// errors and callers must fail closed.
func (p *PhoneOperations) ReadFactor(ctx context.Context, userID string) (PhoneFactor, error) {
	if p == nil || p.db == nil || userID == "" {
		return PhoneFactor{}, ErrPhoneMFAUnavailable
	}
	return p.readFactor(ctx, p.db, userID, false)
}

// PhoneStatus is the authenticated owner projection. It deliberately exposes
// a masked contact only after reading and authenticating its encrypted storage.
func (p *PhoneOperations) PhoneStatus(ctx context.Context, userID string) (PhoneStatus, error) {
	factor, err := p.ReadFactor(ctx, userID)
	if err != nil {
		return PhoneStatus{}, err
	}
	enrollmentAllowed := p.PhoneAvailable() && p.allowsPhoneOffer(ctx, userID, PhonePurposeEnrollment, "", "")
	if !factor.Enabled {
		return PhoneStatus{EnrollmentAllowed: enrollmentAllowed, Routes: []config.PhoneMFARoute{}}, nil
	}
	var ciphertext, nonce []byte
	var version int
	if err := p.db.QueryRowContext(ctx, `SELECT phone_ciphertext, phone_nonce, encryption_key_version
		FROM user_mfa_phone_factors WHERE user_id = $1 AND factor_id = $2::uuid AND enabled`, userID, factor.ID,
	).Scan(&ciphertext, &nonce, &version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PhoneStatus{}, ErrPhoneMFAInvalid
		}
		return PhoneStatus{}, fmt.Errorf("read phone MFA status contact: %w", err)
	}
	phone, err := p.keyring.openPhone(userID, factor.ID, false, ciphertext, nonce, version)
	if err != nil {
		return PhoneStatus{}, fmt.Errorf("open phone MFA status contact: %w", err)
	}
	return PhoneStatus{
		Enabled:           true,
		EnrollmentAllowed: enrollmentAllowed,
		MaskedPhone:       phoneMaskE164(phone),
		ConsentVersion:    factor.ConsentVersion,
		Routes:            append([]config.PhoneMFARoute{}, factor.Routes...),
	}, nil
}

// HasEnabledRecoveryPhone is deliberately independent of provider state and
// current consent configuration. Once a verified factor hardened recovery,
// disabling the provider must preserve that requirement and refuse recovery
// rather than silently weakening it to email-only.
func (p *PhoneOperations) HasEnabledRecoveryPhone(ctx context.Context, userID string) (bool, error) {
	if p == nil || p.db == nil || userID == "" {
		return false, ErrPhoneMFAUnavailable
	}
	var enabled bool
	if err := p.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled
	)`, userID).Scan(&enabled); err != nil {
		return false, fmt.Errorf("read enabled recovery phone: %w", err)
	}
	return enabled, nil
}

// HasEnabledRecoveryPhoneTx checks the factor on the caller's locked account.
func (p *PhoneOperations) HasEnabledRecoveryPhoneTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	if p == nil || tx == nil || userID == "" {
		return false, ErrPhoneMFAUnavailable
	}
	var enabled bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled
	)`, userID).Scan(&enabled); err != nil {
		return false, fmt.Errorf("read enabled recovery phone in transaction: %w", err)
	}
	return enabled, nil
}

// FactorEligibleTx rechecks current deployment, consent, enabled state, and
// at least one currently configured route while the caller holds the users
// lock. It intentionally does not acquire the dispatch advisory lock: dispatch
// and terminal auth both lock the user before reading deployment state.
func (p *PhoneOperations) FactorEligibleTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	if p == nil || tx == nil || userID == "" || !p.PhoneAvailable() {
		return false, ErrPhoneMFAUnavailable
	}
	if err := p.activeGenerationReadTx(ctx, tx); err != nil {
		return false, err
	}
	factor, err := p.readFactor(ctx, tx, userID, true)
	if err != nil {
		return false, err
	}
	return p.factorEligible(factor), nil
}

func (p *PhoneOperations) readFactor(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, userID string, lock bool) (PhoneFactor, error) {
	lockClause := ""
	if lock {
		lockClause = " FOR KEY SHARE OF f"
	}
	var factor PhoneFactor
	var routes []string
	err := q.QueryRowContext(ctx, `SELECT f.factor_id::text, f.factor_revision::text, f.destination_digest,
		f.consent_version, f.enabled, COALESCE(ARRAY(
			SELECT DISTINCT c.route FROM phone_mfa_consent_events c
			WHERE c.factor_id = f.factor_id AND c.user_id = f.user_id
				AND c.action = 'grant' AND c.retained_until IS NULL
		), '{}')
		FROM user_mfa_phone_factors f
		WHERE f.user_id = $1`+lockClause,
		userID,
	).Scan(&factor.ID, &factor.Revision, &factor.DestinationDigest, &factor.ConsentVersion, &factor.Enabled, pq.Array(&routes))
	if errors.Is(err, sql.ErrNoRows) {
		return PhoneFactor{}, nil
	}
	if err != nil {
		return PhoneFactor{}, fmt.Errorf("read phone MFA factor: %w", err)
	}
	factor.Routes = phoneFactorRoutes(routes)
	return factor, nil
}

func phoneFactorRoutes(routes []string) []config.PhoneMFARoute {
	converted := make([]config.PhoneMFARoute, 0, len(routes))
	for _, route := range routes {
		converted = append(converted, config.PhoneMFARoute(route))
	}
	return converted
}

func (p *PhoneOperations) factorEligible(factor PhoneFactor) bool {
	if !factor.Enabled || factor.ID == "" || factor.Revision == "" || factor.ConsentVersion != p.phone.ConsentVersion {
		return false
	}
	for _, route := range factor.Routes {
		if slices.Contains(p.phone.Routes, route) {
			return true
		}
	}
	return false
}

func (p *PhoneOperations) activeGenerationReadTx(ctx context.Context, tx *sql.Tx) error {
	var generationID string
	err := tx.QueryRowContext(ctx, `SELECT g.generation_id::text
		FROM phone_mfa_deployment_state s
		JOIN phone_mfa_provider_generations g ON g.generation_id = s.generation_id
		WHERE s.singleton AND g.generation_id = $1::uuid AND g.provider_service_sid = $2 AND g.state = 'active'
		FOR SHARE OF s, g`, p.generationID, p.phone.ServiceSID).Scan(&generationID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPhoneMFAUnavailable
	}
	if err != nil {
		return fmt.Errorf("read active phone MFA generation: %w", err)
	}
	return nil
}

// ValidateProofTx turns an already-local provider approval into a one-use
// phone proof only inside the final session transaction. It is never a direct
// provider approval path.
func (p *PhoneOperations) ValidateProofTx(ctx context.Context, tx *sql.Tx, proof PhoneProof) error {
	if proof.Purpose != PhonePurposeLogin {
		return ErrPhoneMFAInvalid
	}
	return p.consumeProofTx(ctx, tx, proof, "")
}

// consumeProofTx spends the approval of a sign-in or an app rotation.
// authSession is the login family a rotation is bound to, "" for a sign-in. A
// phone kept for recovery only may approve a rotation, never a sign-in.
func (p *PhoneOperations) consumeProofTx(ctx context.Context, tx *sql.Tx, proof PhoneProof, authSession string) error {
	if tx == nil || proof.UserID == "" || proof.OperationID == "" || proof.ChallengeJTI == "" ||
		proof.FactorID == "" || proof.FactorRevision == "" {
		return ErrPhoneMFAInvalid
	}
	if err := p.activeGenerationReadTx(ctx, tx); err != nil {
		return err
	}

	var factor PhoneFactor
	var routes []string
	var operationID, factorID, factorRevision, generationID, purpose, challengeJTI, epoch, currentEpoch string
	var route config.PhoneMFARoute
	err := tx.QueryRowContext(ctx, `SELECT f.factor_id::text, f.factor_revision::text, f.destination_digest,
			f.consent_version, f.enabled, COALESCE(ARRAY(
				SELECT DISTINCT ce.route FROM phone_mfa_consent_events ce
				WHERE ce.factor_id = f.factor_id AND ce.user_id = f.user_id
					AND ce.action = 'grant' AND ce.retained_until IS NULL
			), '{}'),
			o.operation_id::text, o.factor_id::text, o.factor_revision::text, o.provider_generation::text,
			o.purpose, o.challenge_jti, o.credential_epoch, c.route, COALESCE(u.credential_epoch, '')
		FROM phone_mfa_operations o
		JOIN user_mfa_phone_factors f ON f.factor_id = o.factor_id AND f.user_id = o.user_id
		JOIN users u ON u.id = o.user_id
		JOIN phone_mfa_challenges c ON c.operation_id = o.operation_id AND c.provider_state = 'approved'
		WHERE o.operation_id = $1::uuid AND o.user_id = $2 AND o.state = 'approved'
			AND o.expires_at > clock_timestamp() AND o.dispatch_state = 'completed'
			AND COALESCE(o.auth_session_id, '') = $3
			AND (o.purpose = 'mfa_upgrade' OR NOT ('sms' = ANY(COALESCE(u.recovery_only_methods, '{}'))))
		FOR UPDATE OF o, f, c`, proof.OperationID, proof.UserID, authSession,
	).Scan(&factor.ID, &factor.Revision, &factor.DestinationDigest, &factor.ConsentVersion, &factor.Enabled,
		pq.Array(&routes), &operationID, &factorID, &factorRevision, &generationID, &purpose, &challengeJTI, &epoch, &route, &currentEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPhoneMFAInvalid
	}
	if err != nil {
		return fmt.Errorf("lock approved phone MFA proof: %w", err)
	}
	factor.Routes = phoneFactorRoutes(routes)
	if !p.factorEligible(factor) || !slices.Contains(factor.Routes, route) ||
		!phoneStringsEqual(operationID, proof.OperationID) || !phoneStringsEqual(factorID, proof.FactorID) ||
		!phoneStringsEqual(factorRevision, proof.FactorRevision) || !phoneStringsEqual(generationID, p.generationID) ||
		!phoneStringsEqual(purpose, string(proof.Purpose)) || !phoneStringsEqual(challengeJTI, proof.ChallengeJTI) ||
		!phoneStringsEqual(epoch, proof.CredentialEpoch) || !phoneStringsEqual(currentEpoch, proof.CredentialEpoch) {
		return ErrPhoneMFAInvalid
	}
	if err := p.authorizeProofTx(ctx, tx, proof, PhonePolicyUse); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE phone_mfa_operations
		SET state = 'consumed', consumed_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE operation_id = $1::uuid AND state = 'approved'`, proof.OperationID)
	if err != nil {
		return fmt.Errorf("consume phone MFA proof: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("inspect phone MFA proof consumption: %w", err)
	} else if affected != 1 {
		return ErrPhoneMFAInvalid
	}
	return p.releaseConsumedDestinationTx(ctx, tx, proof.OperationID, factor.DestinationDigest)
}

// consumeSecondaryTx spends the approval that CheckChallenge left for one
// secondary_mfa challenge and releases its destination, so the number can
// receive the next code. It reports false when there is no approval to spend.
// The caller holds the users row and commits.
func (p *PhoneOperations) consumeSecondaryTx(ctx context.Context, tx *sql.Tx, userID, challengeID, credEpoch string) (bool, error) {
	if err := p.generationActiveTx(ctx, tx); err != nil {
		return false, err
	}
	var operationID, digest string
	err := tx.QueryRowContext(ctx, `UPDATE phone_mfa_operations o
		SET state = 'consumed', consumed_at = clock_timestamp(), updated_at = clock_timestamp()
		FROM user_mfa_phone_factors f
		WHERE o.user_id = $1 AND o.challenge_jti = $2 AND COALESCE(o.credential_epoch, '') = $3
			AND o.purpose = 'secondary_mfa' AND o.state = 'approved' AND o.dispatch_state = 'completed'
			AND o.provider_generation = $4::uuid AND o.expires_at > clock_timestamp()
			AND f.factor_id = o.factor_id AND f.factor_revision = o.factor_revision
			AND f.user_id = o.user_id AND f.enabled
		RETURNING o.operation_id::text, o.destination_digest`,
		userID, challengeID, credEpoch, p.generationID).Scan(&operationID, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("consume secondary phone approval: %w", err)
	}
	return true, p.releaseConsumedDestinationTx(ctx, tx, operationID, digest)
}

// releaseConsumedDestinationTx shortens a destination fence only after an
// exact locally pinned provider approval was consumed. Unknown dispatches keep
// their full quarantine; a cleanup failure aborts the terminal transaction.
func (p *PhoneOperations) releaseConsumedDestinationTx(ctx context.Context, tx *sql.Tx, operationID, digest string) error {
	result, err := tx.ExecContext(ctx, `UPDATE phone_mfa_destination_claims d
		SET safe_reuse_after = clock_timestamp(), updated_at = clock_timestamp()
		WHERE d.service_namespace = $1 AND d.destination_digest = $2
			AND d.owner_operation_id = $3::uuid AND d.owner_generation = $4::uuid
			AND EXISTS (SELECT 1 FROM phone_mfa_operations o
				JOIN phone_mfa_challenges c ON c.operation_id = o.operation_id
				WHERE o.operation_id = $3::uuid AND o.state = 'consumed'
					AND o.dispatch_state = 'completed' AND c.provider_state = 'approved'
					AND c.provider_verification_sid IS NOT NULL)`,
		phoneServiceNamespace, digest, operationID, p.generationID)
	if err != nil {
		return fmt.Errorf("release consumed phone destination fence: %w", err)
	}
	if _, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("inspect consumed phone destination fence release: %w", err)
	}
	return nil
}

func phoneStringsEqual(left, right string) bool {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
