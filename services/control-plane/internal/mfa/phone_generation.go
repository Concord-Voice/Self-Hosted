package mfa

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const (
	phoneMFAGenerationLock      = "concord-voice:phone-mfa:deployment"
	disabledPhoneMFAFingerprint = "disabled"
	readPhoneDeploymentState    = `SELECT generation_id::text, config_fingerprint, lookup_fingerprint
        FROM phone_mfa_deployment_state WHERE singleton = TRUE`
	readPhoneMFADeploymentStateForShareQuery  = readPhoneDeploymentState + " FOR SHARE"
	readPhoneMFADeploymentStateForUpdateQuery = readPhoneDeploymentState + " FOR UPDATE"
)

var errPhoneGenerationTransition = errors.New("phone MFA configuration transition requires a drained disabled deployment")

// InitializePhoneGeneration pins this process configuration to the current
// deployment generation. Disabled configurations return an empty generation
// after fencing every active generation and outstanding operation.
func InitializePhoneGeneration(ctx context.Context, db *sql.DB, cfg config.PhoneMFAConfig) (string, error) {
	if db == nil {
		return "", fmt.Errorf("initialize phone MFA generation: database is nil")
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", fmt.Errorf("begin phone MFA generation transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	generationID, err := initializePhoneGenerationTx(ctx, tx, cfg)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit phone MFA generation transaction: %w", err)
	}
	return generationID, nil
}

func initializePhoneGenerationTx(ctx context.Context, tx *sql.Tx, cfg config.PhoneMFAConfig) (string, error) {
	if tx == nil {
		return "", fmt.Errorf("initialize phone MFA generation: transaction is nil")
	}
	if err := lockPhoneMFAGenerationTx(ctx, tx); err != nil {
		return "", err
	}

	current, err := readPhoneMFADeploymentStateTx(ctx, tx, true)
	if errors.Is(err, sql.ErrNoRows) {
		current = phoneMFADeploymentState{}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO phone_mfa_deployment_state (singleton, generation_id, config_fingerprint, lookup_fingerprint)
			VALUES (TRUE, NULL, $1, $2)`, disabledPhoneMFAFingerprint, phoneMFALookupFingerprint(cfg)); err != nil {
			return "", fmt.Errorf("create phone MFA deployment state: %w", err)
		}
	} else if err != nil {
		return "", fmt.Errorf("read phone MFA deployment state: %w", err)
	}

	if !cfg.Available() {
		return disablePhoneMFAGenerationTx(ctx, tx, current)
	}

	configFingerprint := phoneMFAConfigFingerprint(cfg)
	lookupFingerprint := phoneMFALookupFingerprint(cfg)
	if current.GenerationID.Valid {
		if current.ConfigFingerprint == configFingerprint && current.LookupFingerprint == lookupFingerprint {
			if err := requirePhoneMFAActiveGenerationTx(ctx, tx, current.GenerationID.String, cfg, configFingerprint); err != nil {
				return "", err
			}
			return current.GenerationID.String, nil
		}
		return "", errPhoneGenerationTransition
	}
	if current.LookupFingerprint != "" && current.LookupFingerprint != lookupFingerprint {
		live, err := hasLivePhoneLookupReferencesTx(ctx, tx)
		if err != nil {
			return "", err
		}
		if live {
			return "", fmt.Errorf("phone MFA destination lookup-key rotation requires no enabled factors, active operations, or live fences: %w", errPhoneGenerationTransition)
		}
	}

	var generationID string
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO phone_mfa_provider_generations (service_namespace, provider_service_sid, state, activated_at)
		VALUES ('phone-mfa', $1, 'active', NOW())
		RETURNING generation_id::text`, cfg.ServiceSID).Scan(&generationID); err != nil {
		return "", fmt.Errorf("create phone MFA provider generation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE phone_mfa_deployment_state
		SET generation_id = $1, config_fingerprint = $2, lookup_fingerprint = $3
		WHERE singleton = TRUE`, generationID, configFingerprint, lookupFingerprint); err != nil {
		return "", fmt.Errorf("activate phone MFA provider generation: %w", err)
	}
	return generationID, nil
}

func disablePhoneMFAGenerationTx(ctx context.Context, tx *sql.Tx, current phoneMFADeploymentState) (string, error) {
	if current.GenerationID.Valid {
		if _, err := tx.ExecContext(ctx, `
			UPDATE phone_mfa_provider_generations
			SET state = 'disabled', retired_at = COALESCE(retired_at, NOW())
			WHERE generation_id = $1 AND state = 'active'`, current.GenerationID.String); err != nil {
			return "", fmt.Errorf("disable phone MFA provider generation: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE phone_mfa_operations
			SET state = 'revoked', phone_ciphertext = NULL, phone_nonce = NULL,
				encryption_key_version = NULL, updated_at = NOW()
			WHERE provider_generation = $1
			  AND state IN ('issuing', 'pending', 'send_unknown', 'approved')`, current.GenerationID.String); err != nil {
			return "", fmt.Errorf("revoke outstanding phone MFA operations: %w", err)
		}
		// All dispatches are fenced under the deployment lock. Preserve
		// active factor grants and unlink the terminated candidate receipts.
		if _, err := tx.ExecContext(ctx, `UPDATE phone_mfa_consent_events
			SET user_id = NULL, retained_until = LEAST(retained_until,clock_timestamp()+retention_days*interval '1 day')
			WHERE action='grant' AND factor_id IS NULL AND user_id IS NOT NULL AND retained_until IS NOT NULL`); err != nil {
			return "", fmt.Errorf("retire pending phone enrollment consent: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE phone_mfa_deployment_state
		SET generation_id = NULL, config_fingerprint = $1
		WHERE singleton = TRUE`, disabledPhoneMFAFingerprint); err != nil {
		return "", fmt.Errorf("record disabled phone MFA deployment state: %w", err)
	}
	return "", nil
}

// RequirePhoneGenerationTx serializes a phone effect with configuration
// transitions and proves this process is still the deployment's active
// generation. Phone-operation transactions must call it before dispatching or
// committing a provider result.
func RequirePhoneGenerationTx(ctx context.Context, tx *sql.Tx, generationID string, cfg config.PhoneMFAConfig) error {
	if tx == nil || generationID == "" || !cfg.Available() {
		return ErrPhoneMFAUnavailable
	}
	if err := lockPhoneMFAGenerationSharedTx(ctx, tx); err != nil {
		return err
	}
	return requirePhoneMFAActiveGenerationTx(ctx, tx, generationID, cfg, phoneMFAConfigFingerprint(cfg))
}

func requirePhoneMFAActiveGenerationTx(ctx context.Context, tx *sql.Tx, generationID string, cfg config.PhoneMFAConfig, fingerprint string) error {
	current, err := readPhoneMFADeploymentStateTx(ctx, tx, false)
	if err != nil {
		return fmt.Errorf("read active phone MFA deployment state: %w", err)
	}
	if !current.GenerationID.Valid || current.GenerationID.String != generationID || current.ConfigFingerprint != fingerprint {
		return ErrPhoneMFAUnavailable
	}
	var state, serviceSID string
	if err := tx.QueryRowContext(ctx, `
		SELECT state, provider_service_sid
		FROM phone_mfa_provider_generations
		WHERE generation_id = $1
		FOR KEY SHARE`, generationID).Scan(&state, &serviceSID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPhoneMFAUnavailable
		}
		return fmt.Errorf("read phone MFA provider generation: %w", err)
	}
	if state != "active" || serviceSID != cfg.ServiceSID {
		return ErrPhoneMFAUnavailable
	}
	return nil
}

type phoneMFADeploymentState struct {
	GenerationID      sql.NullString
	ConfigFingerprint string
	LookupFingerprint string
}

func readPhoneMFADeploymentStateTx(ctx context.Context, tx *sql.Tx, forUpdate bool) (phoneMFADeploymentState, error) {
	query := readPhoneMFADeploymentStateForShareQuery
	if forUpdate {
		query = readPhoneMFADeploymentStateForUpdateQuery
	}
	var state phoneMFADeploymentState
	err := tx.QueryRowContext(ctx, query).Scan(
		&state.GenerationID, &state.ConfigFingerprint, &state.LookupFingerprint)
	return state, err
}

func lockPhoneMFAGenerationTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, phoneMFAGenerationLock); err != nil {
		return fmt.Errorf("lock phone MFA generation: %w", err)
	}
	return nil
}

func lockPhoneMFAGenerationSharedTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(hashtext($1))`, phoneMFAGenerationLock); err != nil {
		return fmt.Errorf("lock shared phone MFA generation: %w", err)
	}
	return nil
}

func hasLivePhoneLookupReferencesTx(ctx context.Context, tx *sql.Tx) (bool, error) {
	var live bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM user_mfa_phone_factors WHERE enabled
			UNION ALL SELECT 1 FROM phone_mfa_destination_claims WHERE safe_reuse_after > NOW()
			UNION ALL SELECT 1 FROM phone_mfa_provider_generations
				WHERE retired_at > NOW()-interval '15 minutes'
			UNION ALL SELECT 1 FROM phone_mfa_operations
				WHERE state IN ('issuing', 'pending', 'send_unknown', 'approved')
		)`).Scan(&live)
	if err != nil {
		return false, fmt.Errorf("check live phone MFA lookup references: %w", err)
	}
	return live, nil
}

func phoneMFAConfigFingerprint(cfg config.PhoneMFAConfig) string {
	parts := []string{"config", cfg.APIKeySID, cfg.APIKeySecret, cfg.ServiceSID,
		cfg.ConsentVersion, cfg.TermsURL, cfg.PrivacyURL, strconv.Itoa(cfg.ConsentRetentionDays),
		strings.Join(phoneMFARouteStrings(cfg.PublicRoutes()), ",")}
	// Added only when set, so an upgrade keeps the fingerprint of a running deployment.
	if cfg.USNumbersOnly {
		parts = append(parts, "us-numbers-only")
	}
	return phoneMFAFingerprint(cfg.DestinationHMACKey, parts...)
}

func phoneMFALookupFingerprint(cfg config.PhoneMFAConfig) string {
	if cfg.DestinationHMACKey == "" {
		return disabledPhoneMFAFingerprint
	}
	return phoneMFAFingerprint(cfg.DestinationHMACKey, "lookup")
}

// Key deployment tags with the independent lookup secret so a database reader
// cannot test candidate provider credentials against the stored configuration.
func phoneMFAFingerprint(key string, parts ...string) string {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte("concord/phone-mfa/deployment/v1\x00"))
	for _, part := range parts {
		_, _ = fmt.Fprintf(mac, "%d:", len(part))
		_, _ = mac.Write([]byte(part))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func phoneMFARouteStrings(routes []config.PhoneMFARoute) []string {
	values := make([]string, len(routes))
	for i, route := range routes {
		values[i] = string(route)
	}
	return values
}
