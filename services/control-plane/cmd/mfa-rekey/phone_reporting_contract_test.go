package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReportPhoneContract(t *testing.T) {
	t.Run("absent schema is a successful rolling-upgrade no-op", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := reportPhone(mfa.PhoneRekeyResult{}, false, 2, &out, &errOut)

		assert.Zero(t, code)
		assert.Contains(t, out.String(), "phone MFA schema is not installed")
		assert.Empty(t, errOut.String())
	})

	t.Run("dry run reports both durable and candidate dependencies without blocking", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := reportPhone(mfa.PhoneRekeyResult{SchemaAvailable: true, Scanned: 2, CandidatePending: 3}, true, 7, &out, &errOut)

		assert.Zero(t, code)
		assert.Contains(t, out.String(), "2 active factor(s) need re-encryption to version 7")
		assert.Contains(t, out.String(), "3 live enrollment/replacement candidate(s)")
		assert.Empty(t, errOut.String())
	})

	t.Run("a consent record on an older key blocks retirement", func(t *testing.T) {
		consentID := uuid.NewString()
		var out, errOut bytes.Buffer
		code := reportPhone(mfa.PhoneRekeyResult{SchemaAvailable: true, Scanned: 1, ConsentPending: 1, Pending: 1,
			Failed: []mfa.PhoneRekeyFailure{{ConsentID: consentID, SealedVersion: 1, Err: errors.New("no key")}}}, false, 2, &out, &errOut)

		assert.Equal(t, 1, code)
		assert.Contains(t, errOut.String(), "FAILED phone_consent="+consentID+" sealed_version=1")
		assert.Contains(t, errOut.String(), "PENDING: 0 active factor(s), 0 live enrollment/replacement candidate(s) and 1 consent record(s)")
	})
}

// A live candidate is intentionally not rewrapped: it must either finish with
// the key that created it or expire. The operator command must therefore keep
// its non-zero retirement gate even when the durable-factor pass converges.
func TestRunMainPhoneCandidateBlocksRetirement(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	setPhoneRekeyTestKeyring(t)
	userID := testdb.CreateUser(t, db).String()
	stageLivePhoneCandidate(t, db, userID, 1, []byte("candidate-ciphertext-not-reported"), []byte("candidate-nonce-not-reported"))

	var out, errOut bytes.Buffer
	code := runMain(context.Background(), nil, &out, &errOut)

	assert.Equal(t, 1, code)
	assert.Contains(t, out.String(), "phone factors and consent records rekeyed 0")
	assert.Contains(t, errOut.String(), "0 active factor(s), 1 live enrollment/replacement candidate(s) and 0 consent record(s)")
	assert.Contains(t, errOut.String(), "Retain the old key until all three counts are zero")
	assert.NotContains(t, out.String(), "candidate-ciphertext-not-reported")
	assert.NotContains(t, errOut.String(), "candidate-ciphertext-not-reported")
}

// A row-level phone decryption failure is remediable, not an abort: runMain
// reports its opaque factor id and sealed version, exits 1, and never prints
// the encrypted phone material supplied by the database.
func TestRunMainPhoneFailureReportsOpaqueIdentifierOnly(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	setPhoneRekeyTestKeyring(t)
	userID := testdb.CreateUser(t, db).String()
	factorID := uuid.NewString()
	const ciphertext = "phone-ciphertext-must-never-appear"
	const nonce = "phone-nonce-must-never-appear"
	_, err := db.Exec(`INSERT INTO user_mfa_phone_factors
		(factor_id, user_id, phone_ciphertext, phone_nonce, encryption_key_version, destination_digest,
		 factor_revision, enabled, consent_version, consented_at, selected_route, enabled_at)
		VALUES ($1, $2, $3, $4, 3, $5, $6, TRUE, 'phone-rekey-v1', clock_timestamp(), 'text', clock_timestamp())`,
		factorID, userID, []byte(ciphertext), []byte(nonce), strings.Repeat("d", 64), uuid.NewString())
	require.NoError(t, err)

	var out, errOut bytes.Buffer
	code := runMain(context.Background(), nil, &out, &errOut)

	assert.Equal(t, 1, code)
	assert.Contains(t, errOut.String(), "FAILED phone_factor="+factorID+" sealed_version=3")
	assert.Contains(t, errOut.String(), "PENDING: 1 active factor(s), 0 live enrollment/replacement candidate(s) and 0 consent record(s)")
	assert.NotContains(t, out.String(), ciphertext)
	assert.NotContains(t, out.String(), nonce)
	assert.NotContains(t, errOut.String(), ciphertext)
	assert.NotContains(t, errOut.String(), nonce)
}

func setPhoneRekeyTestKeyring(t *testing.T) {
	t.Helper()
	t.Setenv("MFA_ENCRYPTION_KEY", "0202020202020202020202020202020202020202020202020202020202020202")
	t.Setenv("MFA_ENCRYPTION_KEY_VERSION", "2")
	t.Setenv("MFA_ENCRYPTION_KEYS_RETIRED", "")
}

func stageLivePhoneCandidate(t *testing.T, db *sql.DB, userID string, version int, ciphertext, nonce []byte) {
	t.Helper()
	generationID := uuid.NewString()
	_, err := db.Exec(`INSERT INTO phone_mfa_provider_generations
		(generation_id, service_namespace, provider_service_sid, state, activated_at)
		VALUES ($1, 'phone-rekey-contract', 'VAphonecontract', 'active', clock_timestamp())`, generationID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO phone_mfa_operations
		(operation_id, user_id, purpose, factor_revision, destination_digest, provider_generation,
		 credential_epoch, state, expires_at, phone_ciphertext, phone_nonce, encryption_key_version,
		 consent_version, terms_url, privacy_url)
		VALUES ($1, $2, 'enrollment', $3, $4, $5, '', 'pending', $6, $7, $8, $9,
		 'phone-rekey-v1', 'https://terms.test', 'https://privacy.test')`,
		uuid.NewString(), userID, uuid.NewString(), strings.Repeat("c", 64), generationID,
		time.Now().Add(5*time.Minute), ciphertext, nonce, version)
	require.NoError(t, err)
}
