package reportcontract

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

var (
	testRSAKeysOnce sync.Once
	testRSA4096A    *rsa.PrivateKey
	testRSA4096B    *rsa.PrivateKey
	testRSA2048     *rsa.PrivateKey
	testRSAKeysErr  error
)

func getTestRSAKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	testRSAKeysOnce.Do(func() {
		testRSA4096A, testRSAKeysErr = rsa.GenerateKey(rand.Reader, 4096)
		if testRSAKeysErr != nil {
			return
		}
		testRSA4096B, testRSAKeysErr = rsa.GenerateKey(rand.Reader, 4096)
		if testRSAKeysErr != nil {
			return
		}
		testRSA2048, testRSAKeysErr = rsa.GenerateKey(rand.Reader, 2048)
	})
	require.NoError(t, testRSAKeysErr)
	return testRSA4096A, testRSA4096B, testRSA2048
}

func signEnvelope(t *testing.T, k *rsa.PrivateKey, env Envelope, salt int) string {
	t.Helper()
	msg, err := env.CanonicalBytes()
	require.NoError(t, err)
	h := sha256.Sum256(msg)
	sig, err := rsa.SignPSS(rand.Reader, k, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: salt})
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(sig)
}

func TestParsePublicKey(t *testing.T) {
	k4096, _, k2048 := getTestRSAKeys(t)

	t.Run("accepts valid 4096-bit RSA SPKI", func(t *testing.T) {
		spki, err := x509.MarshalPKIXPublicKey(&k4096.PublicKey)
		require.NoError(t, err)
		pub, err := ParsePublicKey(spki)
		require.NoError(t, err)
		assert.True(t, pub.Equal(&k4096.PublicKey))
	})

	t.Run("rejects 2048-bit RSA SPKI", func(t *testing.T) {
		spki, err := x509.MarshalPKIXPublicKey(&k2048.PublicKey)
		require.NoError(t, err)
		pub, err := ParsePublicKey(spki)
		assert.Nil(t, pub)
		assert.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("rejects non-SPKI garbage bytes", func(t *testing.T) {
		pub, err := ParsePublicKey([]byte("not-spki-der"))
		assert.Nil(t, pub)
		assert.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("rejects non-RSA SPKI", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		spki, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
		require.NoError(t, err)
		pub, err := ParsePublicKey(spki)
		assert.Nil(t, pub)
		assert.ErrorIs(t, err, ErrInvalidSignature)
	})
}

func TestVerifySignature_AcceptsValid(t *testing.T) {
	k, _, _ := getTestRSAKeys(t)
	env := validEnvelope()
	sig := signEnvelope(t, k, env, rsa.PSSSaltLengthEqualsHash)
	assert.NoError(t, VerifySignature(&k.PublicKey, env, sig))
}

func TestVerifySignature_RejectsTamperWrongKeyAndBadSalt(t *testing.T) {
	k, other, _ := getTestRSAKeys(t)
	env := validEnvelope()
	good := signEnvelope(t, k, env, rsa.PSSSaltLengthEqualsHash)

	tampered := env
	tampered.Category = CategoryDoxxing
	assert.ErrorIs(t, VerifySignature(&k.PublicKey, tampered, good), ErrInvalidSignature)

	assert.ErrorIs(t, VerifySignature(&other.PublicKey, env, good), ErrInvalidSignature)

	maxSalt := signEnvelope(t, k, env, rsa.PSSSaltLengthAuto)
	assert.ErrorIs(t, VerifySignature(&k.PublicKey, env, maxSalt), ErrInvalidSignature)
}

func TestVerifySignature_RejectsSmallKey(t *testing.T) {
	_, _, small := getTestRSAKeys(t)
	env := validEnvelope()
	sig := signEnvelope(t, small, env, rsa.PSSSaltLengthEqualsHash)
	assert.ErrorIs(t, VerifySignature(&small.PublicKey, env, sig), ErrInvalidSignature)
}

func TestVerifySignature_RejectsMalformedInputs(t *testing.T) {
	k, _, _ := getTestRSAKeys(t)
	env := validEnvelope()

	assert.ErrorIs(t, VerifySignature(nil, env, "AAAA"), ErrInvalidSignature)
	assert.ErrorIs(t, VerifySignature(&rsa.PublicKey{}, env, "AAAA"), ErrInvalidSignature)
	assert.ErrorIs(t, VerifySignature(&k.PublicKey, env, "!!!not base64!!!"), ErrInvalidSignature)
	assert.ErrorIs(t, VerifySignature(&k.PublicKey, env, base64.StdEncoding.EncodeToString([]byte("garbage"))), ErrInvalidSignature)

	bad := env
	bad.CanonicalVersion = 99
	assert.ErrorIs(t, VerifySignature(&k.PublicKey, bad, "AAAA"), ErrInvalidSignature)
}

func setupPublicKeysTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.Exec(`CREATE TABLE public_keys (user_id TEXT NOT NULL, public_key BLOB NOT NULL, key_version INTEGER NOT NULL)`)
	require.NoError(t, err)
	return db
}

func TestLoadCurrentKey(t *testing.T) {
	k4096A, k4096B, k2048 := getTestRSAKeys(t)
	spkiA, err := x509.MarshalPKIXPublicKey(&k4096A.PublicKey)
	require.NoError(t, err)
	spkiB, err := x509.MarshalPKIXPublicKey(&k4096B.PublicKey)
	require.NoError(t, err)
	spki2048, err := x509.MarshalPKIXPublicKey(&k2048.PublicKey)
	require.NoError(t, err)

	ctx := context.Background()

	t.Run("no rows returns ErrNoSigningKey", func(t *testing.T) {
		db := setupPublicKeysTestDB(t)
		pub, err := LoadCurrentKey(ctx, db, testReporterID, 1)
		assert.Nil(t, pub)
		assert.ErrorIs(t, err, ErrNoSigningKey)
	})

	t.Run("stale key version returns ErrStaleKeyVersion", func(t *testing.T) {
		db := setupPublicKeysTestDB(t)
		_, err := db.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, $3), ($1, $4, $5)`,
			testReporterID, spkiA, 1, spkiB, 2)
		require.NoError(t, err)

		pub, err := LoadCurrentKey(ctx, db, testReporterID, 1)
		assert.Nil(t, pub)
		assert.ErrorIs(t, err, ErrStaleKeyVersion)
	})

	t.Run("valid latest 4096-bit SPKI succeeds", func(t *testing.T) {
		db := setupPublicKeysTestDB(t)
		_, err := db.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, $3), ($1, $4, $5)`,
			testReporterID, spkiA, 1, spkiB, 2)
		require.NoError(t, err)

		pub, err := LoadCurrentKey(ctx, db, testReporterID, 2)
		require.NoError(t, err)
		assert.True(t, pub.Equal(&k4096B.PublicKey))
	})

	t.Run("corrupt SPKI returns ErrInvalidSignature", func(t *testing.T) {
		db := setupPublicKeysTestDB(t)
		_, err := db.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, $3)`,
			testReporterID, []byte("corrupt-spki"), 1)
		require.NoError(t, err)

		pub, err := LoadCurrentKey(ctx, db, testReporterID, 1)
		assert.Nil(t, pub)
		assert.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("sub-4096-bit SPKI returns ErrInvalidSignature", func(t *testing.T) {
		db := setupPublicKeysTestDB(t)
		_, err := db.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, $3)`,
			testReporterID, spki2048, 1)
		require.NoError(t, err)

		pub, err := LoadCurrentKey(ctx, db, testReporterID, 1)
		assert.Nil(t, pub)
		assert.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("DB error is propagated", func(t *testing.T) {
		db := setupPublicKeysTestDB(t)
		require.NoError(t, db.Close())

		pub, err := LoadCurrentKey(ctx, db, testReporterID, 1)
		assert.Nil(t, pub)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrNoSigningKey)
		assert.NotErrorIs(t, err, ErrStaleKeyVersion)
		assert.NotErrorIs(t, err, ErrInvalidSignature)
	})
}
