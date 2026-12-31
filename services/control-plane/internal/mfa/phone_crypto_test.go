package mfa

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestPhoneContactCipherBindsAccountRecordAndUse(t *testing.T) {
	original, err := ParseKeyring(strings.Repeat("31", 32), 1, "")
	require.NoError(t, err)
	owner, record := uuid.NewString(), uuid.NewString()
	number := "+12025550133"
	ct, nonce, version, err := original.sealPhone(owner, record, true, number)
	require.NoError(t, err)
	require.False(t, bytes.Contains(ct, []byte(number)))
	rotated, err := ParseKeyring(strings.Repeat("32", 32), 2, "1:"+strings.Repeat("31", 32))
	require.NoError(t, err)
	read, err := rotated.openPhone(owner, record, true, ct, nonce, version)
	require.NoError(t, err)
	require.Equal(t, number, read)
	for _, binding := range []struct {
		user, id   string
		enrollment bool
	}{
		{uuid.NewString(), record, true}, {owner, uuid.NewString(), true}, {owner, record, false},
	} {
		_, err = rotated.openPhone(binding.user, binding.id, binding.enrollment, ct, nonce, version)
		require.Error(t, err)
	}
	_, err = rotated.openPhone(owner, record, true, ct, nonce[:3], version)
	require.Error(t, err)
	a, err := phoneDestinationDigest([]byte(strings.Repeat("a", 32)), number)
	require.NoError(t, err)
	b, err := phoneDestinationDigest([]byte(strings.Repeat("b", 32)), number)
	require.NoError(t, err)
	require.NotEqual(t, a, b)
}

func TestPhoneContactRejectsInvalidStorageMaterial(t *testing.T) {
	ring, err := ParseKeyring(strings.Repeat("31", 32), 1, "")
	require.NoError(t, err)
	owner, record := uuid.NewString(), uuid.NewString()
	const phone = "+12025550133"
	for _, tt := range []struct {
		name, owner, record, number string
		key                         *Keyring
	}{
		{"invalid owner", "invalid", record, phone, ring},
		{"invalid record", owner, "invalid", phone, ring},
		{"noncanonical phone", owner, record, "+1 202 555 0133", ring},
		{"unavailable key", owner, record, phone, &Keyring{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ciphertext, nonce, version, err := tt.key.sealPhone(tt.owner, tt.record, true, tt.number)
			require.ErrorIs(t, err, errPhoneCiphertext)
			require.Empty(t, ciphertext)
			require.Empty(t, nonce)
			require.Zero(t, version)
		})
	}
	for _, tt := range []struct {
		name, owner       string
		ciphertext, nonce []byte
		version           int
	}{
		{"invalid owner", "invalid", nil, make([]byte, phoneNonceSize), 1},
		{"invalid nonce", owner, nil, nil, 1},
		{"oversized sealed value", owner, make([]byte, 65), make([]byte, phoneNonceSize), 1},
		{"unknown key version", owner, nil, make([]byte, phoneNonceSize), 2},
	} {
		t.Run("open/"+tt.name, func(t *testing.T) {
			number, err := ring.openPhone(tt.owner, record, true, tt.ciphertext, tt.nonce, tt.version)
			require.ErrorIs(t, err, errPhoneCiphertext)
			require.Empty(t, number)
		})
	}
	digest, err := phoneDestinationDigest(nil, phone)
	require.ErrorIs(t, err, errPhoneCiphertext)
	require.Empty(t, digest)
}

func TestPhoneDeploymentFingerprintsBindIndependentLookupKey(t *testing.T) {
	cfg := config.PhoneMFAConfig{
		DestinationHMACKey: strings.Repeat("k", 32),
		APIKeySecret:       uuid.NewString(),
	}
	configTag := phoneMFAConfigFingerprint(cfg)
	lookupTag := phoneMFALookupFingerprint(cfg)

	// This independently specified tag identifies the lookup key without storing it.
	mac := hmac.New(sha256.New, []byte(cfg.DestinationHMACKey))
	_, _ = mac.Write([]byte("concord/phone-mfa/deployment/v1\x006:lookup"))
	require.Equal(t, hex.EncodeToString(mac.Sum(nil)), lookupTag)
	require.NotEqual(t, lookupTag, configTag)

	rotatedProvider := cfg
	rotatedProvider.APIKeySecret = uuid.NewString()
	require.NotEqual(t, configTag, phoneMFAConfigFingerprint(rotatedProvider))
	require.Equal(t, lookupTag, phoneMFALookupFingerprint(rotatedProvider))

	usOnly := cfg
	usOnly.USNumbersOnly = true
	require.NotEqual(t, configTag, phoneMFAConfigFingerprint(usOnly))

	cfg.DestinationHMACKey = strings.Repeat("j", 32)
	require.NotEqual(t, lookupTag, phoneMFALookupFingerprint(cfg))
	require.NotEqual(t, configTag, phoneMFAConfigFingerprint(cfg))
}
