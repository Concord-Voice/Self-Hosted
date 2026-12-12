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

	cfg.DestinationHMACKey = strings.Repeat("j", 32)
	require.NotEqual(t, lookupTag, phoneMFALookupFingerprint(cfg))
	require.NotEqual(t, configTag, phoneMFAConfigFingerprint(cfg))
}
