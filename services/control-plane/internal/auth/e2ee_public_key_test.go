package auth

import (
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateE2EEPublicKey(t *testing.T) {
	odd := new(big.Int).Lsh(big.NewInt(1), 4095)
	odd.SetBit(odd, 0, 1)
	even := new(big.Int).Lsh(big.NewInt(1), 4095)
	short := new(big.Int).Rsh(odd, 1)
	short.SetBit(short, 0, 1)
	for name, tc := range map[string]struct {
		n  *big.Int
		e  int
		ok bool
	}{
		"client key":     {odd, 65537, true},
		"even modulus":   {even, 65537, false},
		"other exponent": {odd, 3, false},
		"4095 bits":      {short, 65537, false},
	} {
		t.Run(name, func(t *testing.T) {
			der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: tc.n, E: tc.e})
			require.NoError(t, err)
			assert.Equal(t, tc.ok, ValidateE2EEPublicKey(der) == nil)
		})
	}
	assert.Error(t, ValidateE2EEPublicKey([]byte("not a key")))

	// Go parses a key with an extra element. WebCrypto refuses it.
	der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: odd, E: 65537})
	require.NoError(t, err)
	extra := append(der, 0x02, 0x01, 0x07)
	extra[3] += 3 // the outer length's low byte
	_, err = x509.ParsePKIXPublicKey(extra)
	require.NoError(t, err)
	assert.Error(t, ValidateE2EEPublicKey(extra))
}
