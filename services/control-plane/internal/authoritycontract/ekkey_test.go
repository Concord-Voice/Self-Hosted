package authoritycontract

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestEKKeyBySuite: ek_public_key holds up to 8 192 bytes, and its length and
// parse are chosen by ek_alg (rsa-oaep-4096-sha256: the exact 550-byte SPKI).
func TestEKKeyBySuite(t *testing.T) {
	t.Parallel()
	base := func(key []byte) EKBinding {
		return EKBinding{RealmID: newID(), AccountID: newID(), RootDigest: digestOf("r"), EKGeneration: 1,
			EKAlg: "rsa-oaep-4096-sha256", EKPublicKey: key}
	}
	good := base(testEKSPKI(t))
	enc := good.Encode()
	require.NotNil(t, enc)
	got, err := DecodeEKBinding(enc)
	require.NoError(t, err)
	require.Equal(t, enc, got.Encode())

	require.Equal(t, 8192, fieldKind(t, &EKBinding{}, "ek_public_key").upTo)
	for _, n := range []int{549, 551, 8192} {
		key := append(testEKSPKI(t), make([]byte, max(0, n-550))...)[:n]
		require.Nil(t, base(key).Encode(), "an rsa-oaep-4096-sha256 key of %d bytes", n)
		wire := strings.Replace(string(enc), base64.StdEncoding.EncodeToString(good.EKPublicKey),
			base64.StdEncoding.EncodeToString(key), 1)
		_, err := DecodeEKBinding([]byte(wire))
		require.ErrorIs(t, err, ErrMalformed, "decode, %d bytes", n)
	}
	over := strings.Replace(string(enc), base64.StdEncoding.EncodeToString(good.EKPublicKey),
		strings.Repeat("A", b64Len(8193)), 1)
	_, err = DecodeEKBinding([]byte(over))
	require.ErrorIs(t, err, ErrMalformed, "8 193 bytes is over the position cap")
	require.LessOrEqual(t, layoutMax(&EKBinding{}), 12288, "bundle.ek_binding")
}
