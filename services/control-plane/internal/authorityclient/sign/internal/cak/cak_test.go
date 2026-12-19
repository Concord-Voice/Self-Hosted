package cak

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

func newKey(t *testing.T) (*Key, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	k, err := New(priv)
	require.NoError(t, err)
	return k, priv
}

func TestSignVerifiesUnderThePublicKey(t *testing.T) {
	k, _ := newKey(t)
	msg := []byte("cp-authz bytes")
	sig, err := k.Sign(msg)
	require.NoError(t, err)
	require.Len(t, sig, 96)
	assert.True(t, ac.VerifyP384(k.PublicKey(), msg, sig))
	assert.False(t, ac.VerifyP384(k.PublicKey(), []byte("other bytes"), sig))
}

func TestNewRefusesAKeyThatIsNotP384(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = New(priv)
	require.Error(t, err)
	_, err = New(nil)
	require.Error(t, err)
}

func TestAnEmptyKeyRefusesToSign(t *testing.T) {
	var k *Key
	_, err := k.Sign([]byte("x"))
	require.ErrorIs(t, err, ErrNoKey)
	_, err = (&Key{}).Sign([]byte("x"))
	require.ErrorIs(t, err, ErrNoKey)
}

// TestAKeyNeverFormats prints the key under every verb, through a pointer
// and a value, alone and nested, and finds no part of the private scalar or
// the public point.
func TestAKeyNeverFormats(t *testing.T) {
	k, priv := newKey(t)
	scalar, err := priv.Bytes()
	require.NoError(t, err)
	secret := hex.EncodeToString(scalar)
	secretDec := new(big.Int).SetBytes(scalar).String()
	point := hex.EncodeToString(k.PublicKey())
	holder := struct{ K *Key }{k}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"} {
		for _, arg := range []any{k, *k, holder, []*Key{k}} {
			out := fmt.Sprintf(verb, arg)
			assert.NotContains(t, strings.ToLower(out), secret, "verb %s", verb)
			assert.NotContains(t, out, secretDec, "verb %s", verb)
			assert.NotContains(t, strings.ToLower(out), point, "verb %s", verb)
		}
	}
	assert.Equal(t, redacted, k.String())
	assert.Equal(t, redacted, k.GoString())
	assert.Equal(t, redacted, fmt.Sprint(k))
}

func TestForConfigRefusesNoConfig(t *testing.T) {
	_, err := ForConfig(nil)
	require.ErrorIs(t, err, ErrNoConfig)
}

func TestForConfigReadsNothingFromAMissingDirectory(t *testing.T) {
	_, err := ForConfig(&authorityclient.Config{CredentialsDir: t.TempDir() + "/missing"})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "missing", "a refusal names the credential, never the directory")
}
