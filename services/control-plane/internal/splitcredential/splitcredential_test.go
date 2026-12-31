package splitcredential

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type vector struct {
	Name      string                     `json:"name"`
	Operation string                     `json:"operation"`
	Input     map[string]json.RawMessage `json:"input"`
	Expect    struct {
		Verdict string                     `json:"verdict"`
		Outputs map[string]json.RawMessage `json:"outputs"`
	} `json:"expect"`
}

func text(t *testing.T, m map[string]json.RawMessage, key string) string {
	t.Helper()
	var s string
	require.NoError(t, json.Unmarshal(m[key], &s), key)
	return s
}

func decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

func vectors(t *testing.T, operation string) []vector {
	t.Helper()
	raw, err := os.ReadFile("../../../../docs/design/nonmedia-e2ee-v1-vectors.json")
	require.NoError(t, err)
	var corpus struct {
		Vectors []vector `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(raw, &corpus))
	var out []vector
	for _, v := range corpus.Vectors {
		if v.Operation == operation {
			out = append(out, v)
		}
	}
	require.NotEmpty(t, out)
	return out
}

func TestDescriptorMatchesTheCorpus(t *testing.T) {
	for _, v := range vectors(t, "descriptor") {
		t.Run(v.Name, func(t *testing.T) {
			raw := string(decode(t, text(t, v.Input, "descriptor_b64")))
			d, err := ParseDescriptor(raw, text(t, v.Input, "authenticated_realm"))
			if v.Expect.Verdict != "accept" {
				require.ErrorIs(t, err, ErrInvalid)
				return
			}
			require.NoError(t, err)
			require.Equal(t, text(t, v.Expect.Outputs, "subject_b64"), base64.StdEncoding.EncodeToString(d.Subject[:]))
			require.Equal(t, text(t, v.Expect.Outputs, "salt_b64"), base64.StdEncoding.EncodeToString(d.Salt[:]))
			require.Equal(t, raw, d.String())
		})
	}
}

func TestParseDescriptorRefusesOtherForms(t *testing.T) {
	const realm = "11111111-1111-4111-8111-111111111111"
	good := Descriptor{Realm: realm, Generation: 2, Salt: [16]byte{1}}.String()
	_, err := ParseDescriptor(good, realm)
	require.NoError(t, err)
	longest := Descriptor{Realm: realm, Generation: MaxGeneration}.String()
	d, err := ParseDescriptor(longest, realm)
	require.NoError(t, err)
	require.Equal(t, int64(MaxGeneration), d.Generation)

	for name, tc := range map[string]struct{ raw, realm string }{
		"empty":                  {"", realm},
		"not an array":           {`{"a":1}`, realm},
		"generation zero":        {strings.Replace(good, ",2,", ",0,", 1), realm},
		"generation past bound":  {strings.Replace(good, ",2,", ",9007199254740992,", 1), realm},
		"generation as a float":  {strings.Replace(good, ",2,", ",2.0,", 1), realm},
		"realm not a UUID":       {strings.Replace(good, realm, "x", 1), "x"},
		"realm in upper case":    {strings.Replace(good, realm, "AAAAAAAA-1111-4111-8111-111111111111", 1), "AAAAAAAA-1111-4111-8111-111111111111"},
		"escaped character":      {strings.Replace(good, "split", `\u0073plit`, 1), realm},
		"trailing newline":       {good + "\n", realm},
		"other parallelism":      {strings.Replace(good, ",3,4]", ",3,2]", 1), realm},
		"number for the subject": {`["split-auth-wrap-v1","` + realm + `",1,2,"UFFSU1RVVldYWVpbXF1eXw==",65536,3,4]`, realm},
		"too long":               {good + strings.Repeat(" ", 256), realm},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseDescriptor(tc.raw, tc.realm)
			require.ErrorIs(t, err, ErrInvalid)
		})
	}
}

func TestValidAuth(t *testing.T) {
	auth := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xfe}, 32))
	require.True(t, ValidAuth(auth))
	for name, bad := range map[string]string{
		"empty":            "",
		"a password":       "correct horse battery staple",
		"short":            auth[:42],
		"padded":           auth + "=",
		"standard base64":  strings.ReplaceAll(strings.ReplaceAll(auth, "-", "+"), "_", "/"),
		"newline":          auth[:20] + "\n" + auth[20:],
		"unused bits set":  strings.Repeat("A", 42) + "B",
		"31 bytes padding": base64.RawURLEncoding.EncodeToString(make([]byte, 31)),
	} {
		t.Run(name, func(t *testing.T) { require.False(t, ValidAuth(bad)) })
	}
}

func TestLegacyProofMatchesTheCorpus(t *testing.T) {
	for _, v := range vectors(t, "legacy-proof") {
		// The rejected ones are values that the client refuses to use.
		if v.Expect.Verdict == "accept" {
			t.Run(v.Name, func(t *testing.T) { checkLegacyProof(t, v) })
		}
	}
}

func checkLegacyProof(t *testing.T, v vector) {
	t.Helper()
	d := Descriptor{Realm: text(t, v.Input, "realm"), Subject: [32]byte(decode(t, text(t, v.Input, "subject_b64")))}
	verifier := decode(t, text(t, v.Expect.Outputs, "verifier_b64"))
	proof := decode(t, text(t, v.Expect.Outputs, "proof_b64"))
	email := string(decode(t, text(t, v.Input, "email_utf8_b64")))
	nonce := decode(t, text(t, v.Input, "nonce_b64"))
	require.True(t, VerifyLegacyProof(proof, verifier, d, email, nonce))

	other := d
	other.Subject[0] ^= 1
	otherRealm := d
	otherRealm.Realm = "22222222-2222-4222-8222-222222222222"
	flipped := func(b []byte) []byte { c := bytes.Clone(b); c[0] ^= 1; return c }
	require.False(t, VerifyLegacyProof(flipped(proof), verifier, d, email, nonce))
	require.False(t, VerifyLegacyProof(nil, verifier, d, email, nonce))
	require.False(t, VerifyLegacyProof(proof, flipped(verifier), d, email, nonce))
	require.False(t, VerifyLegacyProof(proof, verifier, other, email, nonce))
	require.False(t, VerifyLegacyProof(proof, verifier, otherRealm, email, nonce))
	require.False(t, VerifyLegacyProof(proof, verifier, d, strings.ToUpper(email), nonce))
	require.False(t, VerifyLegacyProof(proof, verifier, d, email, flipped(nonce)))

	// Inputs of the wrong size are refused even with a proof made over them.
	digest := sha256.Sum256([]byte(email))
	short := mac(verifier, "concord-legacy-login-v1", []byte(d.Realm), d.Subject[:], digest[:], nonce[:31])
	require.False(t, VerifyLegacyProof(short, verifier, d, email, nonce[:31]))
	// HMAC pads its key with zeros, so this is the proof that an empty key makes.
	empty := mac([]byte{0}, "concord-legacy-login-v1", []byte(d.Realm), d.Subject[:], digest[:], nonce)
	require.False(t, VerifyLegacyProof(empty, nil, d, email, nonce))
}

func TestUpgradeProofMatchesTheCorpus(t *testing.T) {
	for _, v := range vectors(t, "upgrade-proof") {
		var encoded []string
		require.NoError(t, json.Unmarshal(v.Input["submission_fields"], &encoded))
		secret := decode(t, text(t, v.Input, "secret_b64"))
		ticket := decode(t, text(t, v.Input, "ticket_b64"))
		// The server's own types already fix the field count and both lengths.
		if len(encoded) != submissionFields || len(secret) != 32 || len(ticket) != 32 {
			require.Equal(t, "reject", v.Expect.Verdict)
			continue
		}
		t.Run(v.Name, func(t *testing.T) {
			f := make([]string, len(encoded))
			for i := range encoded {
				f[i] = string(decode(t, encoded[i]))
			}
			s := Submission{AccountID: f[0], Descriptor: f[1], Auth: f[2], WrappedPrivateKey: f[3]}
			for i := range s.Blobs {
				s.Blobs[i] = Blob{Version: f[4+2*i], Data: f[5+2*i]}
			}
			digest, err := s.Digest()
			if v.Expect.Verdict != "accept" {
				require.ErrorIs(t, err, ErrInvalid)
				return
			}
			require.NoError(t, err)
			require.Equal(t, decode(t, text(t, v.Expect.Outputs, "submission_digest_b64")), digest[:])
			require.Equal(t, decode(t, text(t, v.Expect.Outputs, "proof_b64")), upgradeProof(secret, TicketDigest(ticket), digest))
		})
	}
}

func TestParseVersion(t *testing.T) {
	n, err := ParseVersion("9007199254740991")
	require.NoError(t, err)
	require.EqualValues(t, MaxGeneration, n)
	for _, bad := range []string{"", "-1", "+1", "01", " 1", "1.0", "9007199254740992", "99999999999999999999"} {
		_, err := ParseVersion(bad)
		require.ErrorIs(t, err, ErrInvalid, bad)
	}
}

// openChallenge is the client's half.
func openChallenge(t *testing.T, key *rsa.PrivateKey, challenge []byte, digest [32]byte) []byte {
	t.Helper()
	plain, err := rsa.DecryptOAEP(sha256.New(), nil, key, challenge, nil)
	require.NoError(t, err)
	prefix := append([]byte("concord-upgrade-challenge-v1\x00"), digest[:]...)
	require.True(t, bytes.HasPrefix(plain, prefix))
	require.Len(t, plain, len(prefix)+32)
	return plain[len(prefix):]
}

func TestUpgradeRoundTrip(t *testing.T) {
	k, err := NewKeys("server secret", testSyntheticKey)
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	require.NoError(t, err)
	digest := TicketDigest([]byte("ticket"))
	short, err := rsa.GenerateKey(rand.Reader, 2048) // #nosec G403 -- the size that Challenge must refuse.
	require.NoError(t, err)
	for _, bad := range []*rsa.PublicKey{nil, {}, &short.PublicKey} {
		_, err = k.Challenge(bad, digest)
		require.ErrorIs(t, err, ErrInvalid)
	}
	challenge, err := k.Challenge(&key.PublicKey, digest)
	require.NoError(t, err)
	secret := openChallenge(t, key, challenge, digest)

	// The plaintext has the corpus layout.
	base := vectors(t, "upgrade-challenge")[0]
	require.Equal(t, "accept", base.Expect.Verdict)
	want := decode(t, text(t, base.Input, "challenge_b64"))
	baseDigest := TicketDigest(decode(t, text(t, base.Input, "ticket_b64")))
	require.Equal(t, want, challengePlaintext(baseDigest, decode(t, text(t, base.Expect.Outputs, "secret_b64"))))

	submission := sha256.Sum256([]byte("submission"))
	proof := upgradeProof(secret, digest, submission)
	require.True(t, k.VerifyUpgradeProof(proof, digest, submission))
	require.False(t, k.VerifyUpgradeProof(proof, digest, sha256.Sum256([]byte("other"))))
	require.False(t, k.VerifyUpgradeProof(proof, TicketDigest([]byte("other")), submission))
	require.False(t, k.VerifyUpgradeProof(nil, digest, submission))

	other, err := NewKeys("other secret", testSyntheticKey)
	require.NoError(t, err)
	require.False(t, other.VerifyUpgradeProof(proof, digest, submission))
	require.NotEqual(t, k.ReplayMarker(submission), other.ReplayMarker(submission))
	require.NotEqual(t, submission[:], k.ReplayMarker(submission))
}

func TestSyntheticValuesAreStableAndSeparate(t *testing.T) {
	const realm = "11111111-1111-4111-8111-111111111111"
	k, err := NewKeys("server secret", testSyntheticKey)
	require.NoError(t, err)
	d := k.SyntheticDescriptor(realm, "a@example.invalid")
	require.Equal(t, d, k.SyntheticDescriptor(realm, "a@example.invalid"))
	_, err = ParseDescriptor(d.String(), realm)
	require.NoError(t, err)

	// Two spellings of one address must differ, as they do for a real account.
	require.NotEqual(t, d, k.SyntheticDescriptor(realm, "A@example.invalid"))
	require.NotEqual(t, k.SyntheticLegacySalt("a@example.invalid"), k.SyntheticLegacySalt("A@example.invalid"))
	b := k.SyntheticDescriptor(realm, "b@example.invalid")
	require.NotEqual(t, d.Subject, b.Subject)
	require.NotEqual(t, d.Salt, b.Salt)
	legacy := k.SyntheticLegacySalt("a@example.invalid")
	require.Len(t, legacy, 16)
	require.NotEqual(t, d.Salt[:], legacy)
	require.NotEqual(t, d.Subject[:16], legacy)
}

var testSyntheticKey = bytes.Repeat([]byte{7}, 32)

func TestNewKeys(t *testing.T) {
	k, err := NewKeys("server secret", testSyntheticKey)
	require.NoError(t, err)
	require.NotEqual(t, k.upgrade, k.replay)
	for _, key := range [][]byte{nil, testSyntheticKey[:31], append(testSyntheticKey[:32:32], 7)} {
		_, err = NewKeys("server secret", key)
		require.ErrorIs(t, err, ErrInvalid)
	}
	k, err = NewKeys("", testSyntheticKey)
	require.ErrorIs(t, err, ErrInvalid)

	// Keys that hold no key make no value at all.
	require.Equal(t, Keys{}, k)
	require.Panics(t, func() { k.VerifyUpgradeProof(nil, [32]byte{}, [32]byte{}) })
	require.Panics(t, func() { k.ReplayMarker([32]byte{}) })
	require.Panics(t, func() { k.SyntheticLegacySalt("a@example.invalid") })
	require.Panics(t, func() { k.SyntheticDescriptor("", "a@example.invalid") })
}
