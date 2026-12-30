package reportcontract

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testReporterID = "11111111-1111-4111-8111-111111111111"
	testContextID  = "22222222-2222-4222-8222-222222222222"
	testTargetID   = "33333333-3333-4333-8333-333333333333"
	testMessageID  = "44444444-4444-4444-8444-444444444444"
	testAuthorID   = "55555555-5555-4555-8555-555555555555"
	testNonce      = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	testSHA256A    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testSHA256B    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testSHA256C    = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func validEnvelope() Envelope {
	return Envelope{
		CanonicalVersion: CanonicalVersion,
		ReporterID:       testReporterID,
		ContextType:      ContextChannel,
		ContextID:        testContextID,
		TargetUserID:     testTargetID,
		Category:         CategoryHarassment,
		Nonce:            testNonce,
		Timestamp:        1750000000,
		KeyVersion:       1,
		ClientVersion:    "0.2.0",
		MessageDigests: []DigestRef{
			{ID: testMessageID, SHA256: testSHA256A},
		},
		ScreenshotDigests: []DigestRef{
			{ID: "66666666-6666-4666-8666-666666666666", SHA256: testSHA256B},
		},
	}
}

func validMessageEvidence() MessageEvidence {
	return MessageEvidence{
		MessageID:  testMessageID,
		AuthorID:   testAuthorID,
		CreatedAt:  "2026-06-15T12:34:56Z",
		KeyVersion: 3,
		Plaintext:  "hello",
	}
}

func TestContextType_Valid(t *testing.T) {
	for _, valid := range []ContextType{
		ContextChannel,
		ContextDM,
		ContextUser,
		ContextServer,
	} {
		assert.True(t, valid.Valid(), "expected %q to be valid", valid)
	}

	for _, invalid := range []ContextType{
		"",
		"guild",
		"CHANNEL",
		"channel ",
		"voice",
	} {
		assert.False(t, invalid.Valid(), "expected %q to be invalid", invalid)
	}
}

func TestCategory_Valid(t *testing.T) {
	for _, valid := range []Category{
		CategoryNSFWLabelingFailure,
		CategoryCSAM,
		CategoryChildExploitationGrooming,
		CategoryNonConsensualIntimate,
		CategoryHumanTrafficking,
		CategoryTerrorismViolentExtremism,
		CategoryCredibleThreatViolence,
		CategoryIllegalServicesMarkets,
		CategoryHarassment,
		CategoryHateSpeech,
		CategoryDoxxing,
		CategoryImpersonation,
		CategorySpamAutomation,
	} {
		assert.True(t, valid.Valid(), "expected %q to be valid", valid)
	}

	for _, invalid := range []Category{
		"",
		"other",
		"HARASSMENT",
		"harassment ",
		"spam",
	} {
		assert.False(t, invalid.Valid(), "expected %q to be invalid", invalid)
	}
}

func TestMessageEvidence_Validate(t *testing.T) {
	assert.NoError(t, validMessageEvidence().Validate())

	emptyPlaintext := validMessageEvidence()
	emptyPlaintext.Plaintext = ""
	assert.NoError(t, emptyPlaintext.Validate())

	utf8Plaintext := validMessageEvidence()
	utf8Plaintext.Plaintext = "café ☕"
	assert.NoError(t, utf8Plaintext.Validate())

	cases := map[string]struct {
		mut     func(*MessageEvidence)
		wantErr error
	}{
		"empty message_id": {
			mut:     func(m *MessageEvidence) { m.MessageID = "" },
			wantErr: ErrBadMessageID,
		},
		"bad message_id": {
			mut:     func(m *MessageEvidence) { m.MessageID = "not-a-uuid" },
			wantErr: ErrBadMessageID,
		},
		"uppercase message_id": {
			mut:     func(m *MessageEvidence) { m.MessageID = strings.ToUpper(testMessageID[:35]) + "A" },
			wantErr: ErrBadMessageID,
		},
		"empty author_id": {
			mut:     func(m *MessageEvidence) { m.AuthorID = "" },
			wantErr: ErrBadAuthorID,
		},
		"bad author_id": {
			mut:     func(m *MessageEvidence) { m.AuthorID = "not-a-uuid" },
			wantErr: ErrBadAuthorID,
		},
		"uppercase author_id": {
			mut:     func(m *MessageEvidence) { m.AuthorID = "55555555-5555-4555-8555-55555555555A" },
			wantErr: ErrBadAuthorID,
		},
		"empty created_at": {
			mut:     func(m *MessageEvidence) { m.CreatedAt = "" },
			wantErr: ErrBadCreatedAt,
		},
		"non-UTC offset created_at": {
			mut:     func(m *MessageEvidence) { m.CreatedAt = "2026-06-15T12:34:56+00:00" },
			wantErr: ErrBadCreatedAt,
		},
		"timezone offset created_at": {
			mut:     func(m *MessageEvidence) { m.CreatedAt = "2026-06-15T07:34:56-05:00" },
			wantErr: ErrBadCreatedAt,
		},
		"fractional seconds created_at": {
			mut:     func(m *MessageEvidence) { m.CreatedAt = "2026-06-15T12:34:56.000Z" },
			wantErr: ErrBadCreatedAt,
		},
		"malformed created_at": {
			mut:     func(m *MessageEvidence) { m.CreatedAt = "2026-13-45T99:99:99Z" },
			wantErr: ErrBadCreatedAt,
		},
		"zero key_version": {
			mut:     func(m *MessageEvidence) { m.KeyVersion = 0 },
			wantErr: ErrBadKeyVersion,
		},
		"negative key_version": {
			mut:     func(m *MessageEvidence) { m.KeyVersion = -1 },
			wantErr: ErrBadKeyVersion,
		},
		"invalid UTF-8 plaintext": {
			mut:     func(m *MessageEvidence) { m.Plaintext = string([]byte{0xff, 0xfe, 0xfd}) },
			wantErr: ErrBadPlaintext,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m := validMessageEvidence()
			tc.mut(&m)
			err := m.Validate()
			assert.ErrorIs(t, err, tc.wantErr)
			_, cErr := m.CanonicalMessageDigestBytes()
			assert.ErrorIs(t, cErr, tc.wantErr)
			_, dErr := m.ComputeMessageDigest()
			assert.ErrorIs(t, dErr, tc.wantErr)
		})
	}
}

func TestMessageEvidence_CanonicalBytesAndComputeDigest(t *testing.T) {
	m := validMessageEvidence()
	got, err := m.CanonicalMessageDigestBytes()
	require.NoError(t, err)
	require.NotEmpty(t, got)
	assert.NotEqual(t, byte('\n'), got[len(got)-1], "msg-digest/v1 must have no trailing newline")

	// SHA-256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
	want := "msg-digest/v1\n" +
		testMessageID + "\n" +
		testAuthorID + "\n" +
		"2026-06-15T12:34:56Z\n" +
		"3\n" +
		"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	assert.Equal(t, want, string(got))

	digest, err := m.ComputeMessageDigest()
	require.NoError(t, err)
	expectedSum := sha256.Sum256(got)
	assert.Equal(t, hex.EncodeToString(expectedSum[:]), digest)
	assert.Regexp(t, `^[0-9a-f]{64}$`, digest)
}

func TestEnvelope_CanonicalBytes_ExactFormat(t *testing.T) {
	env := validEnvelope()
	got, err := env.CanonicalBytes()
	require.NoError(t, err)
	require.NotEmpty(t, got)
	assert.NotEqual(t, byte('\n'), got[len(got)-1], "report/v1 must have no trailing newline")

	want := "report/v1\n" +
		"canonical_version=1\n" +
		"reporter_id=" + testReporterID + "\n" +
		"context_type=channel\n" +
		"context_id=" + testContextID + "\n" +
		"target_user_id=" + testTargetID + "\n" +
		"category=harassment\n" +
		"nonce=" + testNonce + "\n" +
		"timestamp=1750000000\n" +
		"key_version=1\n" +
		"client_version=0.2.0\n" +
		"message_digests=" + testMessageID + ":" + testSHA256A + "\n" +
		"screenshot_digests=66666666-6666-4666-8666-666666666666:" + testSHA256B
	assert.Equal(t, want, string(got))
}

func TestEnvelope_CanonicalBytes_EmptyTargetAndDigestsUseNone(t *testing.T) {
	env := validEnvelope()
	env.TargetUserID = ""
	env.MessageDigests = nil
	env.ScreenshotDigests = []DigestRef{}

	got, err := env.CanonicalBytes()
	require.NoError(t, err)
	assert.NotEqual(t, byte('\n'), got[len(got)-1])

	want := "report/v1\n" +
		"canonical_version=1\n" +
		"reporter_id=" + testReporterID + "\n" +
		"context_type=channel\n" +
		"context_id=" + testContextID + "\n" +
		"target_user_id=none\n" +
		"category=harassment\n" +
		"nonce=" + testNonce + "\n" +
		"timestamp=1750000000\n" +
		"key_version=1\n" +
		"client_version=0.2.0\n" +
		"message_digests=none\n" +
		"screenshot_digests=none"
	assert.Equal(t, want, string(got))
}

func TestEnvelope_CanonicalBytes_SortsCopiesWithoutMutatingCallerSlices(t *testing.T) {
	idA := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	idB := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	idC := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	scrA := "11111111-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	scrB := "22222222-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	env := validEnvelope()
	env.MessageDigests = []DigestRef{
		{ID: idC, SHA256: testSHA256C},
		{ID: idA, SHA256: testSHA256A},
		{ID: idB, SHA256: testSHA256B},
	}
	env.ScreenshotDigests = []DigestRef{
		{ID: scrB, SHA256: testSHA256B},
		{ID: scrA, SHA256: testSHA256A},
	}

	got, err := env.CanonicalBytes()
	require.NoError(t, err)
	text := string(got)
	assert.Contains(t, text, "message_digests="+idA+":"+testSHA256A+","+idB+":"+testSHA256B+","+idC+":"+testSHA256C+"\n")
	assert.True(t, strings.HasSuffix(text, "screenshot_digests="+scrA+":"+testSHA256A+","+scrB+":"+testSHA256B))

	// Caller slices must keep their exact input order.
	assert.Equal(t, []string{idC, idA, idB}, []string{
		env.MessageDigests[0].ID,
		env.MessageDigests[1].ID,
		env.MessageDigests[2].ID,
	})
	assert.Equal(t, []string{scrB, scrA}, []string{
		env.ScreenshotDigests[0].ID,
		env.ScreenshotDigests[1].ID,
	})
}

func TestEnvelope_Validate_DigestCardinalityAndDuplicates(t *testing.T) {
	makeRefs := func(n int) []DigestRef {
		refs := make([]DigestRef, n)
		for i := range n {
			refs[i] = DigestRef{
				ID:     fmt.Sprintf("%08x-0000-4000-8000-000000000000", i+1),
				SHA256: testSHA256A,
			}
		}
		return refs
	}

	t.Run("accepts exact maximum message and screenshot digests", func(t *testing.T) {
		env := validEnvelope()
		env.MessageDigests = makeRefs(MaxMessageDigests)
		env.ScreenshotDigests = makeRefs(MaxScreenshotDigests)
		assert.NoError(t, env.Validate())
	})

	t.Run("rejects >50 message digests", func(t *testing.T) {
		env := validEnvelope()
		env.MessageDigests = makeRefs(MaxMessageDigests + 1)
		assert.ErrorIs(t, env.Validate(), ErrBadDigestList)
	})

	t.Run("rejects >4 screenshot digests", func(t *testing.T) {
		env := validEnvelope()
		env.ScreenshotDigests = makeRefs(MaxScreenshotDigests + 1)
		assert.ErrorIs(t, env.Validate(), ErrBadDigestList)
	})

	t.Run("rejects duplicate message digest IDs", func(t *testing.T) {
		env := validEnvelope()
		env.MessageDigests = []DigestRef{
			{ID: testMessageID, SHA256: testSHA256A},
			{ID: testMessageID, SHA256: testSHA256B},
		}
		assert.ErrorIs(t, env.Validate(), ErrBadDigestList)
	})

	t.Run("rejects duplicate screenshot digest IDs", func(t *testing.T) {
		env := validEnvelope()
		env.ScreenshotDigests = []DigestRef{
			{ID: testMessageID, SHA256: testSHA256A},
			{ID: testMessageID, SHA256: testSHA256A},
		}
		assert.ErrorIs(t, env.Validate(), ErrBadDigestList)
	})
}

func TestEnvelope_Validate_RejectsBadFields(t *testing.T) {
	cases := map[string]struct {
		mut     func(*Envelope)
		wantErr error
	}{
		"canonical_version 0": {
			mut:     func(e *Envelope) { e.CanonicalVersion = 0 },
			wantErr: ErrBadCanonicalVer,
		},
		"canonical_version 2": {
			mut:     func(e *Envelope) { e.CanonicalVersion = 2 },
			wantErr: ErrBadCanonicalVer,
		},
		"bad reporter_id": {
			mut:     func(e *Envelope) { e.ReporterID = "not-a-uuid" },
			wantErr: ErrBadReporterID,
		},
		"uppercase reporter_id": {
			mut:     func(e *Envelope) { e.ReporterID = "11111111-1111-4111-8111-11111111111A" },
			wantErr: ErrBadReporterID,
		},
		"bad context_type": {
			mut:     func(e *Envelope) { e.ContextType = "unknown" },
			wantErr: ErrBadContextType,
		},
		"bad context_id": {
			mut:     func(e *Envelope) { e.ContextID = "bad" },
			wantErr: ErrBadContextID,
		},
		"uppercase context_id": {
			mut:     func(e *Envelope) { e.ContextID = "22222222-2222-4222-8222-22222222222A" },
			wantErr: ErrBadContextID,
		},
		"bad target_user_id": {
			mut:     func(e *Envelope) { e.TargetUserID = "bad-target" },
			wantErr: ErrBadTargetUserID,
		},
		"uppercase target_user_id": {
			mut:     func(e *Envelope) { e.TargetUserID = "33333333-3333-4333-8333-33333333333A" },
			wantErr: ErrBadTargetUserID,
		},
		"bad category": {
			mut:     func(e *Envelope) { e.Category = "not_a_category" },
			wantErr: ErrBadCategory,
		},
		"short nonce": {
			mut:     func(e *Envelope) { e.Nonce = "abcd" },
			wantErr: ErrBadNonce,
		},
		"uppercase nonce": {
			mut:     func(e *Envelope) { e.Nonce = strings.ToUpper(testNonce) },
			wantErr: ErrBadNonce,
		},
		"non-hex nonce": {
			mut:     func(e *Envelope) { e.Nonce = "zz" + testNonce[2:] },
			wantErr: ErrBadNonce,
		},
		"zero timestamp": {
			mut:     func(e *Envelope) { e.Timestamp = 0 },
			wantErr: ErrBadTimestamp,
		},
		"negative timestamp": {
			mut:     func(e *Envelope) { e.Timestamp = -5 },
			wantErr: ErrBadTimestamp,
		},
		"zero key_version": {
			mut:     func(e *Envelope) { e.KeyVersion = 0 },
			wantErr: ErrBadKeyVersion,
		},
		"negative key_version": {
			mut:     func(e *Envelope) { e.KeyVersion = -1 },
			wantErr: ErrBadKeyVersion,
		},
		"empty client_version": {
			mut:     func(e *Envelope) { e.ClientVersion = "" },
			wantErr: ErrBadClientVersion,
		},
		"oversize client_version": {
			mut:     func(e *Envelope) { e.ClientVersion = strings.Repeat("a", 33) },
			wantErr: ErrBadClientVersion,
		},
		"newline in client_version": {
			mut:     func(e *Envelope) { e.ClientVersion = "0.2\n0" },
			wantErr: ErrBadClientVersion,
		},
		"equals in client_version": {
			mut:     func(e *Envelope) { e.ClientVersion = "0=2" },
			wantErr: ErrBadClientVersion,
		},
		"space in client_version": {
			mut:     func(e *Envelope) { e.ClientVersion = "0.2 0" },
			wantErr: ErrBadClientVersion,
		},
		"uppercase message digest UUID": {
			mut: func(e *Envelope) {
				e.MessageDigests = []DigestRef{{ID: "44444444-4444-4444-8444-44444444444A", SHA256: testSHA256A}}
			},
			wantErr: ErrBadDigestList,
		},
		"bad message digest sha256": {
			mut: func(e *Envelope) {
				e.MessageDigests = []DigestRef{{ID: testMessageID, SHA256: "short"}}
			},
			wantErr: ErrBadDigestList,
		},
		"uppercase screenshot digest sha256": {
			mut: func(e *Envelope) {
				e.ScreenshotDigests = []DigestRef{{ID: testMessageID, SHA256: strings.ToUpper(testSHA256A)}}
			},
			wantErr: ErrBadDigestList,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := validEnvelope()
			tc.mut(&env)
			assert.ErrorIs(t, env.Validate(), tc.wantErr)
			_, err := env.CanonicalBytes()
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}
