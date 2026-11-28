package authoritycredential

import (
	"crypto/elliptic"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// requireRule asserts a malformed error that names exactly this rule.
func requireRule(t *testing.T, err error, rule string) {
	t.Helper()
	require.ErrorIs(t, err, ErrMalformed)
	require.ErrorContains(t, err, "malformed: "+rule)
}

func fixtureDigest(start byte) [48]byte {
	var out [48]byte
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func fixturePublication() CredentialPublication {
	return CredentialPublication{
		RealmID:                  "11111111-1111-4111-8111-111111111111",
		AccountID:                "22222222-2222-4222-8222-222222222222",
		Protocol:                 ProtocolLegacy,
		CredentialGeneration:     7,
		PublicationSequence:      1,
		CredentialEpochDigest:    fixtureDigest(1),
		TransitionRequestDigest:  fixtureDigest(49),
		AuthorityChainSequence:   3,
		AuthorityChainHeadDigest: fixtureDigest(97),
		IssuedAtMs:               1_700_000_000_000,
	}
}

func fixtureEvidence(publication CredentialPublication) CredentialPublicationEvidence {
	digest, err := PublicationDigest(publication)
	if err != nil {
		panic(err)
	}
	return CredentialPublicationEvidence{
		PublicationDigest:               digest,
		DirectoryAdapterID:              "akd-v0.13",
		RealmID:                         publication.RealmID,
		AccountID:                       publication.AccountID,
		LookupProofDigest:               fixtureDigest(11),
		HistoryOrConsistencyProofDigest: fixtureDigest(59),
		CheckpointDigest:                fixtureDigest(107),
		CheckpointSize:                  9,
		CheckpointIssuedAtMs:            1_700_000_000_001,
		ObserverQuorumDigest:            fixtureDigest(155),
		ObservedAtMs:                    1_700_000_000_002,
		ValidUntilMs:                    1_700_000_300_002,
	}
}

func fixtureStatus(publication CredentialPublication, evidence CredentialPublicationEvidence, challenge [32]byte) LegacyCredentialStatus {
	publicationDigest, err := PublicationDigest(publication)
	if err != nil {
		panic(err)
	}
	evidenceDigest, err := EvidenceDigest(evidence)
	if err != nil {
		panic(err)
	}
	return LegacyCredentialStatus{
		RealmID:                   publication.RealmID,
		AccountID:                 publication.AccountID,
		Protocol:                  ProtocolLegacy,
		CredentialGeneration:      publication.CredentialGeneration,
		PublicationSequence:       publication.PublicationSequence,
		IssuedAtMs:                1_700_000_000_010,
		ValidUntilMs:              1_700_000_300_010,
		PublicationDigest:         publicationDigest,
		PublicationEvidenceDigest: evidenceDigest,
		Challenge:                 challenge,
		DelegationGeneration:      2,
		DelegationSerial:          4,
	}
}

// successorOf builds a publication that satisfies every successor rule except
// the protocol and generation the caller chooses.
func successorOf(t *testing.T, previous CredentialPublication, protocol CredentialProtocol, generation uint64) CredentialPublication {
	t.Helper()
	digest, err := PublicationDigest(previous)
	require.NoError(t, err)
	next := previous
	next.Protocol = protocol
	next.CredentialGeneration = generation
	next.PublicationSequence = previous.PublicationSequence + 1
	next.PreviousPublicationDigest = OptionalDigest{Present: true, Value: digest}
	next.DescriptorDigest = OptionalDigest{}
	if protocol != ProtocolLegacy {
		next.DescriptorDigest = OptionalDigest{Present: true, Value: fixtureDigest(201)}
	}
	return next
}

func TestCanonicalRoundTripsAndStaticBindings(t *testing.T) {
	publication := fixturePublication()
	evidence := fixtureEvidence(publication)
	var challenge [32]byte
	for i := range challenge {
		challenge[i] = byte(i)
	}
	status := fixtureStatus(publication, evidence, challenge)

	publicationRaw, err := publication.Encode()
	require.NoError(t, err)
	decodedPublication, err := DecodePublication(publicationRaw)
	require.NoError(t, err)
	require.Equal(t, publication, decodedPublication)

	evidenceRaw, err := evidence.Encode()
	require.NoError(t, err)
	decodedEvidence, err := DecodeEvidenceCarrier(evidenceRaw)
	require.NoError(t, err)
	require.Equal(t, evidence, decodedEvidence)

	statusRaw, err := status.Encode()
	require.NoError(t, err)
	decodedStatus, err := DecodeLegacyStatus(statusRaw)
	require.NoError(t, err)
	require.Equal(t, status, decodedStatus)
	require.NoError(t, CheckStaticStatusBindings(status, publication, evidence, challenge))
}

func TestCodecRejectsNonCanonicalAndMismatchedInputs(t *testing.T) {
	publication := fixturePublication()
	raw, err := publication.Encode()
	require.NoError(t, err)
	_, err = DecodePublication(append([]byte(" "), raw...))
	requireRule(t, err, "encoding")
	_, err = DecodePublication(append(append([]byte{}, raw...), []byte("[]")...))
	requireRule(t, err, "trailing")

	publication.Protocol = ProtocolSplitAuthWrap
	_, err = publication.Encode()
	requireRule(t, err, "split descriptor")

	publication = fixturePublication()
	evidence := fixtureEvidence(publication)
	var challenge [32]byte
	status := fixtureStatus(publication, evidence, challenge)
	status.Challenge[0] = 1
	requireRule(t, CheckStaticStatusBindings(status, publication, evidence, challenge), "status binding")
	status = fixtureStatus(publication, evidence, challenge)
	status.ValidUntilMs--
	_, err = status.Encode()
	requireRule(t, err, "status lifetime")
	status = fixtureStatus(publication, evidence, challenge)
	status.DelegationGeneration = 0
	_, err = status.Encode()
	require.NoError(t, err)
}

func TestPublicationSuccessorRules(t *testing.T) {
	previous := fixturePublication()
	digest, err := PublicationDigest(previous)
	require.NoError(t, err)
	next := previous
	next.PublicationSequence = 2
	next.PreviousPublicationDigest = OptionalDigest{Present: true, Value: digest}
	next.CredentialGeneration = previous.CredentialGeneration + 1
	require.NoError(t, CheckPublicationSuccessor(previous, next))

	next.PublicationSequence = 3
	requireRule(t, CheckPublicationSuccessor(previous, next), "successor sequence")
	next.PublicationSequence = 2
	next.Protocol = ProtocolSplitAuthWrap
	requireRule(t, CheckPublicationSuccessor(previous, next), "split descriptor")
	next.Protocol = ProtocolSplitPending
	next.DescriptorDigest = OptionalDigest{Present: true, Value: fixtureDigest(201)}
	require.NoError(t, CheckPublicationSuccessor(previous, next))

	previous.CredentialGeneration = maxSafeInt
	digest, err = PublicationDigest(previous)
	require.NoError(t, err)
	next = previous
	next.PublicationSequence = 2
	next.PreviousPublicationDigest = OptionalDigest{Present: true, Value: digest}
	next.Protocol = ProtocolSplitPending
	next.DescriptorDigest = OptionalDigest{Present: true, Value: fixtureDigest(201)}
	requireRule(t, CheckPublicationSuccessor(previous, next), "split pending generation")
}

func TestPublicationSuccessorProtocolPaths(t *testing.T) {
	legacy := fixturePublication()
	legacyDigest, err := PublicationDigest(legacy)
	require.NoError(t, err)

	pending := legacy
	pending.Protocol = ProtocolSplitPending
	pending.CredentialGeneration++
	pending.PublicationSequence++
	pending.PreviousPublicationDigest = OptionalDigest{Present: true, Value: legacyDigest}
	pending.DescriptorDigest = OptionalDigest{Present: true, Value: fixtureDigest(201)}
	require.NoError(t, CheckPublicationSuccessor(legacy, pending))

	pendingDigest, err := PublicationDigest(pending)
	require.NoError(t, err)
	authWrap := pending
	authWrap.Protocol = ProtocolSplitAuthWrap
	authWrap.PublicationSequence++
	authWrap.PreviousPublicationDigest = OptionalDigest{Present: true, Value: pendingDigest}
	require.NoError(t, CheckPublicationSuccessor(pending, authWrap))

	authWrapDigest, err := PublicationDigest(authWrap)
	require.NoError(t, err)
	rotated := authWrap
	rotated.CredentialGeneration++
	rotated.PublicationSequence++
	rotated.PreviousPublicationDigest = OptionalDigest{Present: true, Value: authWrapDigest}
	require.NoError(t, CheckPublicationSuccessor(authWrap, rotated))

	// A legacy publication cannot carry the split descriptor it inherited.
	rotated.Protocol = ProtocolLegacy
	requireRule(t, CheckPublicationSuccessor(authWrap, rotated), "legacy descriptor")
	// Without the descriptor, the downgrade reaches the transition rule.
	rotated.DescriptorDigest = OptionalDigest{}
	requireRule(t, CheckPublicationSuccessor(authWrap, rotated), "split generation")
	requireRule(t, checkProtocolTransition(CredentialPublication{Protocol: CredentialProtocol("unknown")}, rotated), "protocol")
}

func TestPublicationSuccessorProtocolTransitionRules(t *testing.T) {
	legacy := fixturePublication()
	pending := successorOf(t, legacy, ProtocolSplitPending, legacy.CredentialGeneration+1)
	require.NoError(t, CheckPublicationSuccessor(legacy, pending))
	authWrap := successorOf(t, pending, ProtocolSplitAuthWrap, pending.CredentialGeneration)
	require.NoError(t, CheckPublicationSuccessor(pending, authWrap))

	cases := []struct {
		name     string
		previous CredentialPublication
		protocol CredentialProtocol
		gen      uint64
		rule     string
	}{
		{"legacy to split-auth-wrap skips the fence", legacy, ProtocolSplitAuthWrap, legacy.CredentialGeneration + 1, "legacy transition"},
		{"legacy to legacy at the same generation", legacy, ProtocolLegacy, legacy.CredentialGeneration, "legacy generation"},
		{"legacy to legacy at a lower generation", legacy, ProtocolLegacy, legacy.CredentialGeneration - 1, "legacy generation"},
		{"legacy to split-pending at the same generation", legacy, ProtocolSplitPending, legacy.CredentialGeneration, "split pending generation"},
		{"legacy to split-pending skipping a generation", legacy, ProtocolSplitPending, legacy.CredentialGeneration + 2, "split pending generation"},
		{"split-pending to split-auth-wrap at a higher generation", pending, ProtocolSplitAuthWrap, pending.CredentialGeneration + 1, "split pending transition"},
		{"split-pending to split-auth-wrap at a lower generation", pending, ProtocolSplitAuthWrap, pending.CredentialGeneration - 1, "split pending transition"},
		{"split-pending to split-pending", pending, ProtocolSplitPending, pending.CredentialGeneration, "split pending transition"},
		{"split-pending back to legacy", pending, ProtocolLegacy, pending.CredentialGeneration + 1, "split pending transition"},
		{"split-auth-wrap at the same generation", authWrap, ProtocolSplitAuthWrap, authWrap.CredentialGeneration, "split generation"},
		{"split-auth-wrap at a lower generation", authWrap, ProtocolSplitAuthWrap, authWrap.CredentialGeneration - 1, "split generation"},
		{"split-auth-wrap back to split-pending", authWrap, ProtocolSplitPending, authWrap.CredentialGeneration + 1, "split generation"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := successorOf(t, tc.previous, tc.protocol, tc.gen)
			requireRule(t, CheckPublicationSuccessor(tc.previous, next), tc.rule)
		})
	}
}

func TestPublicationSuccessorRejectsEveryStaticRelationshipMismatch(t *testing.T) {
	previous := fixturePublication()
	previousDigest, err := PublicationDigest(previous)
	require.NoError(t, err)
	next := previous
	next.PublicationSequence++
	next.CredentialGeneration++
	next.PreviousPublicationDigest = OptionalDigest{Present: true, Value: previousDigest}
	require.NoError(t, CheckPublicationSuccessor(previous, next))

	next.RealmID = "33333333-3333-4333-8333-333333333333"
	requireRule(t, CheckPublicationSuccessor(previous, next), "successor identity")
	next.RealmID = previous.RealmID
	next.AccountID = "44444444-4444-4444-8444-444444444444"
	requireRule(t, CheckPublicationSuccessor(previous, next), "successor identity")
	next.AccountID = previous.AccountID
	next.PreviousPublicationDigest.Value[0] ^= 1
	requireRule(t, CheckPublicationSuccessor(previous, next), "successor predecessor")
	next.PreviousPublicationDigest.Value = previousDigest
	next.AuthorityChainHeadDigest[0] ^= 1
	requireRule(t, CheckPublicationSuccessor(previous, next), "authority chain")
	next.AuthorityChainHeadDigest = previous.AuthorityChainHeadDigest
	next.AuthorityChainSequence--
	requireRule(t, CheckPublicationSuccessor(previous, next), "authority chain")

	requireRule(t, checkSplitPendingTransition(previous, next), "split pending transition")
	requireRule(t, checkSplitAuthWrapTransition(previous, next), "split generation")
}

func TestStaticStatusBindingsRejectEachClause(t *testing.T) {
	publication := fixturePublication()
	evidence := fixtureEvidence(publication)
	var challenge [32]byte
	status := fixtureStatus(publication, evidence, challenge)
	require.NoError(t, CheckStaticStatusBindings(status, publication, evidence, challenge))

	pending := publication
	pending.Protocol = ProtocolSplitPending
	pending.DescriptorDigest = OptionalDigest{Present: true, Value: fixtureDigest(201)}
	pendingEvidence := fixtureEvidence(pending)

	otherRealm := publication
	otherRealm.RealmID = "33333333-3333-4333-8333-333333333333"
	otherAccount := publication
	otherAccount.AccountID = "44444444-4444-4444-8444-444444444444"
	evidenceOtherRealm := evidence
	evidenceOtherRealm.RealmID = otherRealm.RealmID
	evidenceOtherAccount := evidence
	evidenceOtherAccount.AccountID = otherAccount.AccountID
	statusOtherGeneration := status
	statusOtherGeneration.CredentialGeneration++
	statusOtherSequence := status
	statusOtherSequence.PublicationSequence++
	statusWrongPublication := status
	statusWrongPublication.PublicationDigest[0] ^= 1
	statusWrongEvidence := status
	statusWrongEvidence.PublicationEvidenceDigest[0] ^= 1
	evidenceWrongPublication := evidence
	evidenceWrongPublication.PublicationDigest[0] ^= 1
	otherChallenge := challenge
	otherChallenge[0] = 1

	cases := []struct {
		name        string
		status      LegacyCredentialStatus
		publication CredentialPublication
		evidence    CredentialPublicationEvidence
		challenge   [32]byte
		rule        string
	}{
		{"publication protocol is not legacy", fixtureStatus(pending, pendingEvidence, challenge), pending, pendingEvidence, challenge, "status binding"},
		{"publication realm", status, otherRealm, evidence, challenge, "status binding"},
		{"publication account", status, otherAccount, evidence, challenge, "status binding"},
		{"credential generation", statusOtherGeneration, publication, evidence, challenge, "status binding"},
		{"publication sequence", statusOtherSequence, publication, evidence, challenge, "status binding"},
		{"evidence realm", status, publication, evidenceOtherRealm, challenge, "status binding"},
		{"evidence account", status, publication, evidenceOtherAccount, challenge, "status binding"},
		{"challenge", status, publication, evidence, otherChallenge, "status binding"},
		{"status publication digest", statusWrongPublication, publication, evidence, challenge, "status digest"},
		{"status evidence digest", statusWrongEvidence, publication, evidence, challenge, "status digest"},
		{"evidence publication digest with re-derived status", fixtureStatus(publication, evidenceWrongPublication, challenge), publication, evidenceWrongPublication, challenge, "status digest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireRule(t, CheckStaticStatusBindings(tc.status, tc.publication, tc.evidence, tc.challenge), tc.rule)
		})
	}

	invalidStatus := status
	invalidStatus.DelegationSerial = 0
	requireRule(t, CheckStaticStatusBindings(invalidStatus, publication, evidence, challenge), "status fields")
	invalidPublication := publication
	invalidPublication.PublicationSequence = 0
	requireRule(t, CheckStaticStatusBindings(status, invalidPublication, evidence, challenge), "publication fields")
	invalidEvidence := evidence
	invalidEvidence.DirectoryAdapterID = ""
	requireRule(t, CheckStaticStatusBindings(status, publication, invalidEvidence, challenge), "evidence adapter")
}

func TestStaticStatusBindingsAndEncodingFailClosed(t *testing.T) {
	publication := fixturePublication()
	evidence := fixtureEvidence(publication)
	challenge := [32]byte{}
	status := fixtureStatus(publication, evidence, challenge)

	status.RealmID = "33333333-3333-4333-8333-333333333333"
	requireRule(t, CheckStaticStatusBindings(status, publication, evidence, challenge), "status binding")
	status = fixtureStatus(publication, evidence, challenge)
	evidence.PublicationDigest = fixtureDigest(200)
	requireRule(t, CheckStaticStatusBindings(status, publication, evidence, challenge), "status digest")

	invalidEvidence := fixtureEvidence(publication)
	invalidEvidence.RealmID = "not-a-uuid"
	_, err := invalidEvidence.Encode()
	requireRule(t, err, "evidence fields")
	_, err = digestRaw(nil, errors.New("encode failed"))
	require.Error(t, err)
}

func TestValidationRejectsMalformedFields(t *testing.T) {
	publication := fixturePublication()
	publicationCases := []struct {
		name  string
		value CredentialPublication
		rule  string
	}{
		{"realm is not a uuid", func() CredentialPublication { value := publication; value.RealmID = "not-a-uuid"; return value }(), "publication fields"},
		{"sequence zero", func() CredentialPublication { value := publication; value.PublicationSequence = 0; return value }(), "publication fields"},
		{"legacy with descriptor", func() CredentialPublication {
			value := publication
			value.DescriptorDigest = OptionalDigest{Present: true, Value: fixtureDigest(1)}
			return value
		}(), "legacy descriptor"},
		{"split without descriptor", func() CredentialPublication {
			value := publication
			value.Protocol = ProtocolSplitPending
			return value
		}(), "split descriptor"},
		{"first publication with predecessor", func() CredentialPublication {
			value := publication
			value.PreviousPublicationDigest = OptionalDigest{Present: true, Value: fixtureDigest(1)}
			return value
		}(), "first predecessor"},
		{"later publication without predecessor", func() CredentialPublication { value := publication; value.PublicationSequence = 2; return value }(), "predecessor"},
	}
	for _, tc := range publicationCases {
		t.Run(tc.name, func(t *testing.T) {
			requireRule(t, validatePublication(tc.value), tc.rule)
		})
	}

	evidence := fixtureEvidence(publication)
	challenge := [32]byte{}
	status := fixtureStatus(publication, evidence, challenge)
	status.Protocol = ProtocolSplitPending
	requireRule(t, validateStatus(status), "status fields")
	status = fixtureStatus(publication, evidence, challenge)
	status.DelegationSerial = 0
	requireRule(t, validateStatus(status), "status fields")
	status = fixtureStatus(publication, evidence, challenge)
	status.IssuedAtMs = maxSafeInt - statusLifetimeMs + 1
	requireRule(t, validateStatus(status), "status lifetime")

	evidence.RealmID = "not-a-uuid"
	requireRule(t, validateEvidence(evidence), "evidence fields")
	for _, adapter := range []string{"", "akd v0", `akd"v0`, "akd\\v0", "akd<v0", strings.Repeat("a", maxWireBytes+1)} {
		value := fixtureEvidence(publication)
		value.DirectoryAdapterID = adapter
		requireRule(t, validateEvidence(value), "evidence adapter")
	}

	inner, err := publication.Encode()
	require.NoError(t, err)
	_, signature := fixtureSignature(inner)
	requireRule(t, validateEnvelope(SignedCredential{Type: SignedType("unknown"), Inner: inner, Signature: signature}), "signed type")
	requireRule(t, validateEnvelope(SignedCredential{Type: SignedTypePublication, Signature: signature}), "inner")
	requireRule(t, validateEnvelope(SignedCredential{Type: SignedTypePublication, Inner: make([]byte, maxWireBytes+1), Signature: signature}), "inner")
	err = validateEnvelope(SignedCredential{Type: SignedTypePublication, Inner: []byte("not-json"), Signature: signature})
	requireRule(t, err, "publication inner")
	requireRule(t, err, "json")
}

func TestEvidenceEncodeRejectsWhatDecodeRejects(t *testing.T) {
	publication := fixturePublication()
	evidence := fixtureEvidence(publication)

	empty := evidence
	empty.DirectoryAdapterID = ""
	_, err := empty.Encode()
	requireRule(t, err, "evidence adapter")
	_, err = EvidenceDigest(empty)
	requireRule(t, err, "evidence adapter")

	// Size the adapter so the whole carrier is exactly the decoder's limit.
	short := evidence
	short.DirectoryAdapterID = "a"
	shortRaw, err := short.Encode()
	require.NoError(t, err)
	exact := evidence
	exact.DirectoryAdapterID = strings.Repeat("a", maxWireBytes-len(shortRaw)+1)
	exactRaw, err := exact.Encode()
	require.NoError(t, err)
	require.Len(t, exactRaw, maxWireBytes)
	decoded, err := DecodeEvidenceCarrier(exactRaw)
	require.NoError(t, err)
	require.Equal(t, exact, decoded)

	oversize := exact
	oversize.DirectoryAdapterID += "a"
	_, err = oversize.Encode()
	requireRule(t, err, "size")
	_, err = EvidenceDigest(oversize)
	requireRule(t, err, "size")
	oversizeRaw := append(exactRaw[:len(exactRaw):len(exactRaw)], 'a')
	_, err = DecodeEvidenceCarrier(oversizeRaw)
	requireRule(t, err, "size")
}

func TestEncodeRefusesEnvelopeOverDecoderLimit(t *testing.T) {
	publication := fixturePublication()
	inner, err := publication.Encode()
	require.NoError(t, err)
	_, signature := fixtureSignature(inner)
	envelope, err := SignedCredential{Type: SignedTypePublication, Inner: inner, Signature: signature}.Encode()
	require.NoError(t, err)
	require.LessOrEqual(t, len(envelope), maxWireBytes)

	// An inner value at the inner bound base64-expands past the outer bound.
	large := make([]byte, maxWireBytes)
	values := []any{prefix, version, envelopeTag, string(SignedTypePublication), base64.StdEncoding.EncodeToString(large), base64.StdEncoding.EncodeToString(signature[:])}
	_, err = encodeArray(values)
	requireRule(t, err, "size")
	raw, err := json.Marshal(values)
	require.NoError(t, err)
	require.Greater(t, len(raw), maxWireBytes)
	_, err = DecodeSignedEnvelope(raw)
	requireRule(t, err, "size")
}

func TestDecodeCanonicalReturnsZeroAndWrapsReencodeFailures(t *testing.T) {
	publication := fixturePublication()
	raw, err := publication.Encode()
	require.NoError(t, err)
	tag := string(SignedTypePublication)
	accept := func(CredentialPublication) error { return nil }

	value, err := decodeCanonical(raw, tag, 15, parsePublication, accept, func(CredentialPublication) ([]byte, error) {
		return nil, malformed("size")
	})
	requireRule(t, err, reencodeRule)
	requireRule(t, err, "size")
	require.Equal(t, CredentialPublication{}, value)

	value, err = decodeCanonical(raw, tag, 15, parsePublication, accept, func(CredentialPublication) ([]byte, error) {
		return []byte("different"), nil
	})
	requireRule(t, err, reencodeRule)
	require.Equal(t, CredentialPublication{}, value)

	value, err = decodeCanonical(raw, tag, 15, parsePublication, func(CredentialPublication) error { return malformed("probe") }, CredentialPublication.Encode)
	requireRule(t, err, "probe")
	require.Equal(t, CredentialPublication{}, value)
}

func TestParsingHelpersRejectMalformedFields(t *testing.T) {
	_, err := decodeArray([]byte{}, string(SignedTypePublication), 1)
	requireRule(t, err, "size")
	_, err = decodeArray([]byte(`["`+strings.Repeat("a", maxWireBytes)+`"]`), string(SignedTypePublication), 1)
	requireRule(t, err, "size")
	_, err = decodeArray([]byte(`{}`), string(SignedTypePublication), 1)
	requireRule(t, err, "encoding")
	_, err = decodeArray([]byte(`["a",`), string(SignedTypePublication), 1)
	requireRule(t, err, "json")
	_, err = decodeArray([]byte(`["wrong",2,"credential-publication"]`), string(SignedTypePublication), 3)
	requireRule(t, err, "prefix")
	_, err = decodeArray([]byte(`["concord-account-authority",3,"credential-publication"]`), string(SignedTypePublication), 3)
	requireRule(t, err, "version")
	_, err = decodeArray([]byte(`["concord-account-authority",2,"wrong"]`), string(SignedTypePublication), 3)
	requireRule(t, err, "tag")

	_, err = stringAt([]any{1}, 0)
	requireRule(t, err, "string")
	_, err = uintAt([]any{json.Number("01")}, 0)
	requireRule(t, err, "integer")
	_, err = uintAt([]any{json.Number("9007199254740992")}, 0)
	requireRule(t, err, "integer")
	_, err = bytesAt([]any{"!"}, 0, 1)
	requireRule(t, err, "base64")
	_, err = bytesUpToAt([]any{""}, 0, 1)
	requireRule(t, err, "string")
	_, err = bytesUpToAt([]any{"AAAA"}, 0, 2)
	requireRule(t, err, "base64")
	_, err = optionalDigestAt([]any{1}, 0)
	requireRule(t, err, "optional digest")
	_, err = optionalDigestAt([]any{"!"}, 0)
	requireRule(t, err, "optional digest")
}

func TestDecodersRejectMalformedFieldsAcrossTheWireShape(t *testing.T) {
	publication := fixturePublication()
	evidence := fixtureEvidence(publication)
	challenge := [32]byte{}
	status := fixtureStatus(publication, evidence, challenge)
	publicationRaw, err := publication.Encode()
	require.NoError(t, err)
	evidenceRaw, err := evidence.Encode()
	require.NoError(t, err)
	statusRaw, err := status.Encode()
	require.NoError(t, err)
	_, signature := fixtureSignature(publicationRaw)
	envelopeRaw, err := SignedCredential{Type: SignedTypePublication, Inner: publicationRaw, Signature: signature}.Encode()
	require.NoError(t, err)

	publicationRules := map[int]string{3: "publication fields", 4: "publication fields", 5: "protocol", 6: "integer", 7: "integer", 8: "optional digest", 9: "base64", 10: "optional digest", 11: "base64", 12: "integer", 13: "base64", 14: "integer"}
	for index, rule := range publicationRules {
		value, err := DecodePublication(replaceJSONField(t, publicationRaw, index, "invalid"))
		requireRule(t, err, rule)
		require.Equal(t, CredentialPublication{}, value, "field %d", index)
	}
	statusRules := map[int]string{3: "status fields", 4: "status fields", 5: "status fields", 6: "integer", 7: "integer", 8: "integer", 9: "integer", 10: "base64", 11: "base64", 12: "base64", 13: "integer", 14: "integer"}
	for index, rule := range statusRules {
		value, err := DecodeLegacyStatus(replaceJSONField(t, statusRaw, index, "invalid"))
		requireRule(t, err, rule)
		require.Equal(t, LegacyCredentialStatus{}, value, "field %d", index)
	}
	evidenceRules := map[int]string{3: "base64", 5: "evidence fields", 6: "evidence fields", 7: "base64", 8: "base64", 9: "base64", 10: "integer", 11: "integer", 12: "base64", 13: "integer", 14: "integer"}
	for index, rule := range evidenceRules {
		value, err := DecodeEvidenceCarrier(replaceJSONField(t, evidenceRaw, index, "invalid"))
		requireRule(t, err, rule)
		require.Equal(t, CredentialPublicationEvidence{}, value, "field %d", index)
	}
	envelopeRules := map[int]string{3: "signed type", 4: "base64", 5: "base64"}
	for index, rule := range envelopeRules {
		value, err := DecodeSignedEnvelope(replaceJSONField(t, envelopeRaw, index, "invalid"))
		requireRule(t, err, rule)
		require.Equal(t, SignedCredential{}, value, "field %d", index)
	}
	value, err := DecodeSignedEnvelope(replaceJSONField(t, envelopeRaw, 3, "credential-unknown"))
	requireRule(t, err, "signed type")
	require.Equal(t, SignedCredential{}, value)

	var fields []any
	require.NoError(t, json.Unmarshal(publicationRaw, &fields))
	truncated, err := json.Marshal(fields[:14])
	require.NoError(t, err)
	_, err = DecodePublication(truncated)
	requireRule(t, err, "field count")
}

func replaceJSONField(t *testing.T, raw []byte, index int, value any) []byte {
	t.Helper()
	var fields []any
	require.NoError(t, json.Unmarshal(raw, &fields))
	fields[index] = value
	mutated, err := json.Marshal(fields)
	require.NoError(t, err)
	return mutated
}

func TestSignedEnvelopeChecksExactTypeAndP384Math(t *testing.T) {
	publication := fixturePublication()
	inner, err := publication.Encode()
	require.NoError(t, err)
	point, signature := fixtureSignature(inner)
	require.True(t, lowSSignature(signature), "the fixture signer must emit low S")
	envelope := SignedCredential{Type: SignedTypePublication, Inner: inner, Signature: signature}
	raw, err := envelope.Encode()
	require.NoError(t, err)
	decoded, err := DecodeSignedEnvelope(raw)
	require.NoError(t, err)
	require.Equal(t, envelope, decoded)
	require.True(t, VerifyP384Signature(point, inner, signature[:]))
	signature[0] ^= 1
	require.False(t, VerifyP384Signature(point, inner, signature[:]))

	badType := SignedCredential{Type: SignedTypeLegacyStatus, Inner: inner}
	_, err = badType.Encode()
	requireRule(t, err, "status inner")
	requireRule(t, err, "tag")
}

func TestSignedEnvelopeRejectsHighSAndOutOfRangeScalars(t *testing.T) {
	publication := fixturePublication()
	inner, err := publication.Encode()
	require.NoError(t, err)
	point, low := fixtureSignature(inner)
	require.True(t, lowSSignature(low))

	high := withScalars(low, nil, new(big.Int).Sub(p384Order, new(big.Int).SetBytes(low[48:])))
	require.True(t, VerifyP384Signature(point, inner, high[:]), "the high-S twin is mathematically valid")
	_, err = SignedCredential{Type: SignedTypePublication, Inner: inner, Signature: high}.Encode()
	requireRule(t, err, "signature")
	lowRaw, err := SignedCredential{Type: SignedTypePublication, Inner: inner, Signature: low}.Encode()
	require.NoError(t, err)
	lowText := base64.StdEncoding.EncodeToString(low[:])
	require.Contains(t, string(lowRaw), lowText)
	highRaw := []byte(strings.Replace(string(lowRaw), lowText, base64.StdEncoding.EncodeToString(high[:]), 1))
	value, err := DecodeSignedEnvelope(highRaw)
	requireRule(t, err, "signature")
	require.Equal(t, SignedCredential{}, value)

	one := big.NewInt(1)
	cases := []struct {
		name string
		r, s *big.Int
		want bool
	}{
		{"r zero", big.NewInt(0), one, false},
		{"r at the order", p384Order, one, false},
		{"r just below the order", new(big.Int).Sub(p384Order, one), one, true},
		{"s zero", one, big.NewInt(0), false},
		{"s at half the order", one, p384HalfOrder, true},
		{"s just above half the order", one, new(big.Int).Add(p384HalfOrder, one), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, lowSSignature(withScalars(low, tc.r, tc.s)))
		})
	}
}

// withScalars replaces r and/or s in a P1363 signature; nil keeps the original.
func withScalars(signature [96]byte, r, s *big.Int) [96]byte {
	out := signature
	if r != nil {
		r.FillBytes(out[:48])
	}
	if s != nil {
		s.FillBytes(out[48:])
	}
	return out
}

// fixtureSignature produces a deterministic test-only P-384 P1363 signature
// with low S. Neither its private scalar nor any signing API is exported by
// this package. It is duplicated deliberately in
// cmd/credential-authority-vectors/gen.go: that generator is package main and
// cannot import a _test.go helper, and the library must not export a signer.
func fixtureSignature(message []byte) ([]byte, [96]byte) {
	curve := elliptic.P384()
	order := curve.Params().N
	d := big.NewInt(1)
	k := big.NewInt(2)
	x, y := curve.Params().Gx, curve.Params().Gy
	point := make([]byte, 97)
	point[0] = 4
	x.FillBytes(point[1:49])
	y.FillBytes(point[49:])
	//nolint:staticcheck // Test-only fixed-nonce fixture needs the affine x-coordinate of 2G.
	baseX, _ := curve.Add(x, y, x, y)
	r := new(big.Int).Mod(baseX, order)
	hash := sha512.Sum384(message)
	z := new(big.Int).SetBytes(hash[:])
	s := new(big.Int).Mul(r, d)
	s.Add(s, z)
	s.Mul(s, new(big.Int).ModInverse(k, order))
	s.Mod(s, order)
	if s.Cmp(new(big.Int).Rsh(order, 1)) > 0 {
		s.Sub(order, s)
	}
	var signature [96]byte
	r.FillBytes(signature[:48])
	s.FillBytes(signature[48:])
	return point, signature
}

func TestEnvelopeRejectsNonCanonicalBase64(t *testing.T) {
	publication := fixturePublication()
	inner, err := publication.Encode()
	require.NoError(t, err)
	_, signature := fixtureSignature(inner)
	encoded := base64.StdEncoding.EncodeToString(inner)
	require.True(t, strings.HasSuffix(encoded, "="), "the fixture inner must end in padding")

	// Set a padding bit in the last data character. A lenient decoder still
	// yields the same bytes, so only the strict canonical check can refuse it.
	trimmed := strings.TrimRight(encoded, "=")
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alphabet, trimmed[len(trimmed)-1])
	nonCanonical := trimmed[:len(trimmed)-1] + string(alphabet[last+1]) + encoded[len(trimmed):]
	lenient, err := base64.StdEncoding.DecodeString(nonCanonical)
	require.NoError(t, err)
	require.Equal(t, inner, lenient)
	require.True(t, allowedBytes([]byte(nonCanonical)))

	bad := []byte(`["concord-account-authority",2,"credential-signed","credential-publication","` + nonCanonical + `","` + base64.StdEncoding.EncodeToString(signature[:]) + `"]`)
	_, err = DecodeSignedEnvelope(bad)
	requireRule(t, err, "base64")
}
