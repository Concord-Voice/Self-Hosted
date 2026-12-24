package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	credential "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycredential"
)

// corpusRejectRules names the codec rule each reject vector must trip. The
// rules live here, not in the cross-runtime corpus, which carries only the
// public "malformed" category.
var corpusRejectRules = map[string]string{
	"publication/reject-noncanonical-whitespace": "encoding",
	"publication/reject-unknown-protocol":        "protocol",
	"publication/reject-short-epoch-digest":      "base64",
	"status/reject-invalid-lifetime":             "status lifetime",
	"status/reject-nonlegacy-protocol":           "status fields",
	"status/reject-short-challenge":              "base64",
	"envelope/inner-type-mismatch":               "status inner",
	"envelope/reject-short-signature":            "base64",
	"envelope/reject-high-s-signature":           "signature",
}

// packageRoot is the real repository root, found from the test's working
// directory, which go test sets to this package's directory.
func packageRoot(t *testing.T) string {
	t.Helper()
	directory, err := os.Getwd()
	require.NoError(t, err)
	root, err := repositoryRoot(directory)
	require.NoError(t, err)
	return root
}

// fakeRepository builds a minimal tree holding a generator at its committed
// relative path. withCorpusDirectory also creates the corpus directory.
func fakeRepository(t *testing.T, withCorpusDirectory bool) string {
	t.Helper()
	root := t.TempDir()
	generator := filepath.Join(root, filepath.FromSlash(generatorPath))
	require.NoError(t, os.MkdirAll(filepath.Dir(generator), 0o700))
	require.NoError(t, os.WriteFile(generator, []byte("generator"), 0o600))
	if withCorpusDirectory {
		require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.Dir(filepath.FromSlash(corpusPath))), 0o700))
	}
	return root
}

func readCorpus(t *testing.T, root string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(corpusPath))) // #nosec G304 -- corpusPath is a repository constant.
	require.NoError(t, err)
	return raw
}

func TestGeneratorCheckModeMatchesCommittedCorpus(t *testing.T) {
	root := packageRoot(t)
	generated, err := generate(root)
	require.NoError(t, err)
	require.True(t, bytes.Equal(generated, readCorpus(t, root)))
	directory, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, run([]string{"--check"}, directory))
	require.ErrorContains(t, run([]string{"--unexpected"}, directory), "usage")
}

func TestGeneratorRequiresExactlyOneExplicitMode(t *testing.T) {
	root := fakeRepository(t, true)
	for _, args := range [][]string{nil, {}, {""}, {"--check", "extra"}, {"--write", "--check"}, {"check"}, {"-write"}} {
		require.ErrorContains(t, run(args, root), "usage", "args %q", args)
	}
	_, err := os.Lstat(filepath.Join(root, filepath.FromSlash(corpusPath)))
	require.ErrorIs(t, err, os.ErrNotExist, "a refused invocation must not write")
}

func TestRepositoryRootFailsClosedOutsideARepository(t *testing.T) {
	outside := t.TempDir()
	_, err := repositoryRoot(outside)
	require.EqualError(t, err, "repository root not found")
	require.EqualError(t, run([]string{"--check"}, outside), "repository root not found")

	// The generator's own path is the marker; a stray changelog is not one.
	require.NoError(t, os.WriteFile(filepath.Join(outside, "CHANGELOG.md"), nil, 0o600))
	_, err = repositoryRoot(outside)
	require.EqualError(t, err, "repository root not found")

	// A directory at the generator path is not the generator.
	require.NoError(t, os.MkdirAll(filepath.Join(outside, filepath.FromSlash(generatorPath)), 0o700))
	_, err = repositoryRoot(outside)
	require.EqualError(t, err, "repository root not found")
}

func TestRepositoryRootFindsTheGeneratorFromANestedDirectory(t *testing.T) {
	root := fakeRepository(t, false)
	found, err := repositoryRoot(filepath.Join(root, filepath.Dir(filepath.FromSlash(generatorPath))))
	require.NoError(t, err)
	want, err := filepath.Abs(root)
	require.NoError(t, err)
	require.Equal(t, want, found)
}

func TestGeneratorWritesAndChecksOnlyItsCorpus(t *testing.T) {
	root := fakeRepository(t, false)
	require.ErrorContains(t, run([]string{"--check"}, root), "read corpus")

	corpusDirectory := filepath.Join(root, filepath.Dir(filepath.FromSlash(corpusPath)))
	require.NoError(t, os.MkdirAll(corpusDirectory, 0o700))
	sibling := filepath.Join(corpusDirectory, "other.json")
	require.NoError(t, os.WriteFile(sibling, []byte("unchanged"), 0o600))
	require.NoError(t, run([]string{"--write"}, root))
	require.NoError(t, run([]string{"--check"}, root))
	generated, err := generate(root)
	require.NoError(t, err)
	require.Equal(t, generated, readCorpus(t, root))
	other, err := os.ReadFile(sibling) // #nosec G304 -- test-owned temporary path.
	require.NoError(t, err)
	require.Equal(t, []byte("unchanged"), other)

	require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(corpusPath)), []byte("stale"), 0o600))
	require.ErrorContains(t, run([]string{"--check"}, root), "differs")
}

func TestGeneratorRunsFromTheWorkingDirectory(t *testing.T) {
	root := fakeRepository(t, true)
	t.Chdir(filepath.Join(root, filepath.Dir(filepath.FromSlash(generatorPath))))
	require.NoError(t, runInWorkingDirectory([]string{"--write"}))
	require.NoError(t, runInWorkingDirectory([]string{"--check"}))
}

func TestGeneratorRefusesToWriteThroughANonRegularCorpusPath(t *testing.T) {
	root := fakeRepository(t, true)
	corpus := filepath.Join(root, filepath.FromSlash(corpusPath))
	target := filepath.Join(t.TempDir(), "target.json")
	require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))
	require.NoError(t, os.Symlink(target, corpus))

	require.ErrorContains(t, run([]string{"--write"}, root), "not a regular file")
	kept, err := os.ReadFile(target) // #nosec G304 -- test-owned temporary path.
	require.NoError(t, err)
	require.Equal(t, []byte("keep"), kept)
	info, err := os.Lstat(corpus)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the symlink must be left in place")

	require.NoError(t, os.Remove(corpus))
	require.NoError(t, os.Mkdir(corpus, 0o700))
	require.ErrorContains(t, run([]string{"--write"}, root), "not a regular file")
}

func TestCorpusVectorsMatchCodec(t *testing.T) {
	raw := readCorpus(t, packageRoot(t))
	var parsed corpus
	require.NoError(t, json.Unmarshal(raw, &parsed))
	checkedRules := map[string]bool{}
	for _, item := range parsed.Vectors {
		t.Run(item.Name, func(t *testing.T) {
			encoded, ok := item.Input["raw_b64"].(string)
			require.True(t, ok)
			wire, err := base64.StdEncoding.Strict().DecodeString(encoded)
			require.NoError(t, err)
			var (
				decodeErr error
				digest    string
			)
			switch item.Suite {
			case "publication":
				publication, err := credential.DecodePublication(wire)
				decodeErr = err
				if decodeErr == nil {
					publicationDigest, err := credential.PublicationDigest(publication)
					require.NoError(t, err)
					digest = base64.StdEncoding.EncodeToString(publicationDigest[:])
				}
			case "evidence":
				evidence, err := credential.DecodeEvidenceCarrier(wire)
				decodeErr = err
				if decodeErr == nil {
					evidenceDigest, err := credential.EvidenceDigest(evidence)
					require.NoError(t, err)
					digest = base64.StdEncoding.EncodeToString(evidenceDigest[:])
				}
			case "status":
				_, decodeErr = credential.DecodeLegacyStatus(wire)
			case "envelope":
				var envelope credential.SignedCredential
				envelope, decodeErr = credential.DecodeSignedEnvelope(wire)
				if decodeErr == nil && item.Operation == "verify" {
					pointText, ok := item.Input["point_b64"].(string)
					require.True(t, ok)
					point, err := base64.StdEncoding.Strict().DecodeString(pointText)
					require.NoError(t, err)
					require.True(t, credential.VerifyP384Signature(point, envelope.Inner, envelope.Signature[:]))
				}
			default:
				t.Fatalf("unexpected suite %q", item.Suite)
			}
			verdict, ok := item.Expect["verdict"].(string)
			require.True(t, ok)
			if verdict == "accept" {
				require.NoError(t, decodeErr)
				if expectedDigest, present := item.Expect["digest_b64"]; present {
					expected, ok := expectedDigest.(string)
					require.True(t, ok)
					require.Equal(t, expected, digest)
				}
				return
			}
			require.Equal(t, "reject", verdict)
			require.Error(t, decodeErr)
			require.ErrorIs(t, decodeErr, credential.ErrMalformed)
			require.Equal(t, "malformed", item.Expect["reason"])
			rule, known := corpusRejectRules[item.Name]
			require.True(t, known, "reject vector %q needs an expected rule", item.Name)
			require.ErrorContains(t, decodeErr, "malformed: "+rule)
			checkedRules[item.Name] = true
		})
	}
	for name := range corpusRejectRules {
		require.True(t, checkedRules[name], "expected reject vector %q is missing from the corpus", name)
	}
}

// TestCorpusHighSVectorIsAValidSignatureTwin proves the high-S vector is
// refused for its form alone: its signature verifies mathematically.
func TestCorpusHighSVectorIsAValidSignatureTwin(t *testing.T) {
	raw := readCorpus(t, packageRoot(t))
	var parsed corpus
	require.NoError(t, json.Unmarshal(raw, &parsed))
	byName := map[string]vector{}
	for _, item := range parsed.Vectors {
		byName[item.Name] = item
	}
	accepted, ok := byName["envelope/publication-valid-p384"]
	require.True(t, ok)
	pointText, ok := accepted.Input["point_b64"].(string)
	require.True(t, ok)
	point, err := base64.StdEncoding.Strict().DecodeString(pointText)
	require.NoError(t, err)

	highS, ok := byName["envelope/reject-high-s-signature"]
	require.True(t, ok)
	encoded, ok := highS.Input["raw_b64"].(string)
	require.True(t, ok)
	wire, err := base64.StdEncoding.Strict().DecodeString(encoded)
	require.NoError(t, err)
	var fields []any
	require.NoError(t, json.Unmarshal(wire, &fields))
	require.Len(t, fields, 6)
	innerText, ok := fields[4].(string)
	require.True(t, ok)
	signatureText, ok := fields[5].(string)
	require.True(t, ok)
	inner, err := base64.StdEncoding.Strict().DecodeString(innerText)
	require.NoError(t, err)
	signature, err := base64.StdEncoding.Strict().DecodeString(signatureText)
	require.NoError(t, err)
	require.True(t, credential.VerifyP384Signature(point, inner, signature))
}

func TestCorpusPinsAndClosedVectorShapes(t *testing.T) {
	root := packageRoot(t)
	raw := readCorpus(t, root)
	require.LessOrEqual(t, len(raw), 1<<20)
	require.True(t, bytes.HasSuffix(raw, []byte("\n")))
	for _, value := range raw {
		require.LessOrEqual(t, value, byte(0x7f))
	}
	var parsed corpus
	require.NoError(t, json.Unmarshal(raw, &parsed))
	require.Equal(t, "concord-credential-authority-v2-vectors", parsed.Schema)
	require.Equal(t, 1, parsed.Version)
	require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{96}$`), parsed.GeneratorSHA384)
	require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{96}$`), parsed.VectorsSHA384)
	source, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(generatorPath))) // #nosec G304 -- generatorPath is a repository constant.
	require.NoError(t, err)
	digest := sha512.Sum384(source)
	require.Equal(t, parsed.GeneratorSHA384, hex.EncodeToString(digest[:]))
	vectors, err := json.Marshal(parsed.Vectors)
	require.NoError(t, err)
	digest = sha512.Sum384(vectors)
	require.Equal(t, parsed.VectorsSHA384, hex.EncodeToString(digest[:]))
	seen := map[string]struct{}{}
	for _, vector := range parsed.Vectors {
		require.Regexp(t, regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,127}$`), vector.Name)
		_, exists := seen[vector.Name]
		require.False(t, exists, "duplicate vector %q", vector.Name)
		seen[vector.Name] = struct{}{}
		require.NotEmpty(t, vector.Suite)
		require.NotEmpty(t, vector.Operation)
		require.NotEmpty(t, vector.Input)
		require.NotEmpty(t, vector.Expect)
		verdict, ok := vector.Expect["verdict"].(string)
		require.True(t, ok)
		switch verdict {
		case "accept":
			needsDigest := vector.Suite == "publication" || vector.Suite == "evidence"
			if needsDigest {
				require.Len(t, vector.Expect, 2)
				expectedDigest, present := vector.Expect["digest_b64"]
				require.True(t, present)
				digestText, ok := expectedDigest.(string)
				require.True(t, ok)
				digest, err := base64.StdEncoding.Strict().DecodeString(digestText)
				require.NoError(t, err)
				require.Len(t, digest, 48)
			} else {
				require.Len(t, vector.Expect, 1)
			}
		case "reject":
			require.Len(t, vector.Expect, 2)
			require.Equal(t, "malformed", vector.Expect["reason"])
		default:
			t.Fatalf("unexpected verdict %q", verdict)
		}
	}
}
