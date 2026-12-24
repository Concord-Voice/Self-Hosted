package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Attachment-backend table coverage (ADR-0038 / #2759).
//
// This file had no tests. Two things needed pinning: the credential gate that
// decides whether a configured backend becomes live, and the String()
// redaction, since ObjectBackend carries an access key and a secret and is the
// kind of struct that ends up in a %v somewhere.

// TestAttachmentBackends_CredentialGate uses the full four-case matrix, not
// just the two interesting rows. Both half-credentialled cases are what make
// the `||` falsifiable: with `&&` the key-only and secret-only rows would go
// live carrying an unusable credential, and a two-row test would not notice.
func TestAttachmentBackends_CredentialGate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		key      string
		secret   string
		wantLive bool
	}{
		{"both credentials present", "AKIAEXAMPLE", "s3cr3t", true},
		{"key only", "AKIAEXAMPLE", "", false},
		{"secret only", "", "s3cr3t", false},
		{"neither — the dormant EU/Asia bucket state", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{CloudflareR2: CloudflareR2Config{
				Endpoint:        "https://accountid.r2.cloudflarestorage.com",
				Region:          "auto",
				Bucket:          "synthetic-attachment-bucket",
				AccessKeyID:     tc.key,
				SecretAccessKey: tc.secret,
			}}

			got := cfg.AttachmentBackends()
			if !tc.wantLive {
				assert.Empty(t, got, "a backend missing either credential must not go live")
				return
			}
			require.Len(t, got, 1)
			assert.Equal(t, AttachmentBackendR2USEast, got[0].ID)
			assert.Equal(t, "synthetic-attachment-bucket", got[0].Bucket)
			assert.Equal(t, "auto", got[0].Region)
		})
	}
}

func TestFeedbackScreenshotBackendsStaySeparate(t *testing.T) {
	cfg := &Config{
		CloudflareR2:         CloudflareR2Config{Endpoint: "https://account.r2.cloudflarestorage.com", Bucket: "attachments", AccessKeyID: "attachment-id", SecretAccessKey: "attachment-key"},
		FeedbackScreenshotR2: CloudflareR2Config{Endpoint: "https://account.r2.cloudflarestorage.com", Bucket: "feedback", AccessKeyID: "feedback-id", SecretAccessKey: "feedback-key"},
	}
	require.Len(t, cfg.AttachmentBackends(), 1)
	require.Len(t, cfg.FeedbackScreenshotBackends(), 1)
	assert.Equal(t, AttachmentBackendR2USEast, cfg.AttachmentBackends()[0].ID)
	assert.Equal(t, FeedbackScreenshotBackendR2USEast, cfg.FeedbackScreenshotBackends()[0].ID)
	assert.NotEqual(t, cfg.AttachmentBackends()[0].Bucket, cfg.FeedbackScreenshotBackends()[0].Bucket)
	cfg.FeedbackScreenshotR2.SecretAccessKey = ""
	assert.Empty(t, cfg.FeedbackScreenshotBackends())
	assert.Len(t, cfg.AttachmentBackends(), 1)
}

// TestAttachmentBackends_NilConfig — the registry calls this on a possibly-nil
// Config, so a nil receiver must yield no backends rather than panic at boot.
func TestAttachmentBackends_NilConfig(t *testing.T) {
	var cfg *Config
	assert.Nil(t, cfg.AttachmentBackends())
}

func TestAttachmentBackendCandidates_IncludeR2USEastWithoutCredentials(t *testing.T) {
	candidates := AttachmentBackendCandidatesForTest(&Config{})
	require.Len(t, candidates, 1)
	assert.Equal(t, AttachmentBackendR2USEast, candidates[0].ID)
}

// TestObjectBackendString_RedactsBothCredentials — the whole point of the
// custom String(). Asserting the length marker is present is not enough; the
// test must assert the secret VALUES are absent, which is what actually fails
// if a field is added to the format string verbatim.
func TestObjectBackendString_RedactsBothCredentials(t *testing.T) {
	backend := ObjectBackend{
		ID:              AttachmentBackendR2USEast,
		Endpoint:        "https://accountid.r2.cloudflarestorage.com",
		Region:          "auto",
		Bucket:          "synthetic-attachment-bucket",
		AccessKeyID:     "AKIAEXAMPLEKEYID",
		SecretAccessKey: "super-secret-value",
	}

	rendered := backend.String()

	assert.NotContains(t, rendered, "AKIAEXAMPLEKEYID")
	assert.NotContains(t, rendered, "super-secret-value")
	assert.Contains(t, rendered, "REDACTED")

	// The non-secret destination fields SHOULD survive — a redaction that hides
	// the endpoint too would make a misconfiguration undiagnosable.
	assert.Contains(t, rendered, "synthetic-attachment-bucket")
	assert.Contains(t, rendered, "accountid.r2.cloudflarestorage.com")

	// Length markers are present and correct, so an operator can tell "unset"
	// from "set to the wrong thing" without seeing either value.
	assert.Contains(t, rendered, "16 bytes")
	assert.Contains(t, rendered, "18 bytes")
}

// TestObjectBackendString_EmptyCredentialsRenderZeroLength — an unset
// credential must be visibly zero-length rather than indistinguishable from a
// populated one.
func TestObjectBackendString_EmptyCredentialsRenderZeroLength(t *testing.T) {
	rendered := ObjectBackend{ID: "r2-eu"}.String()
	assert.Equal(t, 2, strings.Count(rendered, "0 bytes"))
}

func TestPilotReleasesBackend_And_Validation(t *testing.T) {
	base := CloudflareR2Config{
		Endpoint:        "https://account.r2.cloudflarestorage.com",
		Region:          "auto",
		Bucket:          "pilot-releases",
		AccessKeyID:     "pilot-id",
		SecretAccessKey: "pilot-key",
	}

	// Dormant when empty
	cfg := &Config{InstanceType: InstanceTypeSaaS}
	_, ok := cfg.PilotReleasesBackend()
	assert.False(t, ok)
	assert.NoError(t, cfg.validatePilotReleasesR2())

	// Half-populated pair fails
	cfg.PilotReleasesR2 = CloudflareR2Config{Endpoint: base.Endpoint, Bucket: base.Bucket, AccessKeyID: base.AccessKeyID}
	assert.Error(t, cfg.validatePilotReleasesR2())

	// Self-hosted rejects Pilot credentials
	cfg.InstanceType = InstanceTypeSelfHosted
	cfg.PilotReleasesR2 = base
	assert.Error(t, cfg.validatePilotReleasesR2())

	// SaaS rejects non-HTTPS endpoint, shared bucket, shared key
	cfg.InstanceType = InstanceTypeSaaS
	cfg.PilotReleasesR2.Endpoint = "http://account.r2.cloudflarestorage.com"
	assert.Error(t, cfg.validatePilotReleasesR2())

	cfg.PilotReleasesR2 = base
	cfg.CloudflareR2 = CloudflareR2Config{Bucket: "pilot-releases", AccessKeyID: "att-id", SecretAccessKey: "att-key"}
	assert.Error(t, cfg.validatePilotReleasesR2())

	cfg.CloudflareR2.Bucket = "attachments"
	cfg.CloudflareR2.AccessKeyID = "pilot-id"
	assert.Error(t, cfg.validatePilotReleasesR2())

	// Valid isolated SaaS config succeeds
	cfg.CloudflareR2.AccessKeyID = "att-id"
	assert.NoError(t, cfg.validatePilotReleasesR2())
	backend, ok := cfg.PilotReleasesBackend()
	assert.True(t, ok)
	assert.Equal(t, PilotReleasesBackendID, backend.ID)
	assert.Equal(t, ".r2.cloudflarestorage.com", backend.ExpectedHostSuffix)
}
