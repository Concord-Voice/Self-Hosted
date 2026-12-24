package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func feedbackAppKeyB64(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	return feedbackAppKeyB64Bits(t, 2048)
}

func feedbackAppKeyB64Bits(t *testing.T, bits int) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	// PKCS#1 is the form GitHub issues App keys in.
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	return key, base64.StdEncoding.EncodeToString(pem.EncodeToMemory(block))
}

func setFeedbackAppEnv(t *testing.T, pat, clientID, installationID, key string) {
	t.Helper()
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("FEEDBACK_REPO", "owner/feedback")
	t.Setenv("FEEDBACK_PAT", pat)
	t.Setenv("FEEDBACK_APP_CLIENT_ID", clientID)
	t.Setenv("FEEDBACK_APP_INSTALLATION_ID", installationID)
	t.Setenv("FEEDBACK_APP_PRIVATE_KEY_B64", key)
}

func TestLoad_FeedbackAppCredentials(t *testing.T) {
	key, encoded := feedbackAppKeyB64(t)
	setFeedbackAppEnv(t, "", " Iv-client\n", " 77\n", encoded+"\n")

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "Iv-client", cfg.GitHubFeedback.AppClientID)
	assert.EqualValues(t, 77, cfg.GitHubFeedback.AppInstallationID)
	assert.True(t, key.Equal(cfg.GitHubFeedback.AppKey))

	dump := fmt.Sprintf("%+v", cfg.GitHubFeedback)
	assert.Contains(t, dump, "AppKey:[REDACTED]")
	assert.NotContains(t, dump, key.D.String())
}

func TestLoad_FeedbackAppRejectsBadConfiguration(t *testing.T) {
	_, encoded := feedbackAppKeyB64(t)
	_, shortKey := feedbackAppKeyB64Bits(t, 1024)
	notAKey := base64.StdEncoding.EncodeToString([]byte("not a key"))
	tests := []struct {
		name, pat, clientID, installationID, key, want string
	}{
		{"both credentials", "a-pat", "Iv-client", "77", encoded, "both set"},
		{"no client id", "", "", "77", encoded, "FEEDBACK_APP_CLIENT_ID"},
		{"no installation id", "", "Iv-client", "", encoded, "FEEDBACK_APP_INSTALLATION_ID"},
		{"no key", "", "Iv-client", "77", "", "FEEDBACK_APP_PRIVATE_KEY_B64"},
		{"installation id is not a number", "", "Iv-client", "77/../1", encoded, "positive number"},
		{"installation id is zero", "", "Iv-client", "0", encoded, "positive number"},
		{"key is not base64", "", "Iv-client", "77", "%%%", "not valid base64"},
		{"key is not a PEM key", "", "Iv-client", "77", notAKey, "RSA private key"},
		{"key is too short", "", "Iv-client", "77", shortKey, "shorter than 2048 bits"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setFeedbackAppEnv(t, tt.pat, tt.clientID, tt.installationID, tt.key)
			_, err := Load()
			require.ErrorContains(t, err, tt.want)
			if tt.key != "" {
				assert.NotContains(t, err.Error(), tt.key, "errors must not quote the key")
			}
		})
	}
}

func TestValidateProductionAcceptsFeedbackAppWithoutPAT(t *testing.T) {
	key, _ := feedbackAppKeyB64(t)
	cfg := validProductionConfig()
	cfg.GitHubFeedback.Token = ""
	cfg.GitHubFeedback.AppKey = key
	assert.NoError(t, cfg.validate())
}

// Outside production too: an empty repository would select the log-only stub.
func TestLoad_FeedbackAppNeedsARepository(t *testing.T) {
	_, encoded := feedbackAppKeyB64(t)
	for _, repo := range []string{"", "feedback", "owner/", "a/b/c"} {
		setFeedbackAppEnv(t, "", "Iv-client", "77", encoded)
		t.Setenv("FEEDBACK_REPO", repo)
		_, err := Load()
		require.ErrorContains(t, err, "FEEDBACK_REPO", "repo %q", repo)
	}
}

func TestGitHubFeedbackConfigIsRedactedByEveryEncoder(t *testing.T) {
	key, _ := feedbackAppKeyB64(t)
	const canary = "canary-pat"
	cfg := GitHubFeedbackConfig{Token: canary, Repo: "owner/feedback", AppKey: key}
	var out strings.Builder
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "feedback", cfg)
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	all := out.String() + string(raw) + fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg)
	for _, hidden := range []string{canary, key.D.String(), key.Primes[0].String()} {
		assert.NotContains(t, all, hidden)
	}
	assert.Contains(t, all, "owner/feedback")
}
