package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func feedbackAppKeyB64(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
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
