package servicedescriptor_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servicedescriptor"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func performGet(h *servicedescriptor.Handler) *httptest.ResponseRecorder {
	r := gin.New()
	r.GET("/api/v1/service/descriptor", h.GetDescriptor)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/service/descriptor", nil)
	r.ServeHTTP(w, req)
	return w
}

func TestGetDescriptor_SelfHosted(t *testing.T) {
	serviceID := uuid.MustParse("8f3c2b1a-4d5e-4f60-9a1b-2c3d4e5f6071")
	cfg := &config.Config{
		InstanceType:         config.InstanceTypeSelfHosted,
		ServerVersion:        "0.5.1",
		ServiceDisplayName:   "My LAN Voice",
		ClientMinVersion:     "0.5.0",
		ClientMinIPCContract: 43,
		ClientMinSPAVersion:  "0.5.0",
		MediaPlaneURL:        "https://media.example.com",
		TURNServerHost:       "turn.example.com",
		TURNRealm:            "example.com",
		GoogleSSO:            config.GoogleSSOConfig{Enabled: true},
		AppleSSO:             config.AppleSSOConfig{Enabled: true},
		WebAuthnRPID:         "voice.example.com",
	}

	h := servicedescriptor.NewHandler(cfg, serviceID)
	h.SetChunkedAttachmentUpload(true)
	h.SetMFAEnforcedDangerousActions(true)

	w := performGet(h)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "no-store, no-cache, must-revalidate, max-age=0", w.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", w.Header().Get("Pragma"))

	var resp servicedescriptor.Response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))

	assert.Equal(t, 1, resp.SchemaVersion)
	assert.Equal(t, 1, resp.ProtocolVersion)
	assert.Equal(t, serviceID.String(), resp.Service.ID)
	assert.Equal(t, "My LAN Voice", resp.Service.DisplayName)
	assert.Equal(t, "0.5.1", resp.Service.Version)
	assert.Equal(t, config.InstanceTypeSelfHosted, resp.Service.InstanceType)

	assert.Equal(t, 1, resp.Compatibility.ProtocolVersion)
	assert.Equal(t, []int{1}, resp.Compatibility.SupportedProtocolVersions)
	assert.Equal(t, "0.5.0", resp.Compatibility.MinDesktopVersion)
	assert.Equal(t, 43, resp.Compatibility.MinIPCContract)
	assert.Equal(t, "0.5.0", resp.Compatibility.MinSPAVersion)

	assert.Equal(t, "invite_only", resp.Registration.Mode)
	assert.False(t, resp.Registration.EmailVerificationRequired)
	assert.True(t, resp.Registration.ServiceInviteRequired)
	assert.Equal(t, config.EmailPolicyOptional, resp.Registration.EmailPolicy)
	assert.Equal(t, config.AgePolicyDisabled, resp.Registration.AgePolicy)
	assert.Equal(t, []string{"email", "recovery_key", "trusted_device", "admin_token"}, resp.Registration.LocalRecoveryModes)
	assert.Empty(t, resp.Auth.OAuthProviders) // self-hosted suppresses Google/Apple
	assert.True(t, resp.Auth.PasskeysSupported)
	assert.Equal(t, []string{"totp", "webauthn"}, resp.Auth.MFAMethods)

	assert.True(t, resp.Capabilities.Media)
	assert.False(t, resp.Capabilities.VoiceTiersSupported)
	assert.Equal(t, "self-hosted-unlocked", resp.Capabilities.EntitlementMode)
	assert.True(t, resp.Capabilities.ChunkedAttachmentUpload)
	assert.Equal(t, []int{2, 3}, resp.Capabilities.AttachmentEnvelopeVersions)
	assert.True(t, resp.Capabilities.MFAEnforcedDangerousActions)
	assert.False(t, resp.Capabilities.ConnectionVaultSync)
	assert.Equal(t, "https://media.example.com", resp.Media.SignalingURL)
}

func TestGetDescriptor_SaaSPinsDisplayNameAndAllowsOAuth(t *testing.T) {
	serviceID := uuid.New()
	cfg := &config.Config{
		InstanceType:       config.InstanceTypeSaaS,
		ServiceDisplayName: "Spoofed Name",
		GoogleSSO:          config.GoogleSSOConfig{Enabled: true},
		AppleSSO:           config.AppleSSOConfig{Enabled: true},
	}

	h := servicedescriptor.NewHandler(cfg, serviceID)
	w := performGet(h)
	require.Equal(t, http.StatusOK, w.Code)

	var resp servicedescriptor.Response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.True(t, resp.Capabilities.ConnectionVaultSync)
	assert.Equal(t, "Concord Voice", resp.Service.DisplayName)
	assert.Equal(t, "dev", resp.Service.Version)
	assert.Equal(t, []string{"google", "apple"}, resp.Auth.OAuthProviders)
	assert.False(t, resp.Capabilities.Media)
	assert.True(t, resp.Capabilities.VoiceTiersSupported)
	assert.Empty(t, resp.Compatibility.MinDesktopVersion)
	assert.Zero(t, resp.Compatibility.MinIPCContract)
	assert.Empty(t, resp.Compatibility.MinSPAVersion)
}

func TestGetDescriptor_NilServiceIDFailsClosed(t *testing.T) {
	h := servicedescriptor.NewHandler(&config.Config{}, uuid.Nil)
	w := performGet(h)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Equal(t, "no-store, no-cache, must-revalidate, max-age=0", w.Header().Get("Cache-Control"))
}

func TestGetDescriptor_CVNetSSODeploymentIsolation(t *testing.T) {
	serviceID := uuid.New()
	for _, tc := range []struct {
		name string
		cfg  *config.Config
		want []string
	}{
		{
			name: "self-hosted cvnet disabled",
			cfg:  &config.Config{InstanceType: config.InstanceTypeSelfHosted, CVNetSSO: config.CVNetSSOConfig{Enabled: false}},
			want: []string{},
		},
		{
			name: "self-hosted cvnet enabled suppresses google and apple",
			cfg: &config.Config{
				InstanceType: config.InstanceTypeSelfHosted,
				CVNetSSO:     config.CVNetSSOConfig{Enabled: true, ClientID: "cvrp_secret_id"},
				GoogleSSO:    config.GoogleSSOConfig{Enabled: true, ClientID: "google_cid"},
				AppleSSO:     config.AppleSSOConfig{Enabled: true, ClientID: "apple_cid"},
			},
			want: []string{"cvnet"},
		},
		{
			name: "saas never advertises cvnet",
			cfg: &config.Config{
				InstanceType: config.InstanceTypeSaaS,
				CVNetSSO:     config.CVNetSSOConfig{Enabled: true, ClientID: "cvrp_secret_id"},
				GoogleSSO:    config.GoogleSSOConfig{Enabled: true, ClientID: "google_cid"},
			},
			want: []string{"google"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := performGet(servicedescriptor.NewHandler(tc.cfg, serviceID))
			require.Equal(t, http.StatusOK, w.Code)
			var resp servicedescriptor.Response
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, tc.want, resp.Auth.OAuthProviders)
			assert.NotContains(t, w.Body.String(), "cvrp_secret_id")
		})
	}
}
