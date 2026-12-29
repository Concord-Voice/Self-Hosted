// Package servicedescriptor serves the public pre-auth service identity and
// compatibility descriptor (Self-Hosted#112). Clients fetch it before login
// or endpoint approval to bind an origin to its stable service identity,
// inspect advisory registration policy metadata, and validate compatibility
// floors without granting update or SPA execution authority.
package servicedescriptor

import (
	"net/http"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/clientversion"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	// SchemaVersion identifies the descriptor JSON schema contract.
	SchemaVersion = 1
	// ProtocolVersion identifies the client-service protocol contract.
	ProtocolVersion = 1

	defaultServiceDisplayName = "Concord Voice"
	defaultServerVersion      = "dev"
	entitlementSelfHosted     = "self-hosted-unlocked"
	settingAttachmentMaxBytes = "attachmentMaxBytes"
)

// Handler serves GET /api/v1/service/descriptor.
type Handler struct {
	cfg                         *config.Config
	serviceID                   uuid.UUID
	chunkedAttachmentUpload     bool
	mfaEnforcedDangerousActions bool
}

// NewHandler creates a service descriptor handler bound to the immutable public service ID.
func NewHandler(cfg *config.Config, serviceID uuid.UUID) *Handler {
	return &Handler{cfg: cfg, serviceID: serviceID}
}

// SetChunkedAttachmentUpload records whether chunked upload session routes are reachable.
func (h *Handler) SetChunkedAttachmentUpload(v bool) {
	h.chunkedAttachmentUpload = v
}

// SetMFAEnforcedDangerousActions records whether inline MFA gates dangerous actions.
func (h *Handler) SetMFAEnforcedDangerousActions(v bool) {
	h.mfaEnforcedDangerousActions = v
}

// ServiceInfo identifies the service. DisplayName is untrusted presentation text.
type ServiceInfo struct {
	ID           string `json:"id"`
	DisplayName  string `json:"displayName"`
	Version      string `json:"version"`
	InstanceType string `json:"instanceType"`
}

// CompatibilityInfo declares optional client compatibility floors for this service.
type CompatibilityInfo struct {
	ProtocolVersion           int    `json:"protocolVersion"`
	SupportedProtocolVersions []int  `json:"supportedProtocolVersions"`
	MinDesktopVersion         string `json:"minDesktopVersion,omitempty"`
	MinIPCContract            int    `json:"minIpcContract,omitempty"`
	MinSPAVersion             string `json:"minSpaVersion,omitempty"`
}

// RegistrationInfo previews pre-auth registration policy metadata.
type RegistrationInfo struct {
	Mode                      string   `json:"mode"`
	EmailVerificationRequired bool     `json:"emailVerificationRequired"`
	ServiceInviteRequired     bool     `json:"serviceInviteRequired"`
	EmailPolicy               string   `json:"emailPolicy"`
	AgePolicy                 string   `json:"agePolicy"`
	LocalRecoveryModes        []string `json:"localRecoveryModes"`
	MFARequiredAtSignup       bool     `json:"mfaRequiredAtSignup"`
	TermsURL                  string   `json:"termsUrl,omitempty"`
	PrivacyPolicyURL          string   `json:"privacyPolicyUrl,omitempty"`
}

// PhoneMFAInfo exposes only delivery choices and legal disclosure material.
type PhoneMFAInfo struct {
	Enabled                 bool     `json:"enabled"`
	Routes                  []string `json:"routes"`
	ConsentVersion          string   `json:"consentVersion"`
	ConsentRetentionDays    int      `json:"consentRetentionDays"`
	TermsURL                string   `json:"termsUrl"`
	PrivacyURL              string   `json:"privacyUrl"`
	MobilePolicyURL         string   `json:"mobilePolicyUrl,omitempty"`
	RecoverySupported       bool     `json:"recoverySupported"`
	EnrollmentPolicyVersion int      `json:"enrollmentPolicyVersion"`
}

// AuthInfo advertises pre-auth sign-in methods supported by this service.
type AuthInfo struct {
	MFAMethods        []string      `json:"mfaMethods"`
	PasskeysSupported bool          `json:"passkeysSupported"`
	OAuthProviders    []string      `json:"oauthProviders"`
	PhoneMFA          *PhoneMFAInfo `json:"phoneMfa,omitempty"`
}

// CapabilitiesInfo advertises feature support on this deployment.
type CapabilitiesInfo struct {
	Media                           bool   `json:"media"`
	GifsEnabled                     bool   `json:"gifsEnabled"`
	E2EEEnforcedEverywhere          bool   `json:"e2eeEnforcedEverywhere"`
	VoiceTiersSupported             bool   `json:"voiceTiersSupported"`
	EntitlementMode                 string `json:"entitlementMode"`
	ChunkedAttachmentUpload         bool   `json:"chunkedAttachmentUpload"`
	AttachmentEnvelopeVersions      []int  `json:"attachmentEnvelopeVersions,omitempty"`
	MFAEnforcedDangerousActions     bool   `json:"mfaEnforcedDangerousActions"`
	PurgeKeepsPinned                bool   `json:"purgeKeepsPinned"`
	ExpirationPinnedPolicySupported bool   `json:"expirationPinnedPolicySupported"`
	ServerTagsSupported             bool   `json:"serverTagsSupported"`
	VanityInvitesSupported          bool   `json:"vanityInvitesSupported"`
	AirspaceSupported               bool   `json:"airspaceSupported"`
	LinkPreviewPolicySync           bool   `json:"linkPreviewPolicySync"`
	ActivityHistorySupported        *bool  `json:"activityHistorySupported,omitempty"`
}

// TURNConfig holds non-secret TURN server info for WebRTC ICE.
type TURNConfig struct {
	Host  string `json:"host,omitempty"`
	Realm string `json:"realm,omitempty"`
}

// MediaInfo exposes non-secret media signaling endpoints.
type MediaInfo struct {
	SignalingURL string     `json:"signalingUrl,omitempty"`
	TURN         TURNConfig `json:"turn"`
}

// CustomizedSetting describes one operator-changed setting on a self-hosted service.
type CustomizedSetting struct {
	Setting string `json:"setting"`
	Value   int64  `json:"value"`
	Default int64  `json:"default"`
}

// Response is the bounded payload for GET /api/v1/service/descriptor.
type Response struct {
	SchemaVersion      int                 `json:"schemaVersion"`
	ProtocolVersion    int                 `json:"protocolVersion"`
	Service            ServiceInfo         `json:"service"`
	Compatibility      CompatibilityInfo   `json:"compatibility"`
	Registration       RegistrationInfo    `json:"registration"`
	Auth               AuthInfo            `json:"auth"`
	Capabilities       CapabilitiesInfo    `json:"capabilities"`
	Media              MediaInfo           `json:"media"`
	CustomizedSettings []CustomizedSetting `json:"customizedSettings,omitempty"`
}

// GetDescriptor returns the public pre-auth service descriptor.
func (h *Handler) GetDescriptor(c *gin.Context) {
	if h.serviceID == uuid.Nil {
		c.Header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		c.Header("Pragma", "no-cache")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "service identity unavailable"})
		return
	}

	instanceType := config.NormalizeInstanceType(h.cfg.InstanceType)
	selfHosted := config.IsSelfHostedInstance(instanceType)

	serverVersion := h.cfg.ServerVersion
	if serverVersion == "" {
		serverVersion = defaultServerVersion
	}

	entitlementMode := config.InstanceTypeSaaS
	if selfHosted {
		entitlementMode = entitlementSelfHosted
	}

	mfaMethods := []string{"totp"}
	if h.cfg.WebAuthnRPID != "" {
		mfaMethods = append(mfaMethods, "webauthn")
	}

	registrationMode := "open"
	if selfHosted {
		registrationMode = "invite_only"
	}
	emailPolicy := config.EffectiveEmailPolicy(instanceType, h.cfg.EmailPolicy)
	agePolicy := config.EffectiveAgePolicy(instanceType, h.cfg.AgePolicy)

	resp := Response{
		SchemaVersion:   SchemaVersion,
		ProtocolVersion: ProtocolVersion,
		Service: ServiceInfo{
			ID:           h.serviceID.String(),
			DisplayName:  resolveDisplayName(h.cfg, selfHosted),
			Version:      serverVersion,
			InstanceType: instanceType,
		},
		Compatibility: CompatibilityInfo{
			ProtocolVersion:           ProtocolVersion,
			SupportedProtocolVersions: []int{ProtocolVersion},
			MinDesktopVersion:         h.cfg.ClientMinVersion,
			MinIPCContract:            h.cfg.ClientMinIPCContract,
			MinSPAVersion:             h.cfg.ClientMinSPAVersion,
		},
		Registration: RegistrationInfo{
			Mode:                      registrationMode,
			EmailVerificationRequired: emailPolicy == config.EmailPolicyRequired,
			ServiceInviteRequired:     selfHosted,
			EmailPolicy:               emailPolicy,
			AgePolicy:                 agePolicy,
			LocalRecoveryModes:        resolveLocalRecoveryModes(selfHosted, emailPolicy),
			MFARequiredAtSignup:       h.cfg.RequireMFAAtSignup,
			TermsURL:                  h.cfg.TermsURL,
			PrivacyPolicyURL:          h.cfg.PrivacyPolicyURL,
		},
		Auth: AuthInfo{
			MFAMethods:        mfaMethods,
			PasskeysSupported: h.cfg.WebAuthnRPID != "",
			OAuthProviders:    resolveOAuthProviders(h.cfg, selfHosted),
			PhoneMFA:          buildPhoneMFAInfo(h.cfg),
		},
		Capabilities: CapabilitiesInfo{
			Media:                           strings.TrimSpace(h.cfg.MediaPlaneURL) != "",
			GifsEnabled:                     h.cfg.KlipyAPIKey != "",
			E2EEEnforcedEverywhere:          true,
			VoiceTiersSupported:             !selfHosted,
			EntitlementMode:                 entitlementMode,
			ChunkedAttachmentUpload:         h.chunkedAttachmentUpload,
			AttachmentEnvelopeVersions:      resolveAttachmentEnvelopeVersions(h.chunkedAttachmentUpload, h.cfg.ClientMinVersion),
			MFAEnforcedDangerousActions:     h.mfaEnforcedDangerousActions,
			PurgeKeepsPinned:                true,
			ExpirationPinnedPolicySupported: true,
			ServerTagsSupported:             true,
			VanityInvitesSupported:          true,
			AirspaceSupported:               true,
			LinkPreviewPolicySync:           true,
			ActivityHistorySupported:        activityHistorySupported(h.cfg),
		},
		Media: MediaInfo{
			SignalingURL: strings.TrimSpace(h.cfg.MediaPlaneURL),
			TURN: TURNConfig{
				Host:  h.cfg.TURNServerHost,
				Realm: h.cfg.TURNRealm,
			},
		},
		CustomizedSettings: customizedSettings(h.cfg),
	}

	c.Header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	c.Header("Pragma", "no-cache")
	c.JSON(http.StatusOK, resp)
}

func resolveLocalRecoveryModes(selfHosted bool, emailPolicy string) []string {
	switch emailPolicy {
	case config.EmailPolicyDisabled:
		modes := []string{"recovery_key", "trusted_device"}
		if selfHosted {
			modes = append(modes, "admin_token")
		}
		return modes
	case config.EmailPolicyOptional:
		modes := []string{"email", "recovery_key", "trusted_device"}
		if selfHosted {
			modes = append(modes, "admin_token")
		}
		return modes
	default:
		return []string{"email", "recovery_key", "trusted_device"}
	}
}

func resolveDisplayName(cfg *config.Config, selfHosted bool) string {
	if selfHosted && strings.TrimSpace(cfg.ServiceDisplayName) != "" {
		return strings.TrimSpace(cfg.ServiceDisplayName)
	}
	return defaultServiceDisplayName
}

func resolveOAuthProviders(cfg *config.Config, selfHosted bool) []string {
	providers := []string{}
	if selfHosted {
		return providers
	}
	if cfg.GoogleSSO.Enabled {
		providers = append(providers, "google")
	}
	if cfg.AppleSSO.Enabled {
		providers = append(providers, "apple")
	}
	return providers
}

func buildPhoneMFAInfo(cfg *config.Config) *PhoneMFAInfo {
	if !cfg.PhoneMFA.Available() {
		return nil
	}
	routes := cfg.PhoneMFA.PublicRoutes()
	outRoutes := make([]string, len(routes))
	for i, r := range routes {
		outRoutes[i] = string(r)
	}
	return &PhoneMFAInfo{
		Enabled:                 true,
		Routes:                  outRoutes,
		ConsentVersion:          cfg.PhoneMFA.ConsentVersion,
		ConsentRetentionDays:    cfg.PhoneMFA.ConsentRetentionDays,
		TermsURL:                cfg.PhoneMFA.TermsURL,
		PrivacyURL:              cfg.PhoneMFA.PrivacyURL,
		MobilePolicyURL:         cfg.PhoneMFA.MobilePolicyURL,
		RecoverySupported:       true,
		EnrollmentPolicyVersion: 1,
	}
}

func resolveAttachmentEnvelopeVersions(chunkedAttachmentUpload bool, clientMinVersion string) []int {
	if !chunkedAttachmentUpload {
		return nil
	}
	configured, err := clientversion.Parse(clientMinVersion)
	if err == nil && clientversion.Compare(configured,
		clientversion.Version{Major: 0, Minor: 2, Patch: 44}) >= 0 {
		return []int{2, 3}
	}
	return []int{2}
}

func activityHistorySupported(cfg *config.Config) *bool {
	if cfg == nil || !cfg.ActivityHistoryClusterEnabled ||
		!cfg.ControlPlaneReplicaCountExplicit || cfg.ControlPlaneReplicaCount != 1 {
		return nil
	}
	supported := true
	return &supported
}

func customizedSettings(cfg *config.Config) []CustomizedSetting {
	var out []CustomizedSetting
	planCap := entitlements.For(entitlements.TierPremium).MaxAttachmentBytes
	if limit := cfg.InstanceUploadLimit(); limit > 0 && limit != planCap {
		out = append(out, CustomizedSetting{Setting: settingAttachmentMaxBytes, Value: limit, Default: planCap})
	}
	return out
}
