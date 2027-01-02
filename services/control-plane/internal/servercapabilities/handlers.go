// Package servercapabilities serves the public pre-auth capability descriptor
// (#662). Clients fetch it before login to discover server auth options and to
// clamp their feature surface to what the server advertises (version skew).
// Mirrors internal/clientconfig: public, no auth, config-derived, no secrets.
package servercapabilities

import (
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/clientversion"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
)

const (
	entitlementSelfHosted = "self-hosted-unlocked"
	defaultServerVersion  = "dev"
	policyVersion         = "2026-10-01"
	maxMembersPerServer   = 500

	settingAttachmentMaxBytes = "attachmentMaxBytes"
)

// Handler serves GET /api/v1/server/capabilities.
type Handler struct {
	cfg               *config.Config
	collectionPagesV1 bool
	// Set by the router to mirror the exact condition under which the chunked
	// upload session routes are registered. See SetChunkedAttachmentUpload.
	chunkedAttachmentUpload bool
	// Set by the router from the dangerous-action boot guard's own predicate.
	// See SetMFAEnforcedDangerousActions.
	mfaEnforcedDangerousActions bool
	// memberManagement is the version of the member-management reader routes
	// proven usable by the router. Zero omits the feature for an older or
	// partially migrated deployment; pruning availability travels per basis in
	// the management response.
	memberManagement int
	// contentReportingSupported records whether this deployment exposes an active
	// content-reporting handler (#933). Zero value is false, and GetCapabilities
	// additionally clamps it to false on self-hosted instances.
	contentReportingSupported bool
}

// NewHandler creates a capabilities handler. No logger: the handler is a pure
// config read with no error paths to log.
func NewHandler(cfg *config.Config) *Handler {
	return &Handler{cfg: cfg}
}

// SetCollectionPagesV1 enables discovery only when this router can read and issue cursors.
func (h *Handler) SetCollectionPagesV1(available bool) { h.collectionPagesV1 = available }

// SetChunkedAttachmentUpload records whether the chunked upload session routes
// are actually reachable on this deployment. It is a setter rather than a
// constructor parameter for the same reason SetSessionRedis is: the wiring is
// known in the router, not in config, and a new parameter would touch every
// call site to say nothing.
//
// The zero value is FALSE, and that is the load-bearing part. This capability
// is not a description of the build -- the routes are compiled in
// unconditionally -- it is a description of whether THIS deployment can serve
// them, and it can fail either of two ways. Without object storage the media
// handler is nil, the routes are never registered, and the client meets a 404.
// With storage but no Redis the routes ARE registered and every one of them
// answers 503. Defaulting to true would advertise both, and the client would
// take it at its word.
func (h *Handler) SetChunkedAttachmentUpload(v bool) {
	h.chunkedAttachmentUpload = v
}

// SetMFAEnforcedDangerousActions records whether this deployment gates the
// dangerous actions behind inline MFA on a server that enforces it (#3454).
// The router passes the same predicate its boot guard enforces, so the value
// is true on any deployment that booted. A setter for the reason
// SetChunkedAttachmentUpload gives.
//
// The zero value is FALSE, and that is the load-bearing part (C5). A client
// reads this bit before offering to turn enforcement ON (#3456, X16): a server
// that predates the gates, or one that cannot run them, must not let an owner
// believe the toggle protects anything, so it says nothing it has not proved.
func (h *Handler) SetMFAEnforcedDangerousActions(v bool) {
	h.mfaEnforcedDangerousActions = v
}

// SetMemberManagement records the version of the member-management surface
// that this process can serve. Zero deliberately omits the capability; pruning
// remains independently gated by the management response's prune_bases.
func (h *Handler) SetMemberManagement(version int) {
	h.memberManagement = version
}

// SetContentReportingSupported records whether this deployment has an active
// content-reporting handler (#933). Self-hosted deployments are always clamped
// to false inside GetCapabilities regardless of this setter.
func (h *Handler) SetContentReportingSupported(v bool) {
	h.contentReportingSupported = v
}

// ServerInfo identifies the server and its deployment type.
type ServerInfo struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	InstanceType string `json:"instanceType"`
}

// AuthInfo advertises auth options so the client renders the right login form.
type AuthInfo struct {
	EmailVerificationRequired bool          `json:"emailVerificationRequired"`
	ServiceInviteRequired     bool          `json:"serviceInviteRequired"`
	EmailPolicy               string        `json:"emailPolicy"`
	AgePolicy                 string        `json:"agePolicy"`
	LocalRecoveryModes        []string      `json:"localRecoveryModes"`
	MFAEnabled                bool          `json:"mfaEnabled"`
	MFAMethods                []string      `json:"mfaMethods"`
	MFARequiredAtSignup       bool          `json:"mfaRequiredAtSignup"`
	PasskeysSupported         bool          `json:"passkeysSupported"`
	TermsURL                  string        `json:"termsUrl,omitempty"`
	PrivacyPolicyURL          string        `json:"privacyPolicyUrl,omitempty"`
	OAuthProviders            []string      `json:"oauthProviders"`
	LDAPEnabled               bool          `json:"ldapEnabled"`
	SAMLEnabled               bool          `json:"samlEnabled"`
	PhoneMFA                  *PhoneMFAInfo `json:"phoneMfa,omitempty"`
}

// PhoneMFAInfo exposes only delivery choices and legal disclosure material.
// Provider identities and credentials remain server-only.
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

// FeaturesInfo advertises the feature surface the client clamps to.
type FeaturesInfo struct {
	CollectionPagesV1      bool `json:"collectionPagesV1"`
	VoiceTiersSupported    bool `json:"voiceTiersSupported"`
	E2EEEnforcedEverywhere bool `json:"e2eeEnforcedEverywhere"`
	MaxMembersPerServer    int  `json:"maxMembersPerServer"`
	// Most participants one group DM may hold, the creator included. NOT
	// omitempty: a client reads its absence as an older server capped at 10.
	MaxGroupDMMembers        int    `json:"maxGroupDMMembers"`
	EntitlementMode          string `json:"entitlementMode"`
	ActivityHistorySupported *bool  `json:"activityHistorySupported,omitempty"`
	// MemberManagement is the version of the server member-management API.
	// Omission is reserved for older deployments that cannot serve its routes.
	MemberManagement int `json:"memberManagement,omitempty"`
	// Whether the chunked attachment upload session (#2157 PR 2) is reachable.
	// NOT omitempty: an explicit false is the useful answer for a deployment
	// without object storage, and a client that fails closed on a missing field
	// should never have to guess which of the two it is looking at.
	ChunkedAttachmentUpload bool `json:"chunkedAttachmentUpload"`
	// The envelope versions accepted by the reachable chunked-upload session.
	// Omitted when the routes are not reachable, so clients cannot mistake a
	// format capability for route availability.
	AttachmentEnvelopeVersions []int `json:"attachmentEnvelopeVersions,omitempty"`
	// Whether purges honour include_pinned and keep pinned messages by default
	// (#3458). Always true on this build; NOT omitempty, so a client reads its
	// absence as an older server that deletes pins, and hides the option.
	PurgeKeepsPinned bool `json:"purgeKeepsPinned"`
	// Whether the expiration PATCH routes accept include_pinned and a timer
	// keeps pinned messages by default (#3459 §6.5). Always true on this build;
	// NOT omitempty. A UX gate, not a safety gate: an older server refuses the
	// field under its closed schema and mutates nothing.
	ExpirationPinnedPolicySupported bool `json:"expirationPinnedPolicySupported"`
	// Whether a server's "Enforce MFA On Dangerous Actions" setting actually
	// gates the dangerous actions (#3454). NOT omitempty, for the reason
	// ChunkedAttachmentUpload gives: a server without the gates says false
	// rather than leaving the client to infer it from a missing key.
	MFAEnforcedDangerousActions bool `json:"mfaEnforcedDangerousActions"`
	// Whether server tags (#2477) are supported on this build. Always true;
	// NOT omitempty, matching sibling feature capability booleans.
	ServerTagsSupported bool `json:"serverTagsSupported"`
	// LinkPreviewPolicySync means this server supports the independent policy
	// record and password-rotation guard as one complete contract.
	LinkPreviewPolicySync bool `json:"linkPreviewPolicySync"`
	// ConnectionVaultSync means this CVNet (SaaS) server supports the opt-in
	// encrypted connection descriptor vault and atomic password-rotation guard.
	ConnectionVaultSync bool `json:"connectionVaultSync"`
	// Whether custom vanity invite links (Mach 2+) are supported on this build.
	// Always true; NOT omitempty, matching sibling feature capability booleans.
	VanityInvitesSupported bool `json:"vanityInvitesSupported"`
	// Whether the Airspace public server directory (/api/v1/directory/servers)
	// is reachable on this build. Always true; NOT omitempty, so a client reads
	// its absence as an older server without the directory and hides Airspace.
	AirspaceSupported bool `json:"airspaceSupported"`
	// Whether policy violation content reporting (/api/v1/reports) is enabled
	// on this deployment (#933). NOT omitempty: an explicit false tells clients
	// to hide reporting controls and fail closed. Always false on self-hosted.
	ContentReportingSupported bool `json:"contentReportingSupported"`
	// AccountErasureHistory deliberately remains disabled until the complete
	// reader, worker, recovery, and operator contract has been deployed and
	// independently qualified. It is an explicit false rather than omission so
	// a client never mistakes a partially upgraded server for a safe endpoint.
	AccountErasureHistory AccountErasureHistoryInfo `json:"accountErasureHistory"`
}

// AccountErasureHistoryInfo is the public, deployment-wide V2 erasure hint.
// It never contains per-account eligibility; only the authenticated preview
// can decide whether a particular account may enter the workflow.
type AccountErasureHistoryInfo struct {
	Version int  `json:"version"`
	Enabled bool `json:"enabled"`
}

// Response is the payload for GET /api/v1/server/capabilities. The schema is
// additively-evolvable: new fields are optional; old clients ignore unknown
// fields, new clients tolerate missing ones.
type Response struct {
	Server        ServerInfo   `json:"server"`
	Auth          AuthInfo     `json:"auth"`
	Features      FeaturesInfo `json:"features"`
	PolicyVersion string       `json:"policyVersion"`
	// CustomizedSettings lists the user-visible settings this self-hosted
	// operator changed from their defaults, so clients can apply them and tell
	// people. Omitted when there are none, and always on a hosted instance.
	CustomizedSettings []CustomizedSetting `json:"customizedSettings,omitempty"`
}

// CustomizedSetting is one operator-changed setting. Value and Default share the
// unit that the setting's name states.
type CustomizedSetting struct {
	Setting string `json:"setting"`
	Value   int64  `json:"value"`
	Default int64  `json:"default"`
}

// customizedSettings lists each setting whose effective value differs from what
// an instance without that setting would use.
func customizedSettings(cfg *config.Config) []CustomizedSetting {
	var out []CustomizedSetting
	planCap := entitlements.For(entitlements.TierPremium).MaxAttachmentBytes // every self-hosted user's tier
	if limit := cfg.InstanceUploadLimit(); limit > 0 && limit != planCap {
		out = append(out, CustomizedSetting{Setting: settingAttachmentMaxBytes, Value: limit, Default: planCap})
	}
	return out
}

func oauthProvidersForInstance(cfg *config.Config, selfHosted bool) []string {
	if selfHosted {
		if cfg.CVNetSSO.Enabled {
			return []string{"cvnet"}
		}
		return []string{}
	}
	providers := []string{}
	if cfg.GoogleSSO.Enabled {
		providers = append(providers, "google")
	}
	if cfg.AppleSSO.Enabled {
		providers = append(providers, "apple")
	}
	return providers
}

// GetCapabilities returns the capability descriptor. Public — no auth.
func (h *Handler) GetCapabilities(c *gin.Context) {
	instanceType := config.NormalizeInstanceType(h.cfg.InstanceType)

	mfaMethods := []string{"totp"}
	if h.cfg.WebAuthnRPID != "" {
		mfaMethods = append(mfaMethods, "webauthn")
	}

	selfHosted := config.IsSelfHostedInstance(instanceType)
	oauthProviders := oauthProvidersForInstance(h.cfg, selfHosted)

	entitlementMode := config.InstanceTypeSaaS
	if instanceType == config.InstanceTypeSelfHosted {
		entitlementMode = entitlementSelfHosted
	}

	// Guard the zero-value Config{} test path; Load() already defaults
	// SERVER_VERSION to "dev".
	serverVersion := h.cfg.ServerVersion
	if serverVersion == "" {
		serverVersion = defaultServerVersion
	}
	emailPolicy := config.EffectiveEmailPolicy(instanceType, h.cfg.EmailPolicy)
	agePolicy := config.EffectiveAgePolicy(instanceType, h.cfg.AgePolicy)

	resp := Response{
		Server: ServerInfo{
			Name:         "Concord Voice",
			Version:      serverVersion,
			InstanceType: instanceType,
		},
		Auth: AuthInfo{
			EmailVerificationRequired: emailPolicy == config.EmailPolicyRequired,
			ServiceInviteRequired:     selfHosted,
			EmailPolicy:               emailPolicy,
			AgePolicy:                 agePolicy,
			LocalRecoveryModes:        config.LocalRecoveryModes(selfHosted, emailPolicy),
			MFAEnabled:                true,
			MFAMethods:                mfaMethods,
			MFARequiredAtSignup:       h.cfg.RequireMFAAtSignup,
			PasskeysSupported:         h.cfg.WebAuthnRPID != "",
			TermsURL:                  h.cfg.TermsURL,
			PrivacyPolicyURL:          h.cfg.PrivacyPolicyURL,
			OAuthProviders:            oauthProviders,
			LDAPEnabled:               false,
			SAMLEnabled:               false,
		},
		Features: FeaturesInfo{
			CollectionPagesV1:               h.collectionPagesV1,
			VoiceTiersSupported:             instanceType == config.InstanceTypeSaaS,
			E2EEEnforcedEverywhere:          true,
			MaxMembersPerServer:             maxMembersPerServer,
			MaxGroupDMMembers:               dmlimits.MaxGroupParticipants,
			EntitlementMode:                 entitlementMode,
			ActivityHistorySupported:        activityHistorySupported(h.cfg),
			MemberManagement:                h.memberManagement,
			ChunkedAttachmentUpload:         h.chunkedAttachmentUpload,
			PurgeKeepsPinned:                true,
			ExpirationPinnedPolicySupported: true,
			MFAEnforcedDangerousActions:     h.mfaEnforcedDangerousActions,
			ServerTagsSupported:             true,
			LinkPreviewPolicySync:           true,
			ConnectionVaultSync:             !selfHosted,
			VanityInvitesSupported:          true,
			AirspaceSupported:               true,
			ContentReportingSupported:       !selfHosted && h.contentReportingSupported,
			AccountErasureHistory:           AccountErasureHistoryInfo{Version: 2, Enabled: false},
		},
		PolicyVersion:      policyVersion,
		CustomizedSettings: customizedSettings(h.cfg),
	}
	if h.cfg.PhoneMFA.Available() {
		resp.Auth.PhoneMFA = &PhoneMFAInfo{
			Enabled:                 true,
			Routes:                  phoneMFARoutes(h.cfg.PhoneMFA.PublicRoutes()),
			ConsentVersion:          h.cfg.PhoneMFA.ConsentVersion,
			ConsentRetentionDays:    h.cfg.PhoneMFA.ConsentRetentionDays,
			TermsURL:                h.cfg.PhoneMFA.TermsURL,
			PrivacyURL:              h.cfg.PhoneMFA.PrivacyURL,
			MobilePolicyURL:         h.cfg.PhoneMFA.MobilePolicyURL,
			RecoverySupported:       true,
			EnrollmentPolicyVersion: 1,
		}
	}
	if h.chunkedAttachmentUpload {
		// Route reachability is the outer gate. v3 additionally requires the
		// enforced desktop reader floor: advertising an unreadable format would
		// strand an admitted older client. Empty, malformed, and older floors
		// deliberately retain v2-only advertisement.
		resp.Features.AttachmentEnvelopeVersions = []int{2}
		configured, configuredErr := clientversion.Parse(h.cfg.ClientMinVersion)
		if configuredErr == nil && clientversion.Compare(configured,
			clientversion.Version{Major: 0, Minor: 2, Patch: 44}) >= 0 {
			resp.Features.AttachmentEnvelopeVersions = []int{2, 3}
		}
	}

	c.Header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	c.Header("Pragma", "no-cache")
	c.JSON(http.StatusOK, resp)
}

func activityHistorySupported(cfg *config.Config) *bool {
	if cfg == nil || !cfg.ActivityHistoryClusterEnabled ||
		!cfg.ControlPlaneReplicaCountExplicit || cfg.ControlPlaneReplicaCount != 1 {
		return nil
	}
	supported := true
	return &supported
}
