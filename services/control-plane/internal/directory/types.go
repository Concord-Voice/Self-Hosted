package directory

import (
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
)

const (
	// NSFWFilterExclude hides all effective_nsfw=true servers (default).
	NSFWFilterExclude = "exclude"
	// NSFWFilterInclude returns both SFW and NSFW servers (eligible users only).
	NSFWFilterInclude = "include"
	// NSFWFilterOnly returns only effective_nsfw=true servers (eligible users only).
	NSFWFilterOnly = "only"

	defaultSearchLimit = 24
	maxSearchLimit     = 50
)

// PublicServerListing is one non-curated Airspace search result item.
type PublicServerListing struct {
	ServerID        string            `json:"server_id"`
	Name            string            `json:"name"`
	Description     string            `json:"description"`
	IconURL         *string           `json:"icon_url"`
	BannerURL       *string           `json:"banner_url"`
	PrimaryLanguage string            `json:"primary_language"`
	Tags            []string          `json:"tags"`
	Keywords        []string          `json:"keywords"`
	IsAdultsOnly    bool              `json:"is_adults_only"`
	IsNSFW          bool              `json:"is_nsfw"`
	AutoNSFW        bool              `json:"auto_nsfw"`
	EffectiveNSFW   bool              `json:"effective_nsfw"`
	MemberCount     int               `json:"member_count"`
	InviteCode      string            `json:"invite_code"`
	ServerTier      string            `json:"server_tier"`
	ServerTag       *models.ServerTag `json:"server_tag"`
	ListedAt        time.Time         `json:"listed_at"`
}

// ServerDirectoryConfig is the admin-facing directory state for a server.
type ServerDirectoryConfig struct {
	ServerID        string     `json:"server_id"`
	IsListed        bool       `json:"is_listed"`
	Description     string     `json:"description"`
	PrimaryLanguage string     `json:"primary_language"`
	Tags            []string   `json:"tags"`
	Keywords        []string   `json:"keywords"`
	IsAdultsOnly    bool       `json:"is_adults_only"`
	IsNSFW          bool       `json:"is_nsfw"`
	AutoNSFW        bool       `json:"auto_nsfw"`
	EffectiveNSFW   bool       `json:"effective_nsfw"`
	InviteCode      *string    `json:"invite_code,omitempty"`
	ListedAt        *time.Time `json:"listed_at,omitempty"`
	DelistedAt      *time.Time `json:"delisted_at,omitempty"`
	DelistedReason  *string    `json:"delisted_reason,omitempty"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
}

// UpsertDirectoryRequest is the payload for PUT /api/v1/servers/:id/directory.
type UpsertDirectoryRequest struct {
	IsListed        bool     `json:"is_listed"`
	Description     string   `json:"description"`
	PrimaryLanguage string   `json:"primary_language"`
	Tags            []string `json:"tags"`
	Keywords        []string `json:"keywords"`
	IsAdultsOnly    bool     `json:"is_adults_only"`
	IsNSFW          *bool    `json:"is_nsfw"`
	MFACode         string   `json:"mfa_code,omitempty"`
}

// RotateInviteRequest is the optional payload for POST /api/v1/servers/:id/directory/rotate-invite.
type RotateInviteRequest struct {
	MFACode string `json:"mfa_code,omitempty"`
}

// AdminDelistRequest is the payload for POST /api/v1/admin/directory/servers/:id/delist.
type AdminDelistRequest struct {
	Reason string `json:"reason"`
}

// AdminReinstateRequest is the optional payload for POST /api/v1/admin/directory/servers/:id/reinstate.
type AdminReinstateRequest struct {
	Reason string `json:"reason"`
}
