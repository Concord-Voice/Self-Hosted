// Package serviceinvites implements one-time, service-bound admission invites
// and service-scoped owner/admin authority for self-hosted Concord Voice
// deployments (Concord-Voice/Self-Hosted#115).
//
// It keeps service admission completely separate from community server_invites
// and redemption_codes. Secrets carry 192 bits of CSPRNG entropy, are stored
// solely as domain-separated SHA-256 digests, and are never logged or passed
// in URLs/query strings.
package serviceinvites

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// InviteKind discriminates member admission invites from operator-only owner bootstrap invites.
type InviteKind string

// InviteKind values.
const (
	KindMember         InviteKind = "member"
	KindOwnerBootstrap InviteKind = "owner_bootstrap"
)

// InviteStatus reflects the persisted state machine status.
type InviteStatus string

// InviteStatus values.
const (
	StatusActive   InviteStatus = "active"
	StatusReserved InviteStatus = "reserved"
	StatusConsumed InviteStatus = "consumed"
	StatusRevoked  InviteStatus = "revoked"
)

// ReservationKind discriminates local pending registrations from SSO ceremonies.
type ReservationKind string

// ReservationKind values.
const (
	ReservationLocalPending ReservationKind = "local_pending"
	ReservationSSOCeremony  ReservationKind = "sso_ceremony"
)

// ConsumptionChannel records how an invite was permanently consumed.
type ConsumptionChannel string

// ConsumptionChannel values.
const (
	ConsumedLocalRegister       ConsumptionChannel = "local_register"
	ConsumedSSONewAccount       ConsumptionChannel = "sso_new_account"
	ConsumedSSOExistingFallback ConsumptionChannel = "sso_existing_fallback"
)

// Role represents a service-scoped authority role in `service_roles` (disjoint from community RBAC).
type Role string

// Role values.
const (
	RoleOwner Role = "owner"
	RoleAdmin Role = "admin"
)

// IssuedVia records which authority path issued or revoked an invite.
type IssuedVia string

// IssuedVia values.
const (
	ViaCLI         IssuedVia = "cli"
	ViaAdminUser   IssuedVia = "admin_user"
	ViaServiceRole IssuedVia = "service_role"
)

const (
	// MinTTL is the minimum allowed invite lifetime.
	MinTTL = 5 * time.Minute
	// MaxTTL is the maximum allowed invite lifetime.
	MaxTTL = 30 * 24 * time.Hour
	// DefaultTTL is used when a caller omits TTL.
	DefaultTTL = 24 * time.Hour

	// MaxActiveInvites caps live unconsumed invites per service.
	MaxActiveInvites = 500
	// MaxInviteReservations bounds how many times a single invite may be reserved.
	MaxInviteReservations = 5
	// MaxNoteLength bounds optional operator notes.
	MaxNoteLength = 160
	// DefaultListLimit is used when a caller omits limit.
	DefaultListLimit = 100
	// MaxListLimit caps list query sizes.
	MaxListLimit = 200
)

// ParseTTLSeconds validates a caller-supplied TTL in seconds before converting
// to time.Duration, preventing negative silent fallbacks and int64 overflow.
// A zero value selects DefaultTTL.
func ParseTTLSeconds(seconds int64) (time.Duration, error) {
	if seconds == 0 {
		return DefaultTTL, nil
	}
	minSeconds := int64(MinTTL / time.Second)
	maxSeconds := int64(MaxTTL / time.Second)
	if seconds < minSeconds || seconds > maxSeconds {
		return 0, ErrInvalidRequest
	}
	return time.Duration(seconds) * time.Second, nil
}

// Sentinel errors collapsed to uniform HTTP status codes where exposed pre-auth.
var (
	ErrInvalidInvite        = errors.New("service invite is invalid or unavailable")
	ErrInviteRequired       = errors.New("service invite code is required")
	ErrOwnerExists          = errors.New("service owner already exists")
	ErrTooManyActiveInvites = errors.New("active service invite limit reached")
	ErrForbidden            = errors.New("forbidden")
	ErrNotFound             = errors.New("service invite not found")
	ErrAlreadyTerminal      = errors.New("service invite is already consumed or revoked")
	ErrInvalidRequest       = errors.New("invalid service invite request")
)

// Actor identifies who issued or revoked a service invite.
type Actor struct {
	Via     IssuedVia
	UserID  *uuid.UUID
	AdminID *uuid.UUID
}

// IssueRequest configures creation of a new service admission invite.
type IssueRequest struct {
	Kind  InviteKind
	TTL   time.Duration
	Note  string
	Actor Actor
}

// IssuedInvite is returned ONCE at issuance time and holds the plaintext secret.
// Never log or persist Code.
type IssuedInvite struct {
	Summary InviteSummary
	Code    string
}

// InviteSummary is the safe read model (never contains plaintext code or digest).
type InviteSummary struct {
	ID              uuid.UUID  `json:"id"`
	CodeHint        string     `json:"code_hint"`
	InviteKind      InviteKind `json:"invite_kind"`
	Note            *string    `json:"note,omitempty"`
	Status          string     `json:"status"`
	ExpiresAt       time.Time  `json:"expires_at"`
	IssuedVia       IssuedVia  `json:"issued_via"`
	ConsumedAt      *time.Time `json:"consumed_at,omitempty"`
	ConsumedByUser  *uuid.UUID `json:"consumed_by_user_id,omitempty"`
	ConsumedVia     *string    `json:"consumed_via,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	RevokedVia      *string    `json:"revoked_via,omitempty"`
	ReservationKind *string    `json:"reservation_kind,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// ReserveInput captures parameters for atomic invite reservation inside a tx.
type ReserveInput struct {
	Code            string
	ReservationID   uuid.UUID
	ReservationKind ReservationKind
	OwnerDigest     []byte
	ExpiresAt       time.Time
}

// ConsumeInput captures parameters for atomic consumption inside a tx.
type ConsumeInput struct {
	OwnerDigest []byte
	UserID      uuid.UUID
	Via         ConsumptionChannel
}

// GrantRoleRequest configures a service_roles upsert.
type GrantRoleRequest struct {
	UserID          uuid.UUID
	Role            Role
	GrantedVia      string
	GrantedByUserID *uuid.UUID
	GrantedByAdmin  *uuid.UUID
}
