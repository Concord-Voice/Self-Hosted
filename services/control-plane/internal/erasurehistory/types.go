// Package erasurehistory models the versioned, explicit account erasure decision.
// No HTTP or background service enables the scoped workflow in this release.
package erasurehistory

import (
	"context"
	"database/sql"
	"errors"
	"time"

	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/google/uuid"
)

const MaxContexts = 128

type Action string

const (
	KeepEligible  Action = "keep_eligible"
	PurgeAuthored Action = "purge_authored"
	Ready                = "ready"
	EmailRequired        = "email_confirmation_required"
	InProgress           = "erasure_in_progress"
	Completed            = "completed"
	Restricted           = "restricted"
	Expired              = "expired"
	Cancelled            = "cancelled"
)

var (
	ErrInvalid      = errors.New("invalid erasure request")
	ErrUnauthorized = errors.New("erasure authorization failed")
	ErrConflict     = errors.New("erasure review is stale or conflicts")
	ErrUnavailable  = errors.New("erasure contract unavailable")
	ErrLimited      = errors.New("erasure rate limited")
)

type Decision struct {
	ContextID         uuid.UUID `json:"context_id"`
	Revision          string    `json:"revision"`
	ApproveRetirement bool      `json:"approve_retirement"`
}

type Effect struct {
	ContextID uuid.UUID `json:"context_id"`
	Kind      string    `json:"kind"`
	Revision  string    `json:"revision"`
	Effect    string    `json:"effect"`
}

type Preview struct {
	PreviewID         string    `json:"preview_id"`
	Revision          string    `json:"revision"`
	CapabilityVersion string    `json:"capability_version"`
	DisclosureVersion string    `json:"disclosure_version"`
	Operator          string    `json:"operator"`
	PolicyURL         string    `json:"policy_url"`
	ExpiresAt         time.Time `json:"expires_at"`
	AllowedActions    []Action  `json:"allowed_actions"`
	Blockers          []string  `json:"blockers"`
	ContextEffects    []Effect  `json:"context_effects"`
	FixedLosses       []string  `json:"fixed_losses"`
}

type PrepareRequest struct {
	PreviewID         string     `json:"preview_id"`
	Revision          string     `json:"revision"`
	CapabilityVersion string     `json:"capability_version"`
	DisclosureVersion string     `json:"disclosure_version"`
	Action            Action     `json:"history_action"`
	OperationNonce    uuid.UUID  `json:"operation_nonce"`
	ContextDecisions  []Decision `json:"context_decisions"`
}

type Review struct {
	OperationID       uuid.UUID  `json:"operation_id"`
	OperationNonce    uuid.UUID  `json:"operation_nonce"`
	ReviewRevision    string     `json:"review_revision"`
	Action            Action     `json:"history_action"`
	ContextDecisions  []Decision `json:"context_decisions"`
	State             string     `json:"state"`
	StatusSecret      string     `json:"status_secret,omitempty"`
	ExpiresAt         time.Time  `json:"expires_at"`
	Operator          string     `json:"operator"`
	PolicyURL         string     `json:"policy_url"`
	DisclosureVersion string     `json:"disclosure_version"`
	CapabilityVersion string     `json:"capability_version"`
	FixedLosses       []string   `json:"fixed_losses"`
}

type CancelRequest struct {
	OperationID uuid.UUID `json:"operation_id"`
}
type ConfirmRequest struct {
	OperationID      uuid.UUID  `json:"operation_id"`
	OperationNonce   uuid.UUID  `json:"operation_nonce"`
	Action           Action     `json:"history_action"`
	ReviewRevision   string     `json:"review_revision"`
	ContextDecisions []Decision `json:"context_decisions"`
	Password         string     `json:"password"`
	MFACode          string     `json:"mfa_code,omitempty"`
	EmailToken       string     `json:"email_token,omitempty"`
}
type StatusRequest struct {
	OperationID  uuid.UUID `json:"operation_id"`
	StatusSecret string    `json:"status_secret"`
}
type Result struct {
	State        string `json:"state"`
	Action       Action `json:"history_action,omitempty"`
	ActiveDone   bool   `json:"active_done"`
	DeliveryDone bool   `json:"delivery_done"`
	StorageDone  bool   `json:"storage_done"`
}

// Authority adapts the existing account service. Start reserves the shared
// proof budget outside the transaction. Finish settles it after rollback or
// commit, and disconnects revoked families only on confirmed admission.
type Authority interface {
	Start(context.Context, lf.AccessIdentity, ConfirmRequest) (Attempt, error)
}
type Attempt interface {
	Lock(context.Context, *sql.Tx) error
	Verify(context.Context, *sql.Tx) error
	Disable(context.Context, *sql.Tx, uuid.UUID) error
	Finish(context.Context, error)
}
type Mailer interface {
	Send(context.Context, uuid.UUID, string, string) error
}
type Contract struct {
	Realm, Operator, PolicyURL, CapabilityVersion, DisclosureVersion string
	Key                                                              []byte
}
type Service struct {
	DB        *sql.DB
	Contract  Contract
	Authority Authority
	Mailer    Mailer
	// Qualify must prove reader, writer, content, recovery and operator readiness
	// for the reviewed inventory. There is no production implementation yet.
	Qualify func(context.Context, *sql.Tx, uuid.UUID, Snapshot) error
}
