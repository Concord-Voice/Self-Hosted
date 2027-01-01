// Package erasurehistory models the versioned, explicit account erasure decision.
// No HTTP or background service enables the scoped workflow in this release.
package erasurehistory

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/google/uuid"
)

// MaxContexts bounds the inventory and decisions for a single operation.
const MaxContexts = 128

// Action is the account holder’s explicit choice for authored history.
type Action string

// The two history choices have no default. The remaining constants identify operation states.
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

// These errors classify refusals without exposing the underlying account or database state.
var (
	ErrInvalid      = errors.New("invalid erasure request")
	ErrUnauthorized = errors.New("erasure authorization failed")
	ErrConflict     = errors.New("erasure review is stale or conflicts")
	ErrUnavailable  = errors.New("erasure contract unavailable")
	ErrLimited      = errors.New("erasure rate limited")
)

// Decision records consent to retire a particular revision of a context.
type Decision struct {
	ContextID         uuid.UUID `json:"context_id"`
	Revision          string    `json:"revision"`
	ApproveRetirement bool      `json:"approve_retirement"`
}

// Effect describes the proposed outcome for a context in a preview.
type Effect struct {
	ContextID uuid.UUID `json:"context_id"`
	Kind      string    `json:"kind"`
	Revision  string    `json:"revision"`
	Effect    string    `json:"effect"`
}

// Preview lists available choices, fixed losses and blockers for a bounded scope.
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

// PrepareRequest binds a choice and context decisions to a versioned preview.
type PrepareRequest struct {
	PreviewID         string     `json:"preview_id"`
	Revision          string     `json:"revision"`
	CapabilityVersion string     `json:"capability_version"`
	DisclosureVersion string     `json:"disclosure_version"`
	Action            Action     `json:"history_action"`
	OperationNonce    uuid.UUID  `json:"operation_nonce"`
	ContextDecisions  []Decision `json:"context_decisions"`
}

// Review describes the prepared operation that the account holder must confirm.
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

// CancelRequest identifies the pending operation to withdraw.
type CancelRequest struct {
	OperationID uuid.UUID `json:"operation_id"`
}

// ConfirmRequest repeats the reviewed choice and supplies the required account proofs.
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

// StatusRequest pairs an operation with the receipt issued at preparation.
type StatusRequest struct {
	OperationID  uuid.UUID `json:"operation_id"`
	StatusSecret string    `json:"status_secret"`
}

// Result reports operation progress without exposing the underlying account or contexts.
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

// Attempt coordinates proof verification and revocation for one confirmation.
type Attempt interface {
	Lock(context.Context, *sql.Tx) error
	Verify(context.Context, *sql.Tx) error
	Disable(context.Context, *sql.Tx, uuid.UUID) error
	Finish(context.Context, error)
}

// Mailer delivers the email challenge for an unverified address.
type Mailer interface {
	Send(context.Context, uuid.UUID, string, string) error
}

// Contract binds the operator disclosure and capability version to a deployment.
type Contract struct {
	Realm, Operator, PolicyURL, CapabilityVersion, DisclosureVersion string
	Key                                                              []byte
}

// Service coordinates the scoped erasure workflow using the supplied deployment adapters.
type Service struct {
	// Journal is absent in the disabled deployment. A legacy staged
	// operation without an admission reservation cannot advance context or content work.
	Journal   *erasurejournal.Journal
	DB        *sql.DB
	Contract  Contract
	Authority Authority
	Mailer    Mailer
	// Qualify must prove reader, writer, content, recovery and operator readiness
	// for the reviewed inventory. There is no production implementation yet.
	Qualify func(context.Context, *sql.Tx, uuid.UUID, Snapshot) error
}
