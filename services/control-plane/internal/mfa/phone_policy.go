package mfa

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

// PhonePolicyPhase identifies which decision is being evaluated.
type PhonePolicyPhase string

const (
	// PhonePolicyOffer governs presentation, without authorizing a send.
	PhonePolicyOffer PhonePolicyPhase = "offer"
	// PhonePolicyReserve checks a resolved contact before reserving delivery.
	PhonePolicyReserve PhonePolicyPhase = "reserve"
	// PhonePolicyDispatch is the final decision before committing a permit.
	PhonePolicyDispatch PhonePolicyPhase = "dispatch"
	// PhonePolicyActivate rechecks an approved enrollment before changing factors.
	PhonePolicyActivate PhonePolicyPhase = "activate"
)

// PhonePolicyRequest contains server-resolved inputs. Enrollment offers have
// no destination or route yet. Neither an offer nor a reservation permits I/O.
type PhonePolicyRequest struct {
	UserID, DestinationDigest, DispatchID string
	Purpose                               PhoneOperationPurpose
	Route                                 config.PhoneMFARoute
	Phase                                 PhonePolicyPhase
}

// PhonePolicy is optional. Set Required even if constructing an adapter fails.
// Allow must use the supplied transaction, never commit it and never perform
// network I/O. Offers are read-only. At dispatch and activation, hold policy rows
// through commit to serialize revocation with the decision. Accounting belongs
// in the dispatch phase, keyed by DispatchID and committed with the permit.
type PhonePolicy struct {
	Required bool
	Allow    func(context.Context, *sql.Tx, PhonePolicyRequest) (bool, error)
}

func (p PhonePolicy) allows(ctx context.Context, tx *sql.Tx, r PhonePolicyRequest) bool {
	return p.check(ctx, tx, r) == nil
}

// check returns nil when the policy allows r and ErrPhoneMFAUnavailable when
// it refuses. An adapter failure is logged and refuses with
// ErrPhoneMFAUnavailable wrapping the adapter's error.
func (p PhonePolicy) check(ctx context.Context, tx *sql.Tx, r PhonePolicyRequest) error {
	if p.Allow == nil {
		if p.Required {
			return ErrPhoneMFAUnavailable
		}
		return nil
	}
	allowed, err := p.Allow(ctx, tx, r)
	if err != nil {
		slog.Default().Error("Phone policy adapter failed",
			"failure_class", "phone_policy_adapter", "phase", string(r.Phase), "error", err)
		return fmt.Errorf("%w: %w", ErrPhoneMFAUnavailable, err)
	}
	if !allowed {
		return ErrPhoneMFAUnavailable
	}
	return nil
}

func (p *PhoneOperations) allowsPhoneOffer(ctx context.Context, userID string, purpose PhoneOperationPurpose, digest string, route config.PhoneMFARoute) bool {
	if !p.PhoneAvailable() || userID == "" {
		return false
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		_ = phoneGateError(err, "phone_offer_begin")
		return false
	}
	defer rollbackPhone(tx)
	if _, err = phonedispatch.OpenRevision(ctx, tx); err != nil {
		_ = phoneGateError(err, "phone_offer_open_revision")
		return false
	}
	return p.policy.allows(ctx, tx, PhonePolicyRequest{
		UserID: userID, Purpose: purpose, DestinationDigest: digest, Route: route, Phase: PhonePolicyOffer,
	})
}

func (p *PhoneOperations) authorizeSend(ctx context.Context, tx *sql.Tx, d phoneDispatch, purpose PhoneOperationPurpose, phase PhonePolicyPhase) error {
	return p.policy.check(ctx, tx, PhonePolicyRequest{
		UserID: d.userID, Purpose: purpose, DestinationDigest: d.digest, DispatchID: d.nonce, Route: d.route, Phase: phase,
	})
}

// Finalize the reservation under the same account, generation, operation and
// destination locks. The permit and database effects commit atomically.
func (p *PhoneOperations) admitSend(ctx context.Context, tx *sql.Tx, d phoneDispatch, purpose PhoneOperationPurpose) error {
	if err := p.authorizeSend(ctx, tx, d, purpose, PhonePolicyDispatch); err != nil {
		return err
	}
	// Count authorized attempts before taking the gate lock. Never make
	// operator closure wait for Redis. A concurrent stop or failed commit
	// can cost one attempt, but cannot authorize a send.
	limitCtx, cancel := context.WithDeadline(ctx, d.deadline)
	defer cancel()
	if err := p.charge(limitCtx, "send", d.userID, d.digest); err != nil {
		return err
	}
	if !time.Now().Before(d.deadline) {
		return ErrPhoneMFAUnavailable
	}
	if err := phonedispatch.Admit(limitCtx, tx, d.revision, d.nonce); err != nil {
		return phoneGateError(err, "phone_dispatch_admit")
	}
	return nil
}
