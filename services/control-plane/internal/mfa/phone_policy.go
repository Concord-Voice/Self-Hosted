package mfa

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/lib/pq"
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
	// PhonePolicyCheck authorizes a provider check before reserving it.
	PhonePolicyCheck PhonePolicyPhase = "check"
	// PhonePolicyApprove authorizes recording a successful provider response.
	PhonePolicyApprove PhonePolicyPhase = "approve"
	// PhonePolicyUse authorizes use of a saved or fresh approval.
	PhonePolicyUse PhonePolicyPhase = "use"
	// PhonePolicyActivate rechecks an approved enrollment before changing factors.
	PhonePolicyActivate PhonePolicyPhase = "activate"
)

// PhonePolicyRequest contains server-resolved inputs. Enrollment offers have
// no destination or route yet. Neither an offer nor a reservation permits I/O.
type PhonePolicyRequest struct {
	UserID, DestinationDigest string
	// OperationID is stable across retries and checks. Offers have no operation.
	// DispatchID identifies an individual send at reserve and dispatch only.
	OperationID, DispatchID string
	Purpose                 PhoneOperationPurpose
	Route                   config.PhoneMFARoute
	Phase                   PhonePolicyPhase
}

// PhonePolicy is optional. Set Required even if constructing an adapter fails.
// Allow must use the supplied transaction, never commit it and never perform
// network I/O. Offers are read-only. Bind the original grant to OperationID
// at first committed dispatch. Never rebind a retry or proof to a newer grant.
// Check validity for each route and hold policy locks through the protected
// commit. Only dispatch charges usage, keyed by DispatchID, with the permit.
type PhonePolicy struct {
	Required bool
	Allow    func(context.Context, *sql.Tx, PhonePolicyRequest) (bool, error)
}

func (p PhonePolicy) allows(ctx context.Context, tx *sql.Tx, r PhonePolicyRequest) bool {
	return p.check(ctx, tx, r) == nil
}

// Keep the cause available to errors.Is without exposing arbitrary adapter
// text to a downstream logger.
type phonePolicyError struct{ cause error }

func (e phonePolicyError) Error() string   { return ErrPhoneMFAUnavailable.Error() }
func (e phonePolicyError) Unwrap() []error { return []error{ErrPhoneMFAUnavailable, e.cause} }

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
			"failure_class", "phone_policy_adapter", "phase", string(r.Phase))
		return phonePolicyError{cause: err}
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
		UserID: d.userID, Purpose: purpose, DestinationDigest: d.digest,
		OperationID: d.id, DispatchID: d.nonce, Route: d.route, Phase: phase,
	})
}

// A verification may satisfy challenges sent by several routes. The provider
// reports only a status. Every matching route must still be authorized.
func (p PhonePolicy) checkRoutes(ctx context.Context, tx *sql.Tx, request PhonePolicyRequest, routes []string) error {
	if len(routes) == 0 {
		return ErrPhoneMFAInvalid
	}
	for _, route := range routes {
		request.Route = config.PhoneMFARoute(route)
		if err := p.check(ctx, tx, request); err != nil {
			return err
		}
	}
	return nil
}

// authorizeProofTx runs in the transaction recording or using an approval.
// The caller validates the specific proof state. Recovery tokens also need
// this check after their operation is consumed. No send permit is involved.
func (p *PhoneOperations) authorizeProofTx(ctx context.Context, tx *sql.Tx, proof PhoneProof, phases ...PhonePolicyPhase) error {
	if p.policy.Allow == nil && !p.policy.Required {
		return nil
	}
	var digest string
	var routes []string
	err := tx.QueryRowContext(ctx, `SELECT o.destination_digest, ARRAY(
   SELECT c.route FROM phone_mfa_challenges c
   WHERE c.operation_id=o.operation_id AND c.provider_generation=o.provider_generation
     AND c.provider_state='approved'
   ORDER BY c.route FOR UPDATE
  )
  FROM phone_mfa_operations o
  WHERE o.operation_id=$1 AND o.user_id=$2 AND o.purpose=$3
   AND o.provider_generation=$4 AND o.state IN ('approved','consumed')
   AND o.expires_at>clock_timestamp()
  FOR UPDATE OF o`, proof.OperationID, proof.UserID, proof.Purpose, p.generationID).Scan(&digest, pq.Array(&routes))
	if err != nil {
		return fmt.Errorf("read phone approval policy inputs: %w", phoneLookupErr(err))
	}
	for _, phase := range phases {
		if err := p.policy.checkRoutes(ctx, tx, PhonePolicyRequest{
			UserID: proof.UserID, OperationID: proof.OperationID, Purpose: proof.Purpose,
			DestinationDigest: digest, Phase: phase,
		}, routes); err != nil {
			return err
		}
	}
	return nil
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
