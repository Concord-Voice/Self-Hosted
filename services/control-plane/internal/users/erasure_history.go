package users

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	eh "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

// HistoryAuthority shares the existing session, private-call and step-up
// barriers. No legacy job or account deletion is reachable from this adapter.
type HistoryAuthority struct{ Account *AccountService }

type historyAttempt struct {
	service    *AccountService
	request    AccountErasureRequest
	candidates []uuid.UUID
	authority  lf.UserAuthority
	revoked    []lf.DeliveryOwner
	proofErr   error
}

// Start checks the erasure prerequisites and reserves a proof attempt for the caller.
func (h HistoryAuthority) Start(ctx context.Context, a lf.AccessIdentity, p eh.ConfirmRequest) (eh.Attempt, error) {
	s := h.Account
	if s == nil || !s.AudienceFenceWired() {
		return nil, eh.ErrUnavailable
	}
	req := AccountErasureRequest{Actor: a, Password: p.Password, MFACode: p.MFACode}
	if !requestIsErasureActor(ctx, req) {
		return nil, eh.ErrUnauthorized
	}
	candidates, err := s.erasurePrivateCallCandidates(ctx, a.UserID)
	if err != nil {
		return nil, eh.ErrUnavailable
	}
	if err = s.requireChannelFencerForErasure(ctx, a.UserID); err != nil {
		return nil, eh.ErrUnavailable
	}
	attempt, charge, stepErr := s.PrepareAccountErasure(ctx, a.UserID.String(), p.Password, p.MFACode)
	if stepErr != nil {
		return nil, historyProofError(stepErr)
	}
	req.PasswordAttempt = attempt
	req.MFACharge = charge
	return &historyAttempt{service: s, request: req, candidates: candidates}, nil
}

func historyProofError(err error) error {
	var proof *stepup.Error
	if errors.As(err, &proof) {
		switch proof.Status {
		case http.StatusTooManyRequests:
			return eh.ErrLimited
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
			return eh.ErrUnauthorized
		}
	}
	return eh.ErrUnavailable
}

func (h *historyAttempt) Lock(ctx context.Context, tx *sql.Tx) error {
	id, authority, err := lockErasureSubjects(ctx, tx, h.request.Actor.UserID.String(), h.candidates)
	if err != nil {
		return eh.ErrConflict
	}
	if err = guardErasureActorTx(ctx, tx, id); err != nil {
		return eh.ErrUnauthorized
	}
	if _, err = readCurrentErasurePrivateCallCandidates(ctx, tx, id, h.candidates); err != nil {
		return eh.ErrConflict
	}
	// Populated ownership is always a blocker. An acknowledgement or an
	// ordinary purge request cannot authorize an implicit transfer.
	protected, err := lockProtectedErasureOwnedServersTx(ctx, tx, id)
	if err != nil {
		return eh.ErrUnavailable
	}
	if len(protected) != 0 {
		return eh.ErrConflict
	}
	h.authority = authority
	return nil
}

func (h *historyAttempt) Verify(ctx context.Context, tx *sql.Tx) error {
	h.proofErr = h.service.verifyErasureStepUpTx(ctx, tx, h.request.Actor.UserID, h.request)
	if h.proofErr != nil {
		return historyProofError(h.proofErr)
	}
	return nil
}

func (h *historyAttempt) Disable(ctx context.Context, tx *sql.Tx, operationID uuid.UUID) error {
	id := h.request.Actor.UserID
	targets, err := lf.CaptureUserTargetsTx(ctx, tx, h.authority, nil)
	if err != nil {
		return eh.ErrUnavailable
	}
	revoked, err := lf.RevokeFamiliesTx(ctx, tx, targets, lf.AuthCause{Scope: lf.ScopeUser, Reason: lf.ReasonErasure})
	if err != nil {
		return eh.ErrUnavailable
	}
	h.revoked = revoked.Owners
	res, err := tx.ExecContext(ctx, `UPDATE users SET disabled=TRUE,disabled_reason='account_erasure',disabled_at=NOW()
 WHERE id=$1 AND NOT disabled`, id)
	if err != nil {
		return eh.ErrUnavailable
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return eh.ErrConflict
	}
	audience, err := presence.ComputeCustomTextAudience(ctx, tx, id)
	if err != nil {
		return eh.ErrUnavailable
	}
	viewers := make([]uuid.UUID, 0, len(audience))
	for viewer := range audience {
		viewers = append(viewers, viewer)
	}
	payload, err := json.Marshal(viewers)
	if err != nil {
		return eh.ErrUnavailable
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key,payload)
   SELECT $1,'presence','admission',jsonb_build_object('custom_text',$2::jsonb,'graph_presence',
   CASE WHEN EXISTS (SELECT FROM user_presence_settings WHERE user_id=$3 AND master_enabled AND custom_text_tier>0 AND COALESCE(custom_text,'')<>'')
   THEN $2::jsonb ELSE '[]'::jsonb END)`, operationID, string(payload), id)
	if err != nil {
		return eh.ErrUnavailable
	}
	return nil
}

func (h *historyAttempt) Finish(ctx context.Context, result error) {
	h.service.settleErasurePasswordAttempt(h.request.PasswordAttempt, "Could not settle account-erasure password attempt")
	h.service.refundBusyErasure(ctx, h.proofErr, h.request.MFACharge)
	if result == nil && len(h.revoked) > 0 {
		h.service.closeErasedFamilies(ctx, h.revoked)
	}
}
