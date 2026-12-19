package billing

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// The five seat endpoints (#2033 spec §8 and §9). Each loads what it needs
// without a lock, then runs one runSeatTx under the seat lock order, re-reads
// under the locks and decides there. Refusals are errSeatRefused and carry
// only their class (and, for a cooldown, its date); enumeration-sensitive
// misses share one byte-identical body.

const seatInviteMaxBody = 1 << 10

type seatInviteRequest struct {
	UserID  string `json:"user_id"`
	Replace bool   `json:"replace"`
}

// SeatInvite is POST /api/v1/billing/seat/invite.
func (s *Service) SeatInvite(c *gin.Context) {
	req, ok := bindStrictJSON(c, seatInviteMaxBody, func(r seatInviteRequest) bool {
		return r.UserID != ""
	})
	if !ok {
		return
	}
	caller, ok := s.seatCaller(c)
	if !ok {
		return
	}
	// A malformed id, the caller's own id, a stranger, a blocked friend and a
	// nonexistent user all get this one 404.
	invitee, err := uuid.Parse(req.UserID)
	if err != nil || invitee == caller {
		abortWebhook(c, http.StatusNotFound, seatErrNotEligible)
		return
	}
	ctx := c.Request.Context()
	var subRowID uuid.UUID
	var stripeSubID, plan string
	err = s.DB.QueryRowContext(ctx, payerWingSQL, caller).Scan(&subRowID, &stripeSubID, &plan)
	if errors.Is(err, sql.ErrNoRows) {
		abortWebhook(c, http.StatusConflict, seatErrNotPayer)
		return
	}
	if err != nil {
		s.seatFailed(c, "invite", withStage(stageSeatRead, err))
		return
	}
	// A Wing replace also moves the displaced holder's tier, so their row joins
	// the lock set; inviteLocked refuses if the open seat changed hands since.
	users := []uuid.UUID{caller, invitee}
	var displaced uuid.UUID
	if req.Replace && !isSquadronPlan(plan) {
		err = s.DB.QueryRowContext(ctx, openSeatHolderSQL, subRowID).Scan(&displaced)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			s.seatFailed(c, "invite", withStage(stageSeatRead, err))
			return
		}
		if err == nil {
			users = append(users, displaced)
		}
	}
	out, err := s.runSeatTx(ctx, stripeSubID, users,
		func(tx *sql.Tx, present map[uuid.UUID]bool) (seatOutcome, error) {
			return s.inviteLocked(ctx, tx, present, seatInviteOp{
				subRowID: subRowID, payer: caller, invitee: invitee, displaced: displaced, replace: req.Replace,
			})
		})
	if err != nil {
		s.seatFailed(c, "invite", err)
		return
	}
	s.afterSeatCommit(ctx, out)
	c.JSON(http.StatusCreated, gin.H{"seat": SeatDTO{
		SeatID:          out.invite.seatID.String(),
		State:           SeatStatePending,
		PayerUserID:     caller.String(),
		HolderUserID:    invitee.String(),
		InviteExpiresAt: out.invite.expiresAt.UTC().Format(time.RFC3339),
	}})
}

// seatInviteOp is one invite as the handler read it before locking. displaced
// is the open seat's holder at that read (uuid.Nil when there was none).
type seatInviteOp struct {
	subRowID, payer, invitee, displaced uuid.UUID
	replace                             bool
}

// inviteLocked is the invite under the advisory key and the users' locks. The
// cooldown is checked before replace revokes anything, so a refused swap
// leaves the old seat intact.
func (s *Service) inviteLocked(ctx context.Context, tx *sql.Tx, present map[uuid.UUID]bool, op seatInviteOp,
) (seatOutcome, error) {
	subRowID, payer, invitee, displaced, replace := op.subRowID, op.payer, op.invitee, op.displaced, op.replace
	if !present[payer] {
		return seatOutcome{}, refuse(http.StatusConflict, seatErrNotPayer)
	}
	if !present[invitee] {
		return seatOutcome{}, refuse(http.StatusNotFound, seatErrNotEligible)
	}
	live, plan, err := parentLive(ctx, tx, subRowID, payer)
	if err != nil {
		return seatOutcome{}, err
	}
	if !live {
		return seatOutcome{}, refuse(http.StatusConflict, seatErrNotPayer)
	}
	var out seatOutcome
	out.subRowID = subRowID
	if out.changes, err = expireStaleInvites(ctx, tx, subRowID); err != nil {
		return seatOutcome{}, err
	}
	var eligible bool
	if err := tx.QueryRowContext(ctx, eligibleInviteeSQL, payer, invitee).Scan(&eligible); err != nil {
		return seatOutcome{}, withStage(stageSeatRead, err)
	}
	if !eligible {
		return seatOutcome{}, refuse(http.StatusNotFound, seatErrNotEligible)
	}
	if err := s.applyInviteCapacity(ctx, tx, &out, plan, payer, invitee, displaced, replace); err != nil {
		return seatOutcome{}, err
	}
	inv := &seatInvite{holder: invitee}
	if err := tx.QueryRowContext(ctx, insertSeatSQL, subRowID, payer, invitee).Scan(&inv.seatID, &inv.expiresAt); err != nil {
		if isUniqueViolation(err) {
			return seatOutcome{}, refuse(http.StatusConflict, seatErrOccupied)
		}
		return seatOutcome{}, withStage(stageSeatWrite, err)
	}
	out.invite = inv
	return out, nil
}

func (s *Service) applyInviteCapacity(ctx context.Context, tx *sql.Tx, out *seatOutcome,
	plan string, payer, invitee, displaced uuid.UUID, replace bool,
) error {
	openSeats, err := readOpenSeatsForUpdate(ctx, tx, out.subRowID)
	if err != nil {
		return err
	}
	if isSquadronPlan(plan) {
		return s.checkSquadronInviteCapacity(openSeats, invitee, plan)
	}
	displacedSeat, err := s.checkWingInviteCapacity(ctx, tx, openSeats, payer, invitee, displaced, replace)
	if err != nil {
		return err
	}
	if displacedSeat == nil {
		return nil
	}
	return s.replaceOpenSeat(ctx, tx, out, displacedSeat.id, payer, displacedSeat.holder, displacedSeat.state)
}

type openSeatRow struct {
	id, holder uuid.UUID
	state      string
}

func readOpenSeatsForUpdate(ctx context.Context, tx *sql.Tx, subRowID uuid.UUID) (out []openSeatRow, err error) {
	rows, err := tx.QueryContext(ctx, openSeatForUpdateSQL, subRowID)
	if err != nil {
		return nil, withStage(stageSeatRead, err)
	}
	defer func() {
		err = errors.Join(err, rows.Close())
	}()
	for rows.Next() {
		var r openSeatRow
		if err := rows.Scan(&r.id, &r.holder, &r.state); err != nil {
			return nil, withStage(stageSeatRead, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, withStage(stageSeatRead, err)
	}
	return out, nil
}

func (s *Service) checkSquadronInviteCapacity(openSeats []openSeatRow, invitee uuid.UUID, plan string) error {
	for _, r := range openSeats {
		if r.holder == invitee {
			return refuse(http.StatusConflict, seatErrOccupied)
		}
	}
	if len(openSeats) >= planSeatCapacity(plan) {
		return refuse(http.StatusConflict, seatErrCapacityFull)
	}
	return nil
}

func (s *Service) checkWingInviteCapacity(ctx context.Context, tx *sql.Tx, openSeats []openSeatRow,
	payer, invitee, displaced uuid.UUID, replace bool,
) (*openSeatRow, error) {
	var first *openSeatRow
	if len(openSeats) > 0 {
		first = &openSeats[0]
		if !replace || first.holder == invitee || first.holder != displaced {
			return nil, refuse(http.StatusConflict, seatErrOccupied)
		}
	}
	until, err := cooldownUntil(ctx, tx, payer, invitee)
	if err != nil {
		return nil, err
	}
	if !until.IsZero() {
		return nil, cooldownRefusal(until)
	}
	return first, nil
}

// replaceOpenSeat ends the seat a replace=true invite displaces: an active
// seat is swapped (its holder loses premium now), a pending one withdrawn.
func (s *Service) replaceOpenSeat(ctx context.Context, tx *sql.Tx, out *seatOutcome,
	seatID, payer, holder uuid.UUID, state string,
) error {
	reason := seatEndPayerWithdrew
	if state == SeatStateActive {
		reason = seatEndPayerSwapped
	}
	seat := seatChange{seatID: seatID, payer: payer, holder: holder}
	return s.endWithTier(ctx, tx, out, seat, state, SeatStateRevoked, reason)
}

func isEntitlingSeatState(state string) bool {
	return state == SeatStateActive || state == SeatStateLeaving
}

// endWithTier ends one open seat (seat names it; its state is ignored) and
// records the change, plus the holder's tier on both sides when the seat was
// entitling (active or leaving).
func (s *Service) endWithTier(ctx context.Context, tx *sql.Tx, out *seatOutcome,
	seat seatChange, fromState, toState, reason string,
) error {
	seatID, payer, holder := seat.seatID, seat.payer, seat.holder
	entitling := isEntitlingSeatState(fromState)
	var before string
	var err error
	if entitling {
		if before, err = seatTier(ctx, tx, holder); err != nil {
			return err
		}
	}
	if err := endSeat(ctx, tx, seatID, toState, reason); err != nil {
		return err
	}
	out.changes = append(out.changes, seatChange{seatID: seatID, payer: payer, holder: holder, state: toState})
	if !entitling {
		return nil
	}
	after, err := seatTier(ctx, tx, holder)
	if err != nil {
		return err
	}
	out.tiers = append(out.tiers, tierMove{user: holder, before: before, after: after})
	return nil
}

// SeatRevoke is DELETE /api/v1/billing/seat: the payer revokes the active
// seat or withdraws the pending invite.
func (s *Service) SeatRevoke(c *gin.Context) {
	caller, ok := s.seatCaller(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	var seatID, holder uuid.UUID
	var stripeSubID string
	err := s.DB.QueryRowContext(ctx, payerOpenSeatSQL, caller).Scan(&seatID, &holder, &stripeSubID)
	if errors.Is(err, sql.ErrNoRows) {
		abortWebhook(c, http.StatusNotFound, seatErrNoSeat)
		return
	}
	if err != nil {
		s.seatFailed(c, "revoke", withStage(stageSeatRead, err))
		return
	}
	out, err := s.runSeatTx(ctx, stripeSubID, []uuid.UUID{caller, holder},
		func(tx *sql.Tx, _ map[uuid.UUID]bool) (seatOutcome, error) {
			return s.revokeSeatLocked(ctx, tx, seatID, caller, holder)
		})
	if err != nil {
		s.seatFailed(c, "revoke", err)
		return
	}
	s.afterSeatCommit(ctx, out)
	c.AbortWithStatus(http.StatusNoContent)
}

// SeatRevokeByID is DELETE /api/v1/billing/seats/:seat_id: the payer revokes an
// active/leaving seat (granting 7d conversion grace when Squadron tenure >= 14d)
// or withdraws a pending invite by seat ID.
func (s *Service) SeatRevokeByID(c *gin.Context) {
	caller, ok := s.seatCaller(c)
	if !ok {
		return
	}
	seatID, err := uuid.Parse(c.Param("seat_id"))
	if err != nil {
		abortWebhook(c, http.StatusNotFound, seatErrNoSeat)
		return
	}
	ctx := c.Request.Context()
	var holder uuid.UUID
	var stripeSubID string
	err = s.DB.QueryRowContext(ctx, seatByPayerIDSQL, seatID, caller).Scan(&holder, &stripeSubID)
	if errors.Is(err, sql.ErrNoRows) {
		abortWebhook(c, http.StatusNotFound, seatErrNoSeat)
		return
	}
	if err != nil {
		s.seatFailed(c, "revoke_by_id", withStage(stageSeatRead, err))
		return
	}
	out, err := s.runSeatTx(ctx, stripeSubID, []uuid.UUID{caller, holder},
		func(tx *sql.Tx, _ map[uuid.UUID]bool) (seatOutcome, error) {
			return s.revokeSeatLocked(ctx, tx, seatID, caller, holder)
		})
	if err != nil {
		s.seatFailed(c, "revoke_by_id", err)
		return
	}
	s.afterSeatCommit(ctx, out)
	c.AbortWithStatus(http.StatusNoContent)
}

func readSeatParentPlanLocked(ctx context.Context, tx *sql.Tx, seatID uuid.UUID) (string, error) {
	var plan string
	err := tx.QueryRowContext(ctx, seatParentPlanSQL, seatID).Scan(&plan)
	if errors.Is(err, sql.ErrNoRows) {
		return "", refuse(http.StatusNotFound, seatErrNoSeat)
	}
	if err != nil {
		return "", withStage(stageSeatRead, err)
	}
	return plan, nil
}

func (s *Service) revokeSeatLocked(ctx context.Context, tx *sql.Tx, seatID, payer, holder uuid.UUID) (seatOutcome, error) {
	plan, err := readSeatParentPlanLocked(ctx, tx, seatID)
	if err != nil {
		return seatOutcome{}, err
	}
	var state string
	var activatedAt sql.NullTime
	err = tx.QueryRowContext(ctx, relockSeatSQL, seatID).Scan(&state, &activatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return seatOutcome{}, refuse(http.StatusNotFound, seatErrNoSeat)
	}
	if err != nil {
		return seatOutcome{}, withStage(stageSeatRead, err)
	}
	reason, ok := revokeEndReason(state)
	if !ok {
		return seatOutcome{}, refuse(http.StatusNotFound, seatErrNoSeat)
	}
	var out seatOutcome
	if isEntitlingSeatState(state) && activatedAt.Valid {
		now := s.now()
		if now.Sub(activatedAt.Time) >= squadronGraceMinTenure {
			if err := grantSquadronGraceTx(ctx, tx, &out, holder, plan, now); err != nil {
				return seatOutcome{}, err
			}
		}
	}
	seat := seatChange{seatID: seatID, payer: payer, holder: holder}
	if err := s.endWithTier(ctx, tx, &out, seat, state, SeatStateRevoked, reason); err != nil {
		return seatOutcome{}, err
	}
	return out, nil
}

func revokeEndReason(state string) (string, bool) {
	switch state {
	case SeatStateActive, SeatStateLeaving:
		return seatEndPayerRevoked, true
	case SeatStatePending:
		return seatEndPayerWithdrew, true
	default:
		return "", false
	}
}

// SeatLeave is POST /api/v1/billing/seat/leave: the holder leaves an active seat.
// Wing leaves take effect immediately (204); Squadron leaves enter the leaving
// state through current_period_end (200 with updated seat).
func (s *Service) SeatLeave(c *gin.Context) {
	caller, ok := s.seatCaller(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	var seatID, payer uuid.UUID
	var stripeSubID string
	err := s.DB.QueryRowContext(ctx, holderActiveSeatSQL, caller).Scan(&seatID, &payer, &stripeSubID)
	if errors.Is(err, sql.ErrNoRows) {
		abortWebhook(c, http.StatusNotFound, seatErrNoSeat)
		return
	}
	if err != nil {
		s.seatFailed(c, "leave", withStage(stageSeatRead, err))
		return
	}
	out, err := s.runSeatTx(ctx, stripeSubID, []uuid.UUID{payer, caller},
		func(tx *sql.Tx, _ map[uuid.UUID]bool) (seatOutcome, error) {
			plan, err := readSeatParentPlanLocked(ctx, tx, seatID)
			if err != nil {
				return seatOutcome{}, err
			}
			if isSquadronPlan(plan) {
				return s.leaveSquadronLocked(ctx, tx, seatID, payer, caller)
			}
			return s.endOpenSeatLocked(ctx, tx, seatID, payer, caller, func(state string) (string, string, bool) {
				return SeatStateLeft, seatEndHolderLeft, state == SeatStateActive
			})
		})
	if err != nil {
		s.seatFailed(c, "leave", err)
		return
	}
	s.afterSeatCommit(ctx, out)
	if out.leavingAt != nil {
		leavingAt := out.leavingAt.UTC().Format(time.RFC3339)
		c.JSON(http.StatusOK, gin.H{"seat": SeatDTO{
			SeatID:          seatID.String(),
			State:           SeatStateLeaving,
			PayerUserID:     payer.String(),
			HolderUserID:    caller.String(),
			InviteExpiresAt: out.expiresAt.UTC().Format(time.RFC3339),
			LeavingAt:       &leavingAt,
		}})
		return
	}
	c.AbortWithStatus(http.StatusNoContent)
}

func (s *Service) leaveSquadronLocked(ctx context.Context, tx *sql.Tx, seatID, payer, holder uuid.UUID) (seatOutcome, error) {
	var state string
	var activatedAt sql.NullTime
	err := tx.QueryRowContext(ctx, relockSeatSQL, seatID).Scan(&state, &activatedAt)
	if errors.Is(err, sql.ErrNoRows) || state != SeatStateActive {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return seatOutcome{}, withStage(stageSeatRead, err)
		}
		return seatOutcome{}, refuse(http.StatusNotFound, seatErrNoSeat)
	}
	var expiresAt time.Time
	if err := tx.QueryRowContext(ctx, leaveSeatSQL, seatID).Scan(&expiresAt); err != nil {
		return seatOutcome{}, withStage(stageSeatWrite, err)
	}
	now := s.now()
	return seatOutcome{
		changes:   []seatChange{{seatID: seatID, payer: payer, holder: holder, state: SeatStateLeaving}},
		expiresAt: expiresAt,
		leavingAt: &now,
	}, nil
}

// endOpenSeatLocked re-reads the seat under its lock and ends it when next
// says the current state allows; otherwise the seat moved first and the op is
// a 404 no_seat.
func (s *Service) endOpenSeatLocked(ctx context.Context, tx *sql.Tx, seatID, payer, holder uuid.UUID,
	next func(state string) (toState, reason string, ok bool),
) (seatOutcome, error) {
	var state string
	var activatedAt sql.NullTime
	err := tx.QueryRowContext(ctx, relockSeatSQL, seatID).Scan(&state, &activatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return seatOutcome{}, refuse(http.StatusNotFound, seatErrNoSeat)
	}
	if err != nil {
		return seatOutcome{}, withStage(stageSeatRead, err)
	}
	toState, reason, ok := next(state)
	if !ok {
		return seatOutcome{}, refuse(http.StatusNotFound, seatErrNoSeat)
	}
	var out seatOutcome
	seat := seatChange{seatID: seatID, payer: payer, holder: holder}
	if err := s.endWithTier(ctx, tx, &out, seat, state, toState, reason); err != nil {
		return seatOutcome{}, err
	}
	return out, nil
}

// SeatAccept is POST /api/v1/billing/seat-invites/:id/accept.
func (s *Service) SeatAccept(c *gin.Context) {
	caller, ok := s.seatCaller(c)
	if !ok {
		return
	}
	seatID, payer, stripeSubID, ok := s.loadOwnInvite(c, caller)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	// Best effort, before any lock (R33): close the caller's own open Checkout
	// so a sheet left open on another device cannot complete into a double
	// pay. Reconcile's holder_subscribed is the backstop when this misses.
	s.preExpireOwnCheckout(ctx, caller)
	out, err := s.runSeatTx(ctx, stripeSubID, []uuid.UUID{payer, caller},
		func(tx *sql.Tx, present map[uuid.UUID]bool) (seatOutcome, error) {
			return s.acceptLocked(ctx, tx, present, seatID, payer, caller)
		})
	if err != nil {
		s.seatFailed(c, "accept", err)
		return
	}
	s.afterSeatCommit(ctx, out)
	c.JSON(http.StatusOK, gin.H{"seat": SeatDTO{
		SeatID:          seatID.String(),
		State:           SeatStateActive,
		PayerUserID:     payer.String(),
		HolderUserID:    caller.String(),
		InviteExpiresAt: out.expiresAt.UTC().Format(time.RFC3339),
	}})
}

// acceptLocked is accept under its locks, in the spec's order: the
// caller-scoped re-read, eligibility again (404), expiry and the parent (410),
// the caller's own live Stripe row (409), the cooldown, then the active-holder
// index.
func (s *Service) acceptLocked(ctx context.Context, tx *sql.Tx, present map[uuid.UUID]bool,
	seatID, payer, holder uuid.UUID,
) (seatOutcome, error) {
	subRowID, plan, err := s.validateAcceptPreconditions(ctx, tx, present, seatID, payer, holder)
	if err != nil {
		return seatOutcome{}, err
	}
	if err := s.checkAcceptCooldownAndCap(ctx, tx, subRowID, payer, holder, plan); err != nil {
		return seatOutcome{}, err
	}
	before, err := seatTier(ctx, tx, holder)
	if err != nil {
		return seatOutcome{}, err
	}
	var expiresAt time.Time
	if err := tx.QueryRowContext(ctx, activateSeatSQL, seatID).Scan(&expiresAt); err != nil {
		if isUniqueViolation(err) {
			return seatOutcome{}, refuse(http.StatusConflict, seatErrAlreadyMember)
		}
		return seatOutcome{}, withStage(stageSeatWrite, err)
	}
	after, err := seatTier(ctx, tx, holder)
	if err != nil {
		return seatOutcome{}, err
	}
	return seatOutcome{
		changes:   []seatChange{{seatID: seatID, payer: payer, holder: holder, state: SeatStateActive}},
		tiers:     []tierMove{{user: holder, before: before, after: after}},
		expiresAt: expiresAt,
	}, nil
}

func (s *Service) validateAcceptPreconditions(ctx context.Context, tx *sql.Tx, present map[uuid.UUID]bool,
	seatID, payer, holder uuid.UUID,
) (uuid.UUID, string, error) {
	if !present[payer] || !present[holder] {
		return uuid.Nil, "", refuse(http.StatusNotFound, seatErrInviteNotFound)
	}
	var subRowID uuid.UUID
	var expired bool
	err := tx.QueryRowContext(ctx, relockPendingSQL, seatID, holder).Scan(&subRowID, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, "", refuse(http.StatusNotFound, seatErrInviteNotFound)
	}
	if err != nil {
		return uuid.Nil, "", withStage(stageSeatRead, err)
	}
	var eligible bool
	if err := tx.QueryRowContext(ctx, eligibleInviteeSQL, payer, holder).Scan(&eligible); err != nil {
		return uuid.Nil, "", withStage(stageSeatRead, err)
	}
	if !eligible {
		return uuid.Nil, "", refuse(http.StatusNotFound, seatErrInviteNotFound)
	}
	live, plan, err := parentLive(ctx, tx, subRowID, payer)
	if err != nil {
		return uuid.Nil, "", err
	}
	if expired || !live {
		return uuid.Nil, "", refuse(http.StatusGone, seatErrInviteExpired)
	}
	var ownEnd time.Time
	err = tx.QueryRowContext(ctx, ownLiveStripeEndSQL, holder).Scan(&ownEnd)
	if err == nil {
		return uuid.Nil, "", &errSeatRefused{status: http.StatusConflict, class: seatErrOwnSub,
			body: map[string]any{"current_period_end": ownEnd.UTC().Format(time.RFC3339)}}
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, "", withStage(stageSeatRead, err)
	}
	return subRowID, plan, nil
}

func (s *Service) checkAcceptCooldownAndCap(ctx context.Context, tx *sql.Tx, subRowID, payer, holder uuid.UUID, plan string) error {
	if isSquadronPlan(plan) {
		return s.checkSquadronAcceptRules(ctx, tx, subRowID, holder, plan)
	}
	until, err := cooldownUntil(ctx, tx, payer, holder)
	if err != nil {
		return err
	}
	if !until.IsZero() {
		return cooldownRefusal(until)
	}
	return nil
}

func (s *Service) checkSquadronAcceptRules(ctx context.Context, tx *sql.Tx, subRowID, holder uuid.UUID, plan string) error {
	now := s.now()
	var rejoined bool
	if err := tx.QueryRowContext(ctx, squadronRejoinCooldownSQL, subRowID, holder, now.Add(-squadronRejoinCooldown)).Scan(&rejoined); err != nil {
		return withStage(stageSeatRead, err)
	}
	if rejoined {
		return refuse(http.StatusConflict, seatErrRejoinCooldown)
	}
	var joins int
	if err := tx.QueryRowContext(ctx, squadronJoinCountSQL, holder, now.Add(-squadronJoinWindow)).Scan(&joins); err != nil {
		return withStage(stageSeatRead, err)
	}
	if joins >= squadronMaxJoinsInWindow {
		return refuse(http.StatusConflict, seatErrJoinLimit)
	}
	var activeLeaving int
	if err := tx.QueryRowContext(ctx, countActiveLeavingSeatsSQL, subRowID).Scan(&activeLeaving); err != nil {
		return withStage(stageSeatRead, err)
	}
	if activeLeaving >= planSeatCapacity(plan) {
		return refuse(http.StatusConflict, seatErrCapacityFull)
	}
	return nil
}

// SeatDecline is POST /api/v1/billing/seat-invites/:id/decline.
func (s *Service) SeatDecline(c *gin.Context) {
	caller, ok := s.seatCaller(c)
	if !ok {
		return
	}
	seatID, payer, stripeSubID, ok := s.loadOwnInvite(c, caller)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	out, err := s.runSeatTx(ctx, stripeSubID, []uuid.UUID{payer, caller},
		func(tx *sql.Tx, _ map[uuid.UUID]bool) (seatOutcome, error) {
			var subRowID uuid.UUID
			var expired bool
			err := tx.QueryRowContext(ctx, relockPendingSQL, seatID, caller).Scan(&subRowID, &expired)
			if errors.Is(err, sql.ErrNoRows) {
				return seatOutcome{}, refuse(http.StatusNotFound, seatErrInviteNotFound)
			}
			if err != nil {
				return seatOutcome{}, withStage(stageSeatRead, err)
			}
			if err := endSeat(ctx, tx, seatID, SeatStateDeclined, seatEndDeclined); err != nil {
				return seatOutcome{}, err
			}
			return seatOutcome{changes: []seatChange{
				{seatID: seatID, payer: payer, holder: caller, state: SeatStateDeclined},
			}}, nil
		})
	if err != nil {
		s.seatFailed(c, "decline", err)
		return
	}
	s.afterSeatCommit(ctx, out)
	c.AbortWithStatus(http.StatusNoContent)
}

// loadOwnInvite is the caller-scoped load (F1). A malformed id, someone
// else's invite, a nonexistent one and one no longer pending all write the
// same 404 invite_not_found.
func (s *Service) loadOwnInvite(c *gin.Context, caller uuid.UUID) (seatID, payer uuid.UUID, stripeSubID string, ok bool) {
	seatID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		abortWebhook(c, http.StatusNotFound, seatErrInviteNotFound)
		return uuid.Nil, uuid.Nil, "", false
	}
	var plan string
	err = s.DB.QueryRowContext(c.Request.Context(), seatByHolderSQL, seatID, caller).Scan(&payer, &stripeSubID, &plan)
	if errors.Is(err, sql.ErrNoRows) {
		abortWebhook(c, http.StatusNotFound, seatErrInviteNotFound)
		return uuid.Nil, uuid.Nil, "", false
	}
	if err != nil {
		s.seatFailed(c, "load_invite", withStage(stageSeatRead, err))
		return uuid.Nil, uuid.Nil, "", false
	}
	return seatID, payer, stripeSubID, true
}

// preExpireOwnCheckout expires the caller's open Checkout sessions, if they
// have a Customer. Failures are logged at warn and never block the accept.
func (s *Service) preExpireOwnCheckout(ctx context.Context, userID uuid.UUID) {
	var cus string
	err := s.DB.QueryRowContext(ctx, customerByUserSQL, userID).Scan(&cus)
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, seatPreCloseTimeout)
		defer cancel()
		err = s.expireOpenSessions(ctx, cus)
	}
	if err != nil {
		s.Log.Warn("billing: could not close the invitee's open checkout before accepting a seat",
			logKeyErrorClass, errorClass(err), logKeyStage, stageSeatPreClose)
	}
}

// seatCaller reads the authenticated user id, writing a 401 when it is unusable.
func (s *Service) seatCaller(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		s.Log.Error("billing: seat request has no usable authenticated user id")
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return uuid.Nil, false
	}
	return id, true
}

// seatFailed writes a refusal as its own status and class, and anything else
// as 503 billing_unavailable with an error log naming the op and stage.
func (s *Service) seatFailed(c *gin.Context, op string, err error) {
	var r *errSeatRefused
	if errors.As(err, &r) {
		body := gin.H{"error": r.class}
		for k, v := range r.body {
			body[k] = v
		}
		c.AbortWithStatusJSON(r.status, body)
		return
	}
	s.Log.Error("billing: seat operation failed",
		"op", op, logKeyErrorClass, errorClass(err), logKeyStage, errorStage(err))
	abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
}

// isUniqueViolation reports a PostgreSQL 23505.
func isUniqueViolation(err error) bool {
	var pe *pq.Error
	return errors.As(err, &pe) && pe.Code == "23505"
}
