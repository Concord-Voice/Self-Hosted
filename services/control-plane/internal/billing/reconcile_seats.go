package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
)

// Reconcile's seat half (#2033 spec §7 steps 4 and 7, PR-5).
//
// Step 4 locks, beside the payer, every user whose seat this reconcile may
// end: the holder of this subscription's open seat, and the payer of an
// active seat the payer holds elsewhere. The first is stable once Reconcile
// holds this subscription's advisory key, because every seat op on it takes
// the same key. The second is stable once the payer's users row is locked,
// because accepting a seat locks the holder's row. Both are read before the
// lock, so the set is read again under it; a seat accepted in between makes
// the reconcile fail with a retryable error rather than touch a user it has
// not locked.
//
// Step 7 materializes the transitions the join already enforces:
//   - the subscription ended → its open seat is revoked (subscription_ended);
//   - it is a sold plan other than Wing → revoked (plan_changed);
//   - the payer now has a live own Stripe row while holding an active seat
//     elsewhere → that seat is left (holder_subscribed, F5, R33), which the
//     cooldown ignores.
// paused and unpaid suspend through the join and are not materialized.

const (
	stageSeatParties = "seat_parties"
	stageSeatReconc  = "seat_reconcile"

	seatPartiesSQL = `SELECT s.holder_user_id FROM subscription_seats s
		  JOIN subscriptions p ON p.id = s.subscription_id
		 WHERE p.stripe_subscription_id = $1 AND s.state IN ('pending', 'active', 'leaving')
		UNION
		SELECT payer_user_id FROM subscription_seats WHERE holder_user_id = $2 AND state IN ('active', 'leaving')`

	ownOpenSeatSQL = `SELECT s.id, s.holder_user_id, s.state, s.activated_at FROM subscription_seats s
		  JOIN subscriptions p ON p.id = s.subscription_id
		 WHERE p.stripe_subscription_id = $1 AND s.state IN ('pending', 'active', 'leaving')
		 ORDER BY s.activated_at DESC NULLS LAST, s.id DESC
		   FOR UPDATE OF s`

	// activeHolderSQL reads without a lock: before the upsert, the seat row
	// must not be locked ahead of the subscriptions row (lock order step 4).
	activeHolderSQL = `SELECT s.holder_user_id FROM subscription_seats s
		  JOIN subscriptions p ON p.id = s.subscription_id
		 WHERE p.stripe_subscription_id = $1 AND s.state IN ('active', 'leaving')`

	heldActiveSeatSQL = `SELECT id, payer_user_id FROM subscription_seats
		WHERE holder_user_id = $1 AND state IN ('active', 'leaving') FOR UPDATE`

	rolloverLeavingSeatsSQL = `UPDATE subscription_seats s
		SET state = 'left', end_reason = 'holder_left', ended_at = NOW()
		FROM subscriptions p
		WHERE s.subscription_id = p.id
		  AND p.stripe_subscription_id = $1
		  AND s.state = 'leaving'
		RETURNING s.id, s.payer_user_id, s.holder_user_id`

	ownLiveStripeExistsSQL = `SELECT EXISTS (SELECT 1 FROM subscriptions
		WHERE user_id = $1 AND source = 'stripe' AND ` + entitlements.LiveRowPredicate + `)`
)

// errSeatPartiesChanged means a seat changed hands between Reconcile's
// unlocked read of the seat parties and its lock; the reconcile is retried.
var errSeatPartiesChanged = errors.New("billing: reconcile: seat parties changed before the lock")

// seatParties reads the users a reconcile of subID may move a seat for.
func seatParties(ctx context.Context, tx *sql.Tx, subID string, payer uuid.UUID) (ids []uuid.UUID, err error) {
	rows, err := tx.QueryContext(ctx, seatPartiesSQL, subID, payer)
	if err != nil {
		return nil, withStage(stageSeatParties, fmt.Errorf("billing: reconcile: read seat parties: %w", err))
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = withStage(stageSeatParties, fmt.Errorf("billing: reconcile: close seat parties: %w", cerr))
		}
	}()
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, withStage(stageSeatParties, fmt.Errorf("billing: reconcile: scan seat party: %w", err))
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, withStage(stageSeatParties, fmt.Errorf("billing: reconcile: read seat parties: %w", err))
	}
	return ids, nil
}

// lockPayerAndSeatParties locks the payer and the seat parties ascending
// (step 4) and reports whether the payer still exists, with the set it locked.
func lockPayerAndSeatParties(ctx context.Context, tx *sql.Tx, subID string, payer uuid.UUID) (bool, map[uuid.UUID]bool, error) {
	parties, err := seatParties(ctx, tx, subID, payer)
	if err != nil {
		return false, nil, err
	}
	var storedOwner uuid.UUID
	ownerErr := tx.QueryRowContext(ctx, `SELECT user_id FROM subscriptions WHERE stripe_subscription_id = $1`, subID).Scan(&storedOwner)
	if ownerErr != nil && !errors.Is(ownerErr, sql.ErrNoRows) {
		return false, nil, withStage(stageReadStoredRow, fmt.Errorf("billing: reconcile: read stored owner: %w", ownerErr))
	}
	toLock := append(parties, payer)
	if storedOwner != uuid.Nil && storedOwner != payer {
		toLock = append(toLock, storedOwner)
	}
	present, err := lockUsersAsc(ctx, tx, toLock)
	if err != nil {
		return false, nil, withStage(stageLockPayer, err)
	}
	locked := make(map[uuid.UUID]bool, len(toLock))
	locked[payer] = true
	for _, p := range parties {
		locked[p] = true
	}
	if storedOwner != uuid.Nil {
		locked[storedOwner] = true
	}
	return present[payer], locked, nil
}

// seatHoldersBefore returns all active/leaving holders of subID's seats and
// their tiers before the upsert.
func seatHoldersBefore(ctx context.Context, tx *sql.Tx, subID string) ([]seatHolder, error) {
	rows, err := tx.QueryContext(ctx, activeHolderSQL, subID)
	if err != nil {
		return nil, withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: read seats: %w", err))
	}
	var holderIDs []uuid.UUID
	for rows.Next() {
		var holder uuid.UUID
		if err := rows.Scan(&holder); err != nil {
			_ = rows.Close()
			return nil, withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: scan seat: %w", err))
		}
		holderIDs = append(holderIDs, holder)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: read seats: %w", err))
	}
	holders := make([]seatHolder, 0, len(holderIDs))
	for _, holder := range holderIDs {
		before, err := seatTier(ctx, tx, holder)
		if err != nil {
			return nil, err
		}
		holders = append(holders, seatHolder{user: holder, before: before})
	}
	return holders, nil
}

// seatHolder is a seat's active/leaving holder and their tier before the upsert.
type seatHolder struct {
	user   uuid.UUID
	before string
}

type reconcileSeatsParams struct {
	in         reconcileInput
	payer      uuid.UUID
	locked     map[uuid.UUID]bool
	old        storedRow
	found      bool
	holders    []seatHolder
	rowChanged bool
}

// reconcileSeats is step 7, after the upsert and inside its transaction.
func (s *Service) reconcileSeats(ctx context.Context, tx *sql.Tx, p reconcileSeatsParams) (seatOutcome, error) {
	if err := verifySeatPartiesLocked(ctx, tx, p.in.subID, p.payer, p.locked); err != nil {
		return seatOutcome{}, err
	}
	var out seatOutcome
	oldPlan := ""
	if p.found && p.old.fields.Plan.Valid {
		oldPlan = p.old.fields.Plan.String
	}
	if reason := seatEndFor(p.in.fields); reason != "" {
		if err := s.endOwnSeats(ctx, tx, &out, p.in.subID, p.payer, oldPlan, reason); err != nil {
			return seatOutcome{}, err
		}
	} else if err := s.reconcileLiveSeats(ctx, tx, &out, p, oldPlan); err != nil {
		return seatOutcome{}, err
	}
	if err := s.endHeldSeatIfSubscribed(ctx, tx, &out, p.payer); err != nil {
		return seatOutcome{}, err
	}
	if err := appendHolderTierMoves(ctx, tx, &out, p.holders, p.rowChanged); err != nil {
		return seatOutcome{}, err
	}
	return out, nil
}

func verifySeatPartiesLocked(ctx context.Context, tx *sql.Tx, subID string, payer uuid.UUID, locked map[uuid.UUID]bool) error {
	parties, err := seatParties(ctx, tx, subID, payer)
	if err != nil {
		return err
	}
	for _, p := range parties {
		if !locked[p] {
			return withStage(stageSeatParties, errSeatPartiesChanged)
		}
	}
	return nil
}

func appendHolderTierMoves(ctx context.Context, tx *sql.Tx, out *seatOutcome, holders []seatHolder, rowChanged bool) error {
	for _, h := range holders {
		if err := appendHolderTierMove(ctx, tx, out, h, rowChanged); err != nil {
			return err
		}
	}
	return nil
}

func appendHolderTierMove(ctx context.Context, tx *sql.Tx, out *seatOutcome, h seatHolder, rowChanged bool) error {
	after, err := seatTier(ctx, tx, h.user)
	if err != nil {
		return err
	}
	var version int64
	if h.before != after || rowChanged {
		version, err = entitlements.BumpUserEntitlementVersionTx(ctx, tx, h.user)
		if err != nil {
			return withStage(stageSeatReconc, err)
		}
	}
	out.tiers = append(out.tiers, tierMove{user: h.user, before: h.before, after: after, force: rowChanged, version: version})
	return nil
}

// seatEndFor names why this subscription's open seats end, or "" when they
// stay. A malformed row (no recognised plan) does not end the seats: the join
// suspends them while the row's tier is free, and a corrected row restores them.
func seatEndFor(f rowFields) string {
	switch {
	case isTerminalStatus(f.Status):
		return seatEndSubscriptionEnded
	case f.Plan.Valid && !isSeatBearingPlan(f.Plan.String):
		return seatEndPlanChanged
	}
	return ""
}

type ownOpenSeat struct {
	id, holder  uuid.UUID
	state       string
	activatedAt sql.NullTime
}

func readOwnOpenSeats(ctx context.Context, tx *sql.Tx, subID string) ([]ownOpenSeat, error) {
	rows, err := tx.QueryContext(ctx, ownOpenSeatSQL, subID)
	if err != nil {
		return nil, withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: read seats: %w", err))
	}
	var out []ownOpenSeat
	for rows.Next() {
		var r ownOpenSeat
		if err := rows.Scan(&r.id, &r.holder, &r.state, &r.activatedAt); err != nil {
			_ = rows.Close()
			return nil, withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: scan seat: %w", err))
		}
		out = append(out, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: read seats: %w", err))
	}
	return out, nil
}

// endOwnSeats revokes all open seats on subID for reason, granting 7d Phantom
// Squadron grace to active/leaving holders when oldPlan is a Squadron plan.
func (s *Service) endOwnSeats(ctx context.Context, tx *sql.Tx, out *seatOutcome, subID string, payer uuid.UUID, oldPlan, reason string) error {
	seats, err := readOwnOpenSeats(ctx, tx, subID)
	if err != nil {
		return err
	}
	now := s.now()
	for _, seat := range seats {
		if err := endSeat(ctx, tx, seat.id, SeatStateRevoked, reason); err != nil {
			return err
		}
		if isEntitlingSeatState(seat.state) {
			if err := grantSquadronGraceTx(ctx, tx, out, seat.holder, oldPlan, now); err != nil {
				return err
			}
		}
		out.changes = append(out.changes, seatChange{seatID: seat.id, payer: payer, holder: seat.holder, state: SeatStateRevoked})
		s.Log.Info("billing: seat ended by its subscription", logKeySubID, subID, logKeySeatID, seat.id.String(), logKeyReason, reason)
	}
	return nil
}

func (s *Service) reconcileLiveSeats(ctx context.Context, tx *sql.Tx, out *seatOutcome,
	p reconcileSeatsParams, oldPlan string,
) error {
	if p.found && p.old.periodEnd.Valid && !p.in.fields.PeriodEnd.IsZero() && p.in.fields.PeriodEnd.After(p.old.periodEnd.Time) {
		if err := rolloverLeavingSeats(ctx, tx, out, p.in.subID); err != nil {
			return err
		}
	}
	if !p.in.fields.Plan.Valid {
		return nil
	}
	targetCap := planSeatCapacity(p.in.fields.Plan.String)
	seats, err := readOwnOpenSeats(ctx, tx, p.in.subID)
	if err != nil {
		return err
	}
	if len(seats) <= targetCap {
		return nil
	}
	return s.trimExcessSeats(ctx, tx, out, seats, p.payer, oldPlan, targetCap)
}

func rolloverLeavingSeats(ctx context.Context, tx *sql.Tx, out *seatOutcome, subID string) error {
	rows, err := tx.QueryContext(ctx, rolloverLeavingSeatsSQL, subID)
	if err != nil {
		return withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: rollover leaving seats: %w", err))
	}
	for rows.Next() {
		c := seatChange{state: SeatStateLeft}
		if err := rows.Scan(&c.seatID, &c.payer, &c.holder); err != nil {
			_ = rows.Close()
			return withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: scan leaving seat: %w", err))
		}
		out.changes = append(out.changes, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: rollover leaving seats: %w", err))
	}
	return nil
}

// trimExcessSeats revokes pending invites first, then trims active/leaving
// seats FILO (newest activated_at first, already ordered by ownOpenSeatSQL).
func (s *Service) trimExcessSeats(ctx context.Context, tx *sql.Tx, out *seatOutcome,
	seats []ownOpenSeat, payer uuid.UUID, oldPlan string, targetCap int,
) error {
	excess := len(seats) - targetCap
	kept, excess, err := trimPendingSeats(ctx, tx, out, seats, payer, excess)
	if err != nil {
		return err
	}
	now := s.now()
	for _, seat := range kept {
		if excess <= 0 {
			break
		}
		if err := endSeat(ctx, tx, seat.id, SeatStateRevoked, seatEndCapacityReduced); err != nil {
			return err
		}
		if seat.activatedAt.Valid && now.Sub(seat.activatedAt.Time) >= squadronGraceMinTenure {
			if err := grantSquadronGraceTx(ctx, tx, out, seat.holder, oldPlan, now); err != nil {
				return err
			}
		}
		out.changes = append(out.changes, seatChange{seatID: seat.id, payer: payer, holder: seat.holder, state: SeatStateRevoked})
		excess--
	}
	return nil
}

func trimPendingSeats(ctx context.Context, tx *sql.Tx, out *seatOutcome,
	seats []ownOpenSeat, payer uuid.UUID, excess int,
) ([]ownOpenSeat, int, error) {
	var kept []ownOpenSeat
	for _, seat := range seats {
		if excess > 0 && seat.state == SeatStatePending {
			if err := endSeat(ctx, tx, seat.id, SeatStateRevoked, seatEndCapacityReduced); err != nil {
				return nil, 0, err
			}
			out.changes = append(out.changes, seatChange{seatID: seat.id, payer: payer, holder: seat.holder, state: SeatStateRevoked})
			excess--
			continue
		}
		kept = append(kept, seat)
	}
	return kept, excess, nil
}

// endHeldSeatIfSubscribed ends the payer's active seat elsewhere when the
// payer now has a live own Stripe row (F5). The payer's own tier is already
// tracked by Reconcile.
func (s *Service) endHeldSeatIfSubscribed(ctx context.Context, tx *sql.Tx, out *seatOutcome, payer uuid.UUID) error {
	var seatID, seatPayer uuid.UUID
	err := tx.QueryRowContext(ctx, heldActiveSeatSQL, payer).Scan(&seatID, &seatPayer)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: read held seat: %w", err))
	}
	var subscribed bool
	if err := tx.QueryRowContext(ctx, ownLiveStripeExistsSQL, payer).Scan(&subscribed); err != nil {
		return withStage(stageSeatReconc, fmt.Errorf("billing: reconcile: read own live row: %w", err))
	}
	if !subscribed {
		return nil
	}
	if err := endSeat(ctx, tx, seatID, SeatStateLeft, seatEndHolderSubscribed); err != nil {
		return err
	}
	out.changes = append(out.changes, seatChange{seatID: seatID, payer: seatPayer, holder: payer, state: SeatStateLeft})
	s.Log.Info("billing: seat ended because its holder subscribed", logKeySeatID, seatID.String())
	return nil
}
