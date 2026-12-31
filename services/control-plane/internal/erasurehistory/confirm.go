package erasurehistory

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/google/uuid"
)

func (s *Service) checkConfirmation(ctx context.Context, tx *sql.Tx, x identity, p ConfirmRequest, lock bool) (operation, error) {
	o, err := s.active(ctx, tx, x, lock)
	if errors.Is(err, sql.ErrNoRows) {
		return o, ErrConflict
	}
	if err != nil {
		return o, err
	}
	if o.OperationID != p.OperationID || o.Action != p.Action || o.OperationNonce != p.OperationNonce ||
		o.ReviewRevision != p.ReviewRevision || !slices.Equal(o.ContextDecisions, p.ContextDecisions) {
		return o, ErrConflict
	}
	if o.State == InProgress {
		return o, nil
	}
	if o.State == EmailRequired {
		if x.verified || !o.emailExpires.Valid || !time.Now().Before(o.emailExpires.Time) {
			return o, ErrConflict
		}
		if p.EmailToken != "" && !hmac.Equal(o.emailDigest, s.mac("email", o.OperationID, o.ReviewRevision, x.binding, p.EmailToken)) {
			return o, ErrUnauthorized
		}
	} else if p.EmailToken != "" {
		return o, ErrConflict
	}
	return o, s.recheck(ctx, tx, x, o, lock)
}

// The first check avoids reserving a password or MFA attempt for an
// unrelated operation. It grants no authority to the second transaction.
func (s *Service) preflight(ctx context.Context, a lf.AccessIdentity, x *identity, p ConfirmRequest) (string, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return "", ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bind(ctx, tx, a, x); err != nil {
		return "", err
	}
	o, err := s.checkConfirmation(ctx, tx, *x, p, false)
	return o.State, err
}

func (p ConfirmRequest) valid() bool {
	return validChoice(p.Action, p.OperationNonce, p.ContextDecisions) && p.OperationID != uuid.Nil && p.ReviewRevision != "" && p.Password != ""
}

// waits reports whether the operation already runs or still needs the email proof.
func (p ConfirmRequest) waits(state string) bool {
	return state == InProgress || state == EmailRequired && p.EmailToken == ""
}

// reserveAdmission reserves the journal event only when this request can admit the operation.
func (s *Service) reserveAdmission(ctx context.Context, x identity, pending string, p ConfirmRequest) (erasurejournal.Event, error) {
	if !x.verified && pending != EmailRequired {
		return erasurejournal.Event{}, nil
	}
	reservation, err := s.Journal.Reserve(ctx, p.OperationID, "admission", string(p.Action), 0)
	if err != nil {
		return reservation, ErrUnavailable
	}
	return reservation, nil
}

// lockConfirmation takes the account and operation locks and repeats every review check under them.
func (s *Service) lockConfirmation(ctx context.Context, tx *sql.Tx, attempt Attempt, a lf.AccessIdentity, x *identity, p ConfirmRequest) (operation, error) {
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout='3s'`); err != nil {
		return operation{}, ErrUnavailable
	}
	if err := attempt.Lock(ctx, tx); err != nil {
		return operation{}, err
	}
	if err := s.bind(ctx, tx, a, x); err != nil {
		return operation{}, err
	}
	return s.checkConfirmation(ctx, tx, *x, p, true)
}

// requestEmailProof commits the email challenge and then sends its token.
func (s *Service) requestEmailProof(ctx context.Context, tx *sql.Tx, x identity, o operation, commitSent *bool) (Result, error) {
	token := randomSecret()
	digest := s.mac("email", o.OperationID, o.ReviewRevision, x.binding, token)
	if err := changeOne(ctx, tx, `UPDATE erasure_history_operations SET
    state='email_confirmation_required',email_digest=$2,
    email_expires_at=LEAST(expires_at,clock_timestamp()+interval '15 minutes')
    WHERE operation_id=$1 AND state='ready' AND expires_at>clock_timestamp()`, o.OperationID, digest); err != nil {
		return Result{}, err
	}
	*commitSent = true
	if err := tx.Commit(); err != nil {
		return Result{}, ErrUnavailable
	}
	// A failed delivery never turns an email proof into admission. The
	// receipt only checks status. Cancellation still requires authentication.
	if err := s.Mailer.Send(ctx, x.user, x.recipient, token); err != nil {
		return Result{}, ErrUnavailable
	}
	return Result{State: EmailRequired, Action: o.Action}, nil
}

// admit starts the operation inside the caller's transaction.
func admit(ctx context.Context, tx *sql.Tx, attempt Attempt, reservation erasurejournal.Event, operationID uuid.UUID) error {
	// The locked operation is the one-use email claim. A rollback restores
	// it. No external claim is released on an uncertain commit.
	if err := changeOne(ctx, tx, `UPDATE erasure_history_operations SET
   state='erasure_in_progress',admitted_at=clock_timestamp(),
   email_digest=NULL,email_expires_at=NULL
   WHERE operation_id=$1 AND expires_at>clock_timestamp()
   AND (state='ready' OR (state='email_confirmation_required' AND email_expires_at>clock_timestamp()))`, operationID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_history_jobs(operation_id,generation) VALUES ($1,$2)`, operationID, workerGeneration); err != nil {
		return ErrUnavailable
	}
	if reservation.Record(ctx, tx) != nil {
		return ErrUnavailable
	}
	if err := attempt.Disable(ctx, tx, operationID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key)
   SELECT $1,kind,'admission' FROM unnest(ARRAY['replay','access_revoked','activity_cleanup','provider_cleanup']) AS kind`, operationID); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Confirm revalidates the choice and account proofs before admitting an operation.
func (s *Service) Confirm(ctx context.Context, a lf.AccessIdentity, p ConfirmRequest) (result Result, retErr error) {
	if !p.valid() {
		return Result{}, ErrInvalid
	}
	x, err := s.actor(ctx, a)
	if err != nil {
		return Result{}, err
	}
	pending, err := s.preflight(ctx, a, &x, p)
	if err != nil {
		return Result{}, err
	}
	if p.waits(pending) {
		return Result{State: pending, Action: p.Action}, nil
	}
	if s.Journal == nil {
		return Result{}, ErrUnavailable
	}
	attempt, err := s.Authority.Start(ctx, a, p)
	if err != nil {
		return Result{}, err
	}
	defer func() { attempt.Finish(ctx, retErr) }()
	reservation, err := s.reserveAdmission(ctx, x, pending, p)
	if err != nil {
		return Result{}, err
	}
	var tx *sql.Tx
	commitSent := false
	defer func() { s.Journal.Rollback(ctx, tx, reservation, commitSent) }()
	if tx, err = s.DB.BeginTx(ctx, nil); err != nil {
		return Result{}, ErrUnavailable
	}
	o, err := s.lockConfirmation(ctx, tx, attempt, a, &x, p)
	if err != nil {
		return Result{}, err
	}
	if p.waits(o.State) {
		return Result{State: o.State, Action: o.Action}, nil
	}
	if err = attempt.Verify(ctx, tx); err != nil {
		return Result{}, err
	}
	if !x.verified && o.State == Ready {
		return s.requestEmailProof(ctx, tx, x, o, &commitSent)
	}
	if err = admit(ctx, tx, attempt, reservation, o.OperationID); err != nil {
		return Result{}, err
	}
	commitSent = true
	if err = tx.Commit(); err != nil {
		return Result{}, ErrUnavailable
	}
	return Result{State: InProgress, Action: o.Action}, nil
}

func changeOne(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return dbError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ErrUnavailable
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}
