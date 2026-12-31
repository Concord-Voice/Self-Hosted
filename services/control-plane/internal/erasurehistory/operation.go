package erasurehistory

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

type operation struct {
	Review
	manifest     manifest
	revision     string
	emailDigest  []byte
	emailExpires sql.NullTime
}

func validChoice(action Action, nonce uuid.UUID, decisions []Decision) bool {
	if (action != KeepEligible && action != PurgeAuthored) || nonce.Version() != 4 || nonce.Variant() != uuid.RFC4122 || decisions == nil || len(decisions) > MaxContexts {
		return false
	}
	for i, d := range decisions {
		if !d.ApproveRetirement || d.ContextID == uuid.Nil || d.Revision == "" || i > 0 && d.ContextID.String() <= decisions[i-1].ContextID.String() {
			return false
		}
	}
	return true
}

func (s *Service) active(ctx context.Context, tx *sql.Tx, x identity, lock bool) (operation, error) {
	query := `SELECT operation_id,nonce,action,review_revision,scope_revision,manifest,binding,state,expires_at,email_digest,email_expires_at
 FROM erasure_history_operations WHERE subject_id=$1 AND state IN ('ready','email_confirmation_required','erasure_in_progress','restricted')`
	if lock {
		query += " FOR UPDATE"
	}
	var o operation
	var raw, binding []byte
	err := tx.QueryRowContext(ctx, query, x.user).Scan(&o.OperationID, &o.OperationNonce, &o.Action, &o.ReviewRevision, &o.revision, &raw, &binding, &o.State, &o.ExpiresAt, &o.emailDigest, &o.emailExpires)
	if errors.Is(err, sql.ErrNoRows) {
		return o, sql.ErrNoRows
	}
	if err != nil {
		return o, ErrUnavailable
	}
	if !hmac.Equal(x.binding, binding) || !time.Now().Before(o.ExpiresAt) || o.State == Restricted {
		return o, ErrConflict
	}
	if json.Unmarshal(raw, &o.manifest) != nil || !validChoice(o.Action, o.OperationNonce, o.manifest.Decisions) {
		return o, ErrUnavailable
	}
	o.ContextDecisions = o.manifest.Decisions
	o.Operator = s.Contract.Operator
	o.PolicyURL = s.Contract.PolicyURL
	o.CapabilityVersion = s.Contract.CapabilityVersion
	o.DisclosureVersion = s.Contract.DisclosureVersion
	o.FixedLosses = fixedLosses()
	return o, nil
}

// Prepare stages a bounded snapshot without holding the account lock. The
// final lock and revision check are mandatory even after a successful review.
func (s *Service) Prepare(ctx context.Context, a lf.AccessIdentity, p PrepareRequest) (Review, error) {
	if !validChoice(p.Action, p.OperationNonce, p.ContextDecisions) || p.PreviewID == "" || p.Revision == "" || p.CapabilityVersion == "" || p.DisclosureVersion == "" {
		return Review{}, ErrInvalid
	}
	x, err := s.actor(ctx, a)
	if err != nil {
		return Review{}, err
	}
	if !s.fresh(p) {
		return Review{}, ErrConflict
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return Review{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bind(ctx, tx, a, &x); err != nil {
		return Review{}, err
	}
	m, rev, err := s.inventory(ctx, tx, x)
	if err != nil {
		return Review{}, err
	}
	if len(m.Snapshot.Blockers) > 0 || rev != p.Revision || !slices.EqualFunc(m.Decisions, p.ContextDecisions, approves) {
		return Review{}, ErrConflict
	}
	m.Decisions = slices.Clone(p.ContextDecisions)
	m.PreviewID = p.PreviewID
	if _, err = tx.ExecContext(ctx, `UPDATE erasure_history_operations SET state='expired',email_digest=NULL,email_expires_at=NULL,
  manifest=NULL,binding=NULL,subject_id=NULL,family_id=NULL
  WHERE subject_id=$1 AND state IN ('ready','email_confirmation_required') AND expires_at<=clock_timestamp()`, x.user); err != nil {
		return Review{}, ErrUnavailable
	}
	existing, err := s.active(ctx, tx, x, true)
	if err == nil {
		if !existing.repeats(p, rev) {
			return Review{}, ErrConflict
		}
		return existing.Review, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Review{}, err
	}
	return s.stage(ctx, tx, x, p, m, rev)
}

func approves(required, chosen Decision) bool {
	return required.ContextID == chosen.ContextID && required.Revision == chosen.Revision && chosen.ApproveRetirement
}

// repeats reports whether p asks again for this same waiting operation.
func (o operation) repeats(p PrepareRequest, rev string) bool {
	return o.State != InProgress && o.OperationNonce == p.OperationNonce && o.Action == p.Action && o.revision == rev && o.manifest.PreviewID == p.PreviewID && slices.Equal(o.ContextDecisions, p.ContextDecisions)
}

// stage stores and commits a new operation with its manifest, contexts and audience.
func (s *Service) stage(ctx context.Context, tx *sql.Tx, x identity, p PrepareRequest, m manifest, rev string) (Review, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_history_revisions(domain_id) SELECT unnest($1::uuid[]) ORDER BY 1 ON CONFLICT DO NOTHING`, pq.Array(domains(x.user, m.Snapshot))); err != nil {
		return Review{}, dbError(err)
	}
	id := uuid.New()
	secret := randomSecret()
	verifier := s.mac("receipt", id, secret)
	review := hex.EncodeToString(s.mac("review", id, x.binding, verifier, p))
	raw, err := json.Marshal(m)
	if err != nil {
		return Review{}, ErrUnavailable
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	expires := now.Add(reviewLifetime)
	if !s.fresh(p) {
		return Review{}, ErrConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO erasure_history_operations
 (operation_id,subject_id,family_id,binding,nonce,action,review_revision,scope_revision,
 capability_version,disclosure_version,manifest,receipt_digest,state,created_at,expires_at,receipt_expires_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,'ready',$13,$14,$14)`,
		id, x.user, x.family, x.binding, p.OperationNonce, p.Action, review, rev, p.CapabilityVersion, p.DisclosureVersion, string(raw), verifier, now, expires)
	if err != nil {
		return Review{}, dbError(err)
	}
	if err = stageContexts(ctx, tx, id, m); err != nil {
		return Review{}, err
	}
	if err = stageAudience(ctx, tx, id, x.user, m.Snapshot); err != nil {
		return Review{}, err
	}
	if err = tx.Commit(); err != nil {
		return Review{}, dbError(err)
	}
	return Review{OperationID: id, OperationNonce: p.OperationNonce, ReviewRevision: review, Action: p.Action, ContextDecisions: m.Decisions, State: Ready, StatusSecret: secret, ExpiresAt: expires, Operator: s.Contract.Operator, PolicyURL: s.Contract.PolicyURL, DisclosureVersion: p.DisclosureVersion, CapabilityVersion: p.CapabilityVersion, FixedLosses: fixedLosses()}, nil
}

func dbError(err error) error {
	var pg *pq.Error
	if errors.As(err, &pg) && (pg.Code == "23505" || pg.Code == "40001" || pg.Code == "40P01") {
		return ErrConflict
	}
	return ErrUnavailable
}

func (s *Service) recheck(ctx context.Context, tx *sql.Tx, x identity, o operation, lock bool) error {
	if !x.verified && s.Mailer == nil {
		return ErrUnavailable
	}
	gen, v, err := vector(ctx, tx, domains(x.user, o.manifest.Snapshot), lock)
	if err != nil {
		return err
	}
	if gen != o.manifest.Generation || !maps.Equal(v, o.manifest.Revisions) {
		return ErrConflict
	}
	obligated, err := AccountObligations(ctx, tx, x.user)
	if err != nil {
		return err
	}
	if obligated {
		return ErrConflict
	}
	// The readiness proof must be constant-time in history size. Consumers
	// validate formats and stage the inventory before admission.
	return s.Qualify(ctx, tx, x.user, o.manifest.Snapshot)
}

// Review rechecks and returns the pending choice for the current login family.
func (s *Service) Review(ctx context.Context, a lf.AccessIdentity) (Review, error) {
	x, err := s.actor(ctx, a)
	if err != nil {
		return Review{}, err
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return Review{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bind(ctx, tx, a, &x); err != nil {
		return Review{}, err
	}
	o, err := s.active(ctx, tx, x, false)
	if errors.Is(err, sql.ErrNoRows) {
		return Review{}, ErrConflict
	}
	if err != nil {
		return Review{}, err
	}
	if o.State == InProgress {
		return Review{}, ErrConflict
	}
	if err = s.recheck(ctx, tx, x, o, false); err != nil {
		return Review{}, err
	}
	return o.Review, nil
}

// Cancel withdraws a pending choice and expires its status receipt.
func (s *Service) Cancel(ctx context.Context, a lf.AccessIdentity, p CancelRequest) error {
	if p.OperationID == uuid.Nil {
		return ErrInvalid
	}
	x, err := s.actor(ctx, a)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bind(ctx, tx, a, &x); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE erasure_history_operations SET state='cancelled',subject_id=NULL,family_id=NULL,binding=NULL,manifest=NULL,
 email_digest=NULL,email_expires_at=NULL,receipt_expires_at=LEAST(receipt_expires_at,statement_timestamp())
 WHERE operation_id=$1 AND subject_id=$2 AND family_id=$3 AND binding=$4
 AND state IN ('ready','email_confirmation_required') AND expires_at>clock_timestamp()`, p.OperationID, x.user, x.family, x.binding)
	if err != nil {
		return ErrUnavailable
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ExpirePending reclaims one abandoned preparation per transaction. Its
// candidate and grants are removed by the same trigger as cancellation.
// The caller may drain repeatedly even while new intake is closed.
func (s *Service) ExpirePending(ctx context.Context) (bool, error) {
	if s == nil || s.DB == nil {
		return false, ErrUnavailable
	}
	res, err := s.DB.ExecContext(ctx, `WITH candidate AS (
 SELECT operation_id FROM erasure_history_operations
 WHERE state IN ('ready','email_confirmation_required') AND expires_at<=statement_timestamp()
 ORDER BY expires_at,operation_id LIMIT 1 FOR UPDATE SKIP LOCKED
 )
 UPDATE erasure_history_operations AS o SET state='expired',
 subject_id=NULL,family_id=NULL,binding=NULL,manifest=NULL,email_digest=NULL,email_expires_at=NULL
 FROM candidate c WHERE o.operation_id=c.operation_id`)
	if err != nil {
		return false, dbError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, ErrUnavailable
	}
	return n == 1, nil
}

// Status returns limited progress to a valid receipt holder even after sign-out.
func (s *Service) Status(ctx context.Context, p StatusRequest) (Result, error) {
	// Status remains available when intake is closed. It never grants access
	// to the review, actor, manifest, login or email continuation.
	if p.OperationID == uuid.Nil || len(p.StatusSecret) != 43 {
		return Result{}, ErrUnauthorized
	}
	if s == nil || s.DB == nil || len(s.Contract.Key) < 32 {
		return Result{}, ErrUnavailable
	}
	var r Result
	var verifier []byte
	err := s.DB.QueryRowContext(ctx, `SELECT state,action,receipt_digest,active_done,delivery_done,storage_done FROM erasure_history_operations
  WHERE operation_id=$1 AND receipt_expires_at>clock_timestamp() AND state NOT IN ('expired','cancelled')`, p.OperationID).Scan(&r.State, &r.Action, &verifier, &r.ActiveDone, &r.DeliveryDone, &r.StorageDone)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Result{}, ErrUnavailable
	}
	if !hmac.Equal(s.mac("receipt", p.OperationID, p.StatusSecret), verifier) || err != nil {
		return Result{}, ErrUnauthorized
	}
	return r, nil
}
