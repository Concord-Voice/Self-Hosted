// Package memberactivity coalesces observations of public presence off the hub
// loop. Historical reads are independent of the single-writer pruning lease.
package memberactivity

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Basis identifies the independent history used for an inactivity cutoff.
type Basis string

// The two bases retain aggregate instants only, without channel or session details.
const (
	BasisVisibleOnline  Basis = "visible_online"
	BasisServerActivity Basis = "server_activity"
	queueLimit                = 8192
	leaseLifetime             = 30 * time.Second
	// Dedicated session lock for the sole serving control plane. Both parts
	// are namespaced to this service and independent of target/user locks.
	advisoryLockSQL = "SELECT pg_try_advisory_lock(1381192773, 267)"
)

var errUnavailable = errors.New("member activity service unavailable")

// Config describes the operator-approved deployment topology for pruning.
type Config struct{ SingleWriterPruningEnabled bool }

// ConfigFromEnv leaves pruning off unless a single serving writer is explicitly configured.
func ConfigFromEnv() Config {
	return Config{SingleWriterPruningEnabled: os.Getenv("CONCORD_MEMBER_ACTIVITY_SINGLE_WRITER_PRUNING_ENABLED") == "true"}
}

// Service batches public presence observations and maintains prune coverage.
type Service struct {
	db      *sql.DB
	mu      sync.Mutex
	enabled map[Basis]bool
	pending map[uuid.UUID]time.Time
	// An overflow or write error may hide a visible interval. Immediately
	// inhibit removals until a new coverage generation has been published.
	gap        uint64
	covered    uint64
	readyUntil time.Time
	cancel     context.CancelFunc
	done       chan struct{}
	// The worker, startup and stop serialize access to the dedicated session.
	leaseMu    sync.Mutex
	lease      *sql.Conn
	generation map[Basis]int64
}

// NewService prepares a stopped observer without taking a database connection.
func NewService(db *sql.DB) *Service {
	return &Service{db: db, enabled: make(map[Basis]bool), pending: make(map[uuid.UUID]time.Time), generation: make(map[Basis]int64)}
}

// Invalidate any certified window before this instance serves. Confirmation
// holds the matching generation FOR SHARE, so a second writer cannot start
// between the final coverage check and commit.
func (s *Service) invalidate(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE member_activity_coverage SET fresh_until=GREATEST(observed_since,clock_timestamp()),generation=generation+1
 WHERE basis IN ('visible_online','server_activity') AND fresh_until>clock_timestamp()`)
	return err
}

// Start invalidates earlier coverage and launches the background observer.
func (s *Service) Start(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errUnavailable
	}
	// Starting another process ends any earlier interval, including an older
	// process's lease. A mixed deployment cannot keep certifying that interval.
	if err := s.invalidate(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return errUnavailable
	}
	worker, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.done = make(chan struct{})
	go s.run(worker, s.done)
	return nil
}

// EnableBasis registers a writer after its observation path has been installed.
func (s *Service) EnableBasis(ctx context.Context, basis Basis) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel == nil || ctx.Err() != nil || (basis != BasisVisibleOnline && basis != BasisServerActivity) {
		return errUnavailable
	}
	s.enabled[basis] = true
	return nil
}

// EnablePruning starts a new observation interval under the exclusive writer lease.
func (s *Service) EnablePruning(ctx context.Context, cfg Config) error {
	if !cfg.SingleWriterPruningEnabled {
		return nil
	}
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	if s.lease != nil {
		return errUnavailable
	}
	s.mu.Lock()
	both := s.enabled[BasisVisibleOnline] && s.enabled[BasisServerActivity] && s.cancel != nil
	s.mu.Unlock()
	if !both {
		return errUnavailable
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	var acquired bool
	if err = conn.QueryRowContext(ctx, advisoryLockSQL).Scan(&acquired); err != nil || !acquired {
		discardLease(conn)
		if invalidateErr := s.invalidate(ctx); invalidateErr != nil {
			return invalidateErr
		}
		if err != nil {
			return err
		}
		return errUnavailable
	}
	s.lease = conn
	if err = s.renew(ctx, true); err != nil {
		s.release()
		return err
	}
	return nil
}

// Discard the physical PostgreSQL session. Returning it to the pool with a
// session-scoped lock would let a subsequent unrelated borrower keep it.
func discardLease(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()
}

func (s *Service) release() {
	s.mu.Lock()
	s.readyUntil = time.Time{}
	s.mu.Unlock()
	if s.lease != nil {
		discardLease(s.lease)
		s.lease = nil
	}
}

// PruningReady checks local writer health. Callers must also verify database coverage.
func (s *Service) PruningReady(basis Basis) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancel != nil && s.enabled[basis] && s.gap == s.covered && time.Now().Before(s.readyUntil)
}

// VisibleObservationPending protects a user until their latest public observation is durable.
func (s *Service) VisibleObservationPending(id uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.pending[id]
	return ok
}

// RecordVisible queues a public presence observation without blocking the hub on database I/O.
func (s *Service) RecordVisible(id uuid.UUID, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled[BasisVisibleOnline] || s.cancel == nil || id == uuid.Nil || at.IsZero() {
		return
	}
	prior, ok := s.pending[id]
	if !ok && len(s.pending) >= queueLimit {
		s.gap++
		return
	}
	if at.After(prior) {
		s.pending[id] = at.UTC()
	}
}

// Stop withdraws local readiness and waits for the worker to release its lease.
func (s *Service) Stop(ctx context.Context) error {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.cancel = nil
	s.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	defer func() { s.leaseMu.Lock(); s.release(); s.leaseMu.Unlock() }()
	flush := time.NewTicker(2 * time.Second)
	renew := time.NewTicker(8 * time.Second)
	cleanup := time.NewTicker(time.Minute)
	defer flush.Stop()
	defer renew.Stop()
	defer cleanup.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-flush.C:
			s.flush(ctx)
		case <-renew.C:
			s.refresh(ctx)
		case <-cleanup.C:
			s.expire(ctx)
		}
	}
}

func (s *Service) flush(parent context.Context) {
	s.mu.Lock()
	ids := make([]string, 0, len(s.pending))
	instants := make([]time.Time, 0, len(s.pending))
	for id, at := range s.pending {
		ids = append(ids, id.String())
		instants = append(instants, at)
	}
	s.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	// An observation queued before a leave cannot attach to a newer join.
	// Take membership locks in stable order and update only the visible field.
	_, err := s.db.ExecContext(ctx, `WITH observations AS (
 SELECT * FROM unnest($1::uuid[], $2::timestamptz[]) AS e(user_id, observed_at)
 ), live AS (
 SELECT sm.server_id, sm.user_id, sm.joined_at, o.observed_at
 FROM observations o JOIN server_members sm ON sm.user_id=o.user_id
 WHERE sm.joined_at<=o.observed_at
 ORDER BY sm.server_id,sm.user_id FOR SHARE OF sm
 )
 INSERT INTO server_member_activity (server_id,user_id,joined_at,last_visible_online_at)
 SELECT server_id,user_id,joined_at,observed_at FROM live
 ON CONFLICT (server_id,user_id) DO UPDATE
 SET last_visible_online_at=GREATEST(server_member_activity.last_visible_online_at, EXCLUDED.last_visible_online_at)
 WHERE server_member_activity.joined_at=EXCLUDED.joined_at`, pq.Array(ids), pq.Array(instants))
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.gap++
		return
	}
	for i, raw := range ids {
		id := uuid.MustParse(raw)
		if s.pending[id].Equal(instants[i]) {
			delete(s.pending, id)
		}
	}
}

func (s *Service) refresh(parent context.Context) {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	if s.lease == nil {
		// A compatible replica that started before a lease was acquired also
		// invalidates the interval. This prevents a lease holder accumulating
		// seven days of coverage while another process serves observations.
		_ = s.invalidate(ctx)
		return
	}
	if s.renew(ctx, false) != nil {
		s.release()
	}
}

// The dedicated connection is never silently replaced. If another process
// has invalidated coverage its generation no longer matches and we step down.
func (s *Service) renew(ctx context.Context, initial bool) error {
	started := time.Now()
	s.mu.Lock()
	gap, covered := s.gap, s.covered
	s.mu.Unlock()
	tx, err := s.lease.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, basis := range []Basis{BasisVisibleOnline, BasisServerActivity} {
		var next int64
		if initial {
			err = tx.QueryRowContext(ctx, `INSERT INTO member_activity_coverage (basis,observed_since,fresh_until,generation)
   VALUES ($1,statement_timestamp(),statement_timestamp()+interval '30 seconds',1)
   ON CONFLICT (basis) DO UPDATE SET observed_since=EXCLUDED.observed_since,fresh_until=EXCLUDED.fresh_until,
   generation=member_activity_coverage.generation+1 RETURNING generation`, basis).Scan(&next)
		} else {
			err = tx.QueryRowContext(ctx, `UPDATE member_activity_coverage SET
   observed_since=CASE WHEN fresh_until<=statement_timestamp() OR $3 THEN statement_timestamp() ELSE observed_since END,
   generation=generation+CASE WHEN fresh_until<=statement_timestamp() OR $3 THEN 1 ELSE 0 END,
   fresh_until=statement_timestamp()+interval '30 seconds'
   WHERE basis=$1 AND generation=$2 RETURNING generation`, basis, s.generation[basis], basis == BasisVisibleOnline && gap != covered).Scan(&next)
		}
		if err != nil {
			return err
		}
		s.generation[basis] = next
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.mu.Lock()
	s.covered = gap
	s.readyUntil = started.Add(leaseLifetime)
	s.mu.Unlock()
	return nil
}

func (s *Service) expire(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	// Short transactions keep receipt cleanup out of confirmation's lock path.
	_, _ = s.db.ExecContext(ctx, `MERGE INTO member_prune_previews AS p USING (
 SELECT id FROM member_prune_previews WHERE
 (confirmed_at IS NULL AND expires_at<=CURRENT_TIMESTAMP)
 OR confirmed_at<=CURRENT_TIMESTAMP-interval '24 hours'
 ORDER BY expires_at LIMIT 1000 FOR UPDATE SKIP LOCKED) AS expired ON expired.id=p.id
 WHEN MATCHED AND ((p.confirmed_at IS NULL AND p.expires_at<=CURRENT_TIMESTAMP)
 OR p.confirmed_at<=CURRENT_TIMESTAMP-interval '24 hours') THEN DELETE`)
}
