package users

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
)

// Account erasure runs as a job (migration 000235, spec OQ-8).
//
//  1. The request, in ONE transaction, checks the actor and the fresh proof,
//     disables the account (reason account_erasure, so login and refresh
//     refuse it), stores the Custom Status audience it computes (server
//     co-members included) and the graph-presence audience (the same set
//     when the account shows a Custom Status, otherwise empty), and enqueues
//     the job. It records no channel, so
//     its users lock covers a fixed amount of work.
//  2. The job records one progress row per channel of every server the
//     account belongs to but does not own, in committed chunks of whole
//     servers (about erasureEnumerateChunkChannels rows each), outside the
//     users lock. The account is disabled, so it cannot join a server; a
//     server it leaves before its chunk is not recorded, and the server's
//     own removal path fenced it.
//  3. The job fences the recorded channels in committed batches of at most 50.
//     Each batch leaves the batch's servers, fences its channels and marks
//     their rows done in the same transaction. The batch that leaves a server
//     records the server's channels created after its chunk. A retry resumes
//     from the enumeration cursor and the pending rows.
//  4. The final transaction is the erasure transaction. It refuses until the
//     enumeration is complete and no row is pending, clears the stored
//     audiences together with the live ones (the graph-presence capture takes
//     the stored one as its prior audience), and deletes the account row last;
//     the delete cascades the job.
//
// The request runs the job for at most erasureRequestBudget before it answers.
// When the job has not finished, the request releases the job's lease and
// returns ErrErasureQueued, and the background worker resumes it.

// ErrErasureQueued reports that the request committed the erasure job and
// disabled the account, but the job did not finish before the request
// returned. The worker resumes it.
var ErrErasureQueued = errors.New("account erasure queued")

// errErasureBudgetSpent stops a request's job run that spent
// erasureRequestBudget before the job finished.
var errErasureBudgetSpent = errors.New("erasure job: request time budget spent")

// ErrErasureFencePending refuses the final erasure transaction while the job
// has not enumerated every server or a recorded channel is not fenced.
var ErrErasureFencePending = errors.New("delete account: channel fence pending")

const (
	erasureFenceBatchSize = 50
	// erasureEnumerateChunkChannels bounds one enumeration chunk: it takes
	// whole servers in server order while the channels of the servers before
	// each one stay under this count. A server holds at most 500 channels, so
	// a chunk records fewer than 1,500 rows.
	erasureEnumerateChunkChannels = 1000
	// erasureEnumerateChunkServers bounds the servers one chunk considers.
	erasureEnumerateChunkServers = 100
	// erasureJobLease keeps the worker off a job the request is still running,
	// and off a job another worker took.
	erasureJobLease = 5 * time.Minute
	// ErasureWorkerInterval is how often the worker looks for a job to resume.
	ErasureWorkerInterval = 30 * time.Second
	// erasureRequestBudget bounds the job run an erasure request performs
	// before it answers, below the server's 15 s write timeout (as
	// keyDistributionDeadline bounds a key distribution request). It is
	// checked between the job's committed transactions, never inside one.
	erasureRequestBudget = 10 * time.Second
	// erasureLeaseReleaseTimeout bounds the request's lease release.
	erasureLeaseReleaseTimeout = 2 * time.Second
	// erasureJobAlertAttempts is the worker attempt from which a job that does
	// not finish is logged at Error: 12 leases of erasureJobLease, about an
	// hour of retries.
	erasureJobAlertAttempts = 12
)

// erasureBudget reports whether a job run has spent its time and must start
// no further transaction. A nil budget is unbounded (the worker).
type erasureBudget func() bool

// erasureBudgetUntil is the budget of a run that must stop at deadline.
func erasureBudgetUntil(deadline time.Time) erasureBudget {
	return func() bool { return !time.Now().Before(deadline) }
}

func (b erasureBudget) spent() bool { return b != nil && b() }

// erasureBatchStat is one committed job transaction (an enumeration chunk or a
// fence batch): its channel count and how long it held its locks.
type erasureBatchStat struct {
	Channels int
	Hold     time.Duration
}

// erasureJobStats are the committed transactions of one job run.
type erasureJobStats struct {
	enumerations []erasureBatchStat
	batches      []erasureBatchStat
}

// enqueueAccountErasure is the request-time transaction. It records no
// channel: the job enumerates them outside the users lock.
// It takes the final transaction's subject locks (the account and its
// private-call candidates) in the same order, and terminates every login
// family of the account, so its sockets close when the request commits.
func (s *AccountService) enqueueAccountErasure(ctx context.Context, request AccountErasureRequest, candidates []uuid.UUID) (returnErr error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("enqueue erasure: begin tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("enqueue erasure: rollback: %w", rbErr))
		}
	}()
	creatorID, userAuthority, err := lockErasureSubjects(ctx, tx, request.Actor.UserID.String(), candidates)
	if err != nil {
		return err
	}
	if err := s.authorizeErasureTx(ctx, tx, creatorID, request); err != nil {
		return err
	}
	targets, err := lf.CaptureUserTargetsTx(ctx, tx, userAuthority, nil)
	if err != nil {
		return err
	}
	revoked, err := lf.RevokeFamiliesTx(ctx, tx, targets, lf.AuthCause{Scope: lf.ScopeUser, Reason: lf.ReasonErasure})
	if err != nil {
		return err
	}
	defer func() {
		if returnErr == nil {
			s.closeErasedFamilies(ctx, revoked.Owners)
		}
	}()
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET disabled = TRUE, disabled_reason = 'account_erasure', disabled_at = NOW()
		WHERE id = $1`, creatorID); err != nil {
		return fmt.Errorf("enqueue erasure: disable account: %w", err)
	}
	audience, err := presence.ComputeCustomTextAudience(ctx, tx, creatorID)
	if err != nil {
		return fmt.Errorf("enqueue erasure: capture custom-text audience: %w", err)
	}
	viewers := make([]string, 0, len(audience))
	for viewer := range audience {
		viewers = append(viewers, viewer.String())
	}
	// The graph-presence capture reconciles a Custom Status audience only while
	// the account shows a Custom Status (graphpresence readTopologyActivity),
	// and then it is exactly the audience above. The account is disabled from
	// here on, so its settings do not change before the final step.
	var showsCustomText bool
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE((SELECT master_enabled AND custom_text_tier > 0 AND COALESCE(custom_text, '') <> ''
			FROM user_presence_settings WHERE user_id = $1), FALSE)`, creatorID).Scan(&showsCustomText); err != nil {
		return fmt.Errorf("enqueue erasure: read custom-text activity: %w", err)
	}
	graphViewers := []string{}
	if showsCustomText {
		graphViewers = viewers
	}
	// A repeated request keeps the audiences an earlier one stored: the job may
	// already have left servers whose co-members only that capture holds.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO account_erasure_jobs (user_id, custom_text_audience, graph_presence_audience, lease_until)
		VALUES ($1, $2::uuid[], $3::uuid[], NOW() + $4 * INTERVAL '1 second')
		ON CONFLICT (user_id) DO UPDATE SET
			custom_text_audience = ARRAY(SELECT DISTINCT unnest(
				account_erasure_jobs.custom_text_audience || EXCLUDED.custom_text_audience)),
			graph_presence_audience = ARRAY(SELECT DISTINCT unnest(
				account_erasure_jobs.graph_presence_audience || EXCLUDED.graph_presence_audience)),
			lease_until = EXCLUDED.lease_until`,
		creatorID, pq.Array(viewers), pq.Array(graphViewers), int(erasureJobLease/time.Second)); err != nil {
		return fmt.Errorf("enqueue erasure: insert job: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("enqueue erasure: commit: %w", err)
	}
	return nil
}

// authorizeErasureTx checks the requesting login, and unless a test bypasses
// it the fresh proof and the confirmed owned-server set, under the users lock.
func (s *AccountService) authorizeErasureTx(ctx context.Context, tx *sql.Tx, creatorID uuid.UUID, request AccountErasureRequest) error {
	if err := guardErasureActorTx(ctx, tx, creatorID); err != nil {
		return err
	}
	if request.testBypassProof {
		return nil
	}
	protectedOwnedServers, err := lockProtectedErasureOwnedServersTx(ctx, tx, creatorID)
	if err != nil {
		return err
	}
	if err := s.verifyErasureStepUpTx(ctx, tx, creatorID, request); err != nil {
		return err
	}
	if !equalUUIDSets(request.ConfirmedOwnedServerIDs, protectedOwnedServers) {
		return &ErrErasureOwnedServerSetDrifted{RequiredOwnedServerIDs: stringifyUUIDs(protectedOwnedServers)}
	}
	return nil
}

// RunAccountErasureJob resumes a queued erasure job: the pending fence
// batches, then the final transaction.
func (s *AccountService) RunAccountErasureJob(ctx context.Context, userID uuid.UUID) error {
	_, err := s.runErasureJob(ctx, userID, "", nil)
	return err
}

// runErasureEnumeration records the channels of the next chunk of non-owned
// servers until every server is recorded, or until the budget is spent before
// a chunk (errErasureBudgetSpent). A failure leaves the committed chunks and
// the cursor in place, so a retry resumes after them.
func (s *AccountService) runErasureEnumeration(ctx context.Context, userID uuid.UUID, budget erasureBudget) ([]erasureBatchStat, error) {
	var stats []erasureBatchStat
	for {
		if budget.spent() {
			return stats, errErasureBudgetSpent
		}
		stat, finished, err := s.enumerateErasureChunk(ctx, userID)
		if err != nil {
			return stats, err
		}
		if finished {
			return stats, nil
		}
		stats = append(stats, stat)
	}
}

// enumerateErasureChunk records one chunk: the next servers after the cursor,
// in server order (at least one server). It does not take the users lock; the
// job row lock serializes two runs of the same job. It reports finished once
// no server is left.
func (s *AccountService) enumerateErasureChunk(ctx context.Context, userID uuid.UUID) (stat erasureBatchStat, finished bool, returnErr error) {
	start := time.Now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stat, false, fmt.Errorf("erasure enumeration: begin tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("erasure enumeration: rollback: %w", rbErr))
		}
	}()
	var enumerated bool
	var cursor uuid.NullUUID
	err = tx.QueryRowContext(ctx, `
		SELECT enumerated, enumerated_through FROM account_erasure_jobs
		WHERE user_id = $1 FOR UPDATE`, userID).Scan(&enumerated, &cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return stat, false, erasureJobMissingTx(ctx, tx, userID)
	}
	if err != nil {
		return stat, false, fmt.Errorf("erasure enumeration: lock job: %w", err)
	}
	if enumerated {
		return stat, true, nil
	}
	serverIDs, err := nextErasureEnumerationServersTx(ctx, tx, userID, cursor)
	if err != nil {
		return stat, false, err
	}
	if len(serverIDs) == 0 {
		if err := finishErasureEnumerationTx(ctx, tx, userID); err != nil {
			return stat, false, err
		}
		return stat, true, nil
	}
	recorded, err := recordErasureServerChannelsTx(ctx, tx, userID, serverIDs)
	if err != nil {
		return stat, false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE account_erasure_jobs SET enumerated_through = $2 WHERE user_id = $1`,
		userID, serverIDs[len(serverIDs)-1]); err != nil {
		return stat, false, fmt.Errorf("erasure enumeration: advance cursor: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return stat, false, fmt.Errorf("erasure enumeration: commit: %w", err)
	}
	return erasureBatchStat{Channels: recorded, Hold: time.Since(start)}, false, nil
}

// finishErasureEnumerationTx marks the job's enumeration complete and commits.
func finishErasureEnumerationTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE account_erasure_jobs SET enumerated = TRUE WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("erasure enumeration: mark complete: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("erasure enumeration: commit: %w", err)
	}
	return nil
}

// erasureJobMissingTx explains a missing job row. When the account row is gone
// too, another run finished the erasure (the account delete cascades the job)
// and it returns ErrUserNotFound; an account with no job was never queued.
func erasureJobMissingTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)`, userID).Scan(&exists); err != nil {
		return fmt.Errorf("erasure enumeration: check account: %w", err)
	}
	if !exists {
		return ErrUserNotFound
	}
	return errors.New("erasure enumeration: job missing")
}

// recordErasureServerChannelsTx records a progress row for every channel of
// the servers that has none yet.
func recordErasureServerChannelsTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, serverIDs []string) (int, error) {
	// Each row's foreign key takes KEY SHARE on its channel, so the insert
	// takes each server's channels in the D16 order, server by server, as the
	// fence batches lock them.
	result, err := tx.ExecContext(ctx, `
		INSERT INTO account_erasure_fence_progress (user_id, server_id, channel_id)
		SELECT $1, c.server_id, c.id
		FROM channels c
		WHERE c.server_id = ANY($2::uuid[])
		  AND NOT EXISTS (
			-- The account's own incomplete channels are deleted by the final
			-- transaction after it captures their media; a fence rotation here
			-- would delete them (and cascade their media rows) first.
			SELECT 1 FROM channel_initial_key_distributions d
			WHERE d.channel_id = c.id AND d.creator_id = $1)
		ORDER BY c.server_id, (c.linked_voice_channel_id IS NOT NULL), c.id
		ON CONFLICT (user_id, channel_id) DO NOTHING`, userID, pq.Array(serverIDs))
	if err != nil {
		return 0, fmt.Errorf("erasure job: record channels: %w", err)
	}
	recorded, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("erasure job: count recorded channels: %w", err)
	}
	return int(recorded), nil
}

// nextErasureEnumerationServersTx reads the next non-owned servers after the
// cursor, in server order, while the channels of the servers before each one
// stay under erasureEnumerateChunkChannels.
func nextErasureEnumerationServersTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, cursor uuid.NullUUID) (serverIDs []string, returnErr error) {
	rows, err := tx.QueryContext(ctx, `
		WITH next AS (
			SELECT sm.server_id,
				(SELECT COUNT(*) FROM channels c WHERE c.server_id = sm.server_id) AS channels
			FROM server_members sm
			JOIN servers sv ON sv.id = sm.server_id AND sv.owner_id <> $1
			WHERE sm.user_id = $1 AND ($2::uuid IS NULL OR sm.server_id > $2::uuid)
			ORDER BY sm.server_id
			LIMIT $3
		), ranked AS (
			SELECT server_id, SUM(channels) OVER (ORDER BY server_id) - channels AS before
			FROM next
		)
		SELECT server_id::text FROM ranked WHERE before < $4 ORDER BY server_id`,
		userID, cursor, erasureEnumerateChunkServers, erasureEnumerateChunkChannels)
	if err != nil {
		return nil, fmt.Errorf("erasure enumeration: read servers: %w", err)
	}
	defer func() { returnErr = errors.Join(returnErr, rows.Close()) }()
	for rows.Next() {
		var serverID string
		if err := rows.Scan(&serverID); err != nil {
			return nil, fmt.Errorf("erasure enumeration: scan server: %w", err)
		}
		serverIDs = append(serverIDs, serverID)
	}
	return serverIDs, rows.Err()
}

// RunErasureWorker resumes queued erasure jobs until ctx ends. Each pass takes
// the lease of each job whose lease has lapsed, oldest first, and runs it; a
// job that fails keeps its lease, so it is retried after erasureJobLease and
// the pass moves on to the next job rather than waiting behind it.
func (s *AccountService) RunErasureWorker(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.runErasureWorkerPass(ctx)
	}
}

// runErasureWorkerPass resumes each job whose lease had lapsed when this pass
// started. A job that lapses while a slow earlier job runs waits for the next
// pass, so it cannot be selected twice in one pass.
func (s *AccountService) runErasureWorkerPass(ctx context.Context) {
	var eligibleBefore time.Time
	if err := s.db.QueryRowContext(ctx, `SELECT NOW()`).Scan(&eligibleBefore); err != nil {
		if s.log != nil {
			s.log.Warn("Account erasure worker could not start pass",
				"failure_class", "erasure_job_lease", "error", erasureLogError(err))
		}
		return
	}
	for ctx.Err() == nil {
		if !s.resumeOneErasureJob(ctx, eligibleBefore) {
			return
		}
	}
}

// resumeOneErasureJob reports whether the worker leased a job. A failed
// attempt retains its lease so the same pass can move on to newer work.
func (s *AccountService) resumeOneErasureJob(ctx context.Context, eligibleBefore time.Time) bool {
	var userID uuid.UUID
	var attempts int
	err := s.db.QueryRowContext(ctx, `
		UPDATE account_erasure_jobs
		SET lease_until = NOW() + $1 * INTERVAL '1 second', attempts = attempts + 1
		WHERE user_id = (
			SELECT user_id FROM account_erasure_jobs
			WHERE lease_until IS NULL OR lease_until < $2
			ORDER BY requested_at LIMIT 1)
		  -- Re-checked on the newest row version, so two workers that pick
		  -- the same job lease it once: the second updates no row.
		  AND (lease_until IS NULL OR lease_until < $2)
		RETURNING user_id, attempts`, int(erasureJobLease/time.Second), eligibleBefore).Scan(&userID, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		if s.log != nil {
			s.log.Warn("Account erasure worker could not lease a job",
				"failure_class", "erasure_job_lease", "error", erasureLogError(err))
		}
		return false
	}
	if err := s.RunAccountErasureJob(ctx, userID); err != nil {
		s.logErasureJobFailure(err, attempts)
	}
	return true
}

// logErasureJobFailure reports a job the worker could not finish. Like every
// erasure job log it names no account. From erasureJobAlertAttempts attempts
// it logs at Error with a stable message an operator can alert on.
func (s *AccountService) logErasureJobFailure(err error, attempts int) {
	if s.log == nil {
		return
	}
	if attempts >= erasureJobAlertAttempts {
		s.log.Error("Account erasure job keeps failing",
			"failure_class", "erasure_job_stuck", "attempts", attempts, "error", erasureLogError(err))
		return
	}
	s.log.Warn("Account erasure job did not finish",
		"failure_class", "erasure_job", "attempts", attempts, "error", erasureLogError(err))
}

// erasureLogUUID matches an identifier in an error's text.
var erasureLogUUID = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// erasureLogError renders a job error for the log. It redacts every UUID, so
// the line names no account, server or channel, joins the lines of a joined
// error and drops control characters, so database text cannot forge a line.
// Database errors carry their message only, never the row values.
func erasureLogError(err error) string {
	text := erasureLogUUID.ReplaceAllString(err.Error(), "<id>")
	text = strings.ReplaceAll(text, "\r", "")
	text = strings.ReplaceAll(text, "\n", "; ")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, text)
}

// releaseErasureJobLease ends the request's lease on a job it did not finish,
// so the worker resumes it on its next pass rather than after erasureJobLease.
// It runs even when the request's context has ended. A failed release only
// delays the job until the lease lapses.
func (s *AccountService) releaseErasureJobLease(ctx context.Context, userID uuid.UUID) {
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), erasureLeaseReleaseTimeout)
	defer cancel()
	if _, err := s.db.ExecContext(releaseCtx,
		`UPDATE account_erasure_jobs SET lease_until = NOW() WHERE user_id = $1`, userID); err != nil && s.log != nil {
		s.log.Warn("Account erasure job lease not released",
			"failure_class", "erasure_job_release", "error", erasureLogError(err))
	}
}

// runErasureJob enumerates the remaining servers, runs every pending batch and
// then the final transaction. It returns the committed transactions' stats. A
// failure before the final commit wraps ErrErasureQueued; the final
// transaction's own outcomes are returned as the single-transaction erasure
// returned them. A step that finds the account gone found the job finished by
// another run, and the run returns nil.
//
// A non-nil budget bounds the request's run. It is checked before each
// enumeration chunk, each fence batch and the final transaction, never inside
// one. Once it is spent, the run starts no further transaction and returns
// ErrErasureQueued.
func (s *AccountService) runErasureJob(ctx context.Context, userID uuid.UUID, mfaCode string, budget erasureBudget) (erasureJobStats, error) {
	var stats erasureJobStats
	enumerations, err := s.runErasureEnumeration(ctx, userID, budget)
	stats.enumerations = enumerations
	if err != nil {
		return stats, queuedUnlessErased(err)
	}
	for {
		if budget.spent() {
			return stats, errors.Join(ErrErasureQueued, errErasureBudgetSpent)
		}
		stat, err := s.runErasureFenceBatch(ctx, userID)
		if err != nil {
			return stats, queuedUnlessErased(err)
		}
		if stat.Channels == 0 {
			break
		}
		stats.batches = append(stats.batches, stat)
	}
	if budget.spent() {
		return stats, errors.Join(ErrErasureQueued, errErasureBudgetSpent)
	}
	err = s.finishErasureJob(ctx, userID, mfaCode)
	switch {
	case err == nil, errors.Is(err, presencecapture.ErrCommitUnresolved), errors.Is(err, presencecapture.ErrPostCommitDelivery):
		return stats, err
	default:
		return stats, queuedUnlessErased(err)
	}
}

// queuedUnlessErased maps a job step's failure. ErrUserNotFound means another
// run deleted the account, so the job is finished; any other failure leaves
// the job queued.
func queuedUnlessErased(err error) error {
	if errors.Is(err, ErrUserNotFound) {
		return nil
	}
	return errors.Join(ErrErasureQueued, err)
}

// finishErasureJob runs the final erasure transaction with its activity and
// presence wiring, authorized by the committed job rather than the request.
func (s *AccountService) finishErasureJob(ctx context.Context, userID uuid.UUID, mfaCode string) error {
	candidates, err := s.erasurePrivateCallCandidates(ctx, userID)
	if err != nil {
		return err
	}
	request := AccountErasureRequest{Actor: lf.AccessIdentity{UserID: userID}, MFACode: mfaCode, job: true}
	survivorSubjects := append([]uuid.UUID(nil), candidates...)
	committed, err := s.deleteAccountWithActivityCleanup(ctx, request, userID, candidates, &survivorSubjects)
	s.finishCommittedErasure(ctx, userID.String(), mfaCode, committed)
	return err
}

// erasureJobState is what a job's request stored for the final step.
type erasureJobState struct {
	customTextAudience    map[uuid.UUID]bool
	graphPresenceAudience []uuid.UUID
}

// erasureJobStateTx reads, under the final transaction's users lock, whether
// the enumeration is incomplete or any channel is still pending, and the
// audiences the request stored.
func erasureJobStateTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (erasureJobState, error) {
	var pending bool
	var stored, graph []string
	err := tx.QueryRowContext(ctx, `
		SELECT NOT enumerated
				OR EXISTS(SELECT 1 FROM account_erasure_fence_progress WHERE user_id = $1 AND NOT done),
			ARRAY(SELECT unnest(custom_text_audience)::text),
			ARRAY(SELECT unnest(graph_presence_audience)::text)
		FROM account_erasure_jobs WHERE user_id = $1`, userID).Scan(&pending, pq.Array(&stored), pq.Array(&graph))
	if errors.Is(err, sql.ErrNoRows) {
		return erasureJobState{}, errors.New("delete account: erasure job missing")
	}
	if err != nil {
		return erasureJobState{}, fmt.Errorf("delete account: read erasure job: %w", err)
	}
	if pending {
		return erasureJobState{}, ErrErasureFencePending
	}
	state := erasureJobState{customTextAudience: make(map[uuid.UUID]bool, len(stored))}
	for _, viewer := range stored {
		id, err := uuid.Parse(viewer)
		if err != nil {
			return erasureJobState{}, fmt.Errorf("delete account: parse stored audience: %w", err)
		}
		state.customTextAudience[id] = true
	}
	for _, viewer := range graph {
		id, err := uuid.Parse(viewer)
		if err != nil {
			return erasureJobState{}, fmt.Errorf("delete account: parse stored graph-presence audience: %w", err)
		}
		state.graphPresenceAudience = append(state.graphPresenceAudience, id)
	}
	return state, nil
}

// runErasureFenceBatch fences up to erasureFenceBatchSize pending channels in
// one committed transaction and marks their rows done in it. It returns a
// zero stat when nothing is pending.
func (s *AccountService) runErasureFenceBatch(ctx context.Context, userID uuid.UUID) (stat erasureBatchStat, returnErr error) {
	start := time.Now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stat, fmt.Errorf("erasure batch: begin tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("erasure batch: rollback: %w", rbErr))
		}
	}()
	if _, _, err := lockErasureSubjects(ctx, tx, userID.String(), nil); err != nil {
		return stat, err
	}
	batch, err := pendingErasureBatchTx(ctx, tx, userID)
	if err != nil || len(batch) == 0 {
		return stat, err
	}
	if s.channelKeyFencer == nil {
		return stat, ErrChannelKeyFencerUnavailable
	}
	fences := make([]erasureServerFence, 0, len(batch))
	var channelIDs []string
	for _, group := range batch {
		fence, err := s.fenceErasureBatchServerTx(ctx, tx, userID, group)
		if err != nil {
			return stat, err
		}
		fences = append(fences, fence)
		channelIDs = append(channelIDs, group.channelIDs...)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE account_erasure_fence_progress SET done = TRUE
		WHERE user_id = $1 AND channel_id = ANY($2::uuid[])`, userID, pq.Array(channelIDs)); err != nil {
		return stat, fmt.Errorf("erasure batch: mark done: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return stat, fmt.Errorf("erasure batch: commit: %w", err)
	}
	stat = erasureBatchStat{Channels: len(channelIDs), Hold: time.Since(start)}
	s.deliverErasureServerFences(ctx, fences)
	s.notifyErasureDeletedChannels(fences)
	return stat, nil
}

// notifyErasureDeletedChannels reports each channel the fences deleted.
func (s *AccountService) notifyErasureDeletedChannels(fences []erasureServerFence) {
	if s.channelDeleted == nil {
		return
	}
	deleted, servers := appendFenceDeletedChannels(nil, nil, fences)
	viewers := mergeFenceDeletedChannelViewers(nil, fences)
	for index, channelID := range deleted {
		s.channelDeleted(servers[index], channelID, viewers[channelID])
	}
}

type erasureBatchServer struct {
	serverID   string
	channelIDs []string
}

// pendingErasureBatchTx reads the next batch, grouped by server in server
// order and each server's channels in the D16 order.
func pendingErasureBatchTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (batch []erasureBatchServer, returnErr error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT p.server_id::text, p.channel_id::text
		FROM account_erasure_fence_progress p
		JOIN channels c ON c.id = p.channel_id
		WHERE p.user_id = $1 AND NOT p.done
		ORDER BY p.server_id, (c.linked_voice_channel_id IS NOT NULL), c.id
		LIMIT $2`, userID, erasureFenceBatchSize)
	if err != nil {
		return nil, fmt.Errorf("erasure batch: read pending: %w", err)
	}
	defer func() { returnErr = errors.Join(returnErr, rows.Close()) }()
	for rows.Next() {
		var serverID, channelID string
		if err := rows.Scan(&serverID, &channelID); err != nil {
			return nil, fmt.Errorf("erasure batch: scan pending: %w", err)
		}
		if len(batch) == 0 || batch[len(batch)-1].serverID != serverID {
			batch = append(batch, erasureBatchServer{serverID: serverID})
		}
		batch[len(batch)-1].channelIDs = append(batch[len(batch)-1].channelIDs, channelID)
	}
	return batch, rows.Err()
}

// fenceErasureBatchServerTx locks one server's batch channels in the D16
// order, leaves the server (idempotent) and fences the channels as a departed
// non-member, as fenceErasedServerChannelsTx does for a whole server.
//
// The batch that leaves the server locks every channel of the server instead
// (the same D16 order) and records the channels created after the server's
// enumeration chunk, so a later batch fences them. The caller holds the users
// row FOR UPDATE, so no membership of the account appears meanwhile.
func (s *AccountService) fenceErasureBatchServerTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, group erasureBatchServer) (erasureServerFence, error) {
	var member bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		group.serverID, userID).Scan(&member); err != nil {
		return erasureServerFence{}, fmt.Errorf("erasure batch: read membership: %w", err)
	}
	if member {
		if _, err := s.channelKeyFencer.LockServerAuthorityChannelsTx(ctx, tx, group.serverID); err != nil {
			return erasureServerFence{}, fmt.Errorf("erasure batch: lock server channels: %w", err)
		}
		if _, err := recordErasureServerChannelsTx(ctx, tx, userID, []string{group.serverID}); err != nil {
			return erasureServerFence{}, err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, group.serverID, userID); err != nil {
			return erasureServerFence{}, fmt.Errorf("erasure batch: leave server: %w", err)
		}
	} else if _, err := tx.ExecContext(ctx, `
		SELECT id FROM channels WHERE id = ANY($1::uuid[])
		ORDER BY (linked_voice_channel_id IS NOT NULL), id FOR UPDATE`, pq.Array(group.channelIDs)); err != nil {
		return erasureServerFence{}, fmt.Errorf("erasure batch: lock channels: %w", err)
	}
	rotations, denied, err := s.channelKeyFencer.FenceKnownLossTx(ctx, tx, group.serverID, userID.String(), userID.String(), group.channelIDs)
	if err != nil {
		return erasureServerFence{}, fmt.Errorf("erasure batch: fence channel keys: %w", err)
	}
	return erasureServerFence{serverID: group.serverID, channelIDs: group.channelIDs, rotations: rotations, deniedByChannel: denied}, nil
}
