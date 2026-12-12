package users

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
)

// Account erasure runs as a job (migration 000217, spec OQ-8).
//
//  1. The request, in ONE transaction, checks the actor and the fresh proof,
//     disables the account (reason account_erasure, so login and refresh
//     refuse it), stores the Custom Status audience it computes (server
//     co-members included) and records one progress row per channel of every
//     server the account belongs to but does not own.
//  2. The job fences the recorded channels in committed batches of at most 50.
//     Each batch leaves the batch's servers, fences its channels and marks
//     their rows done in the same transaction. A retry resumes from the
//     pending rows.
//  3. The final transaction is the erasure transaction. It refuses while any
//     row is pending, clears the stored audience together with the live one,
//     and deletes the account row last; the delete cascades the job.
//
// The request runs the job before it answers. When the job has not finished,
// the request returns ErrErasureQueued and the background worker resumes it.

// ErrErasureQueued reports that the request committed the erasure job and
// disabled the account, but the job did not finish before the request
// returned. The worker resumes it.
var ErrErasureQueued = errors.New("account erasure queued")

// ErrErasureFencePending refuses the final erasure transaction while a channel
// of the job is not fenced.
var ErrErasureFencePending = errors.New("delete account: channel fence pending")

const (
	erasureFenceBatchSize = 50
	// erasureJobLease keeps the worker off a job the request is still running,
	// and off a job another worker took.
	erasureJobLease = 5 * time.Minute
	// ErasureWorkerInterval is how often the worker looks for a job to resume.
	ErasureWorkerInterval = 30 * time.Second
)

// ErasureBatchStat is one committed fence batch: its channel count and how
// long its transaction held its locks.
type ErasureBatchStat struct {
	Channels int
	Hold     time.Duration
}

// enqueueAccountErasure is the request-time transaction.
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
	// A repeated request keeps the audience an earlier one stored: the job may
	// already have left servers whose co-members only that capture holds.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO account_erasure_jobs (user_id, custom_text_audience, lease_until)
		VALUES ($1, $2::uuid[], NOW() + $3 * INTERVAL '1 second')
		ON CONFLICT (user_id) DO UPDATE SET
			custom_text_audience = ARRAY(SELECT DISTINCT unnest(
				account_erasure_jobs.custom_text_audience || EXCLUDED.custom_text_audience)),
			lease_until = EXCLUDED.lease_until`,
		creatorID, pq.Array(viewers), int(erasureJobLease/time.Second)); err != nil {
		return fmt.Errorf("enqueue erasure: insert job: %w", err)
	}
	// Each row's foreign key takes KEY SHARE on its channel, so the insert
	// carries the D16 channel lock order.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO account_erasure_fence_progress (user_id, server_id, channel_id)
		SELECT $1, c.server_id, c.id
		FROM channels c
		JOIN server_members sm ON sm.server_id = c.server_id AND sm.user_id = $1
		JOIN servers sv ON sv.id = c.server_id AND sv.owner_id <> $1
		WHERE NOT EXISTS (
			-- The account's own incomplete channels are deleted by the final
			-- transaction after it captures their media; a fence rotation here
			-- would delete them (and cascade their media rows) first.
			SELECT 1 FROM channel_initial_key_distributions d
			WHERE d.channel_id = c.id AND d.creator_id = $1)
		ORDER BY (c.linked_voice_channel_id IS NOT NULL), c.id
		ON CONFLICT (user_id, channel_id) DO NOTHING`, creatorID); err != nil {
		return fmt.Errorf("enqueue erasure: record channels: %w", err)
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
	_, err := s.runErasureJob(ctx, userID, "")
	return err
}

// RunErasureWorker resumes queued erasure jobs until ctx ends. Each pass takes
// the lease of one job whose lease has lapsed and runs it; a job that fails
// keeps its lease, so it is retried after erasureJobLease.
func (s *AccountService) RunErasureWorker(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for s.resumeOneErasureJob(ctx) {
		}
	}
}

// resumeOneErasureJob leases and runs one queued job. It reports whether a
// job finished, so the worker can take the next one at once.
func (s *AccountService) resumeOneErasureJob(ctx context.Context) bool {
	var userID uuid.UUID
	err := s.db.QueryRowContext(ctx, `
		UPDATE account_erasure_jobs
		SET lease_until = NOW() + $1 * INTERVAL '1 second', attempts = attempts + 1
		WHERE user_id = (
			SELECT user_id FROM account_erasure_jobs
			WHERE lease_until IS NULL OR lease_until < NOW()
			ORDER BY requested_at LIMIT 1)
		  -- Re-checked on the newest row version, so two workers that pick
		  -- the same job lease it once: the second updates no row.
		  AND (lease_until IS NULL OR lease_until < NOW())
		RETURNING user_id`, int(erasureJobLease/time.Second)).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		if s.log != nil {
			s.log.Warn("Account erasure worker could not lease a job", "failure_class", "erasure_job_lease")
		}
		return false
	}
	if err := s.RunAccountErasureJob(ctx, userID); err != nil {
		if s.log != nil {
			s.log.Warn("Account erasure job did not finish", "failure_class", "erasure_job")
		}
		return false
	}
	return true
}

// runErasureJob runs every pending batch and then the final transaction. It
// returns the batch stats. A failure before the final commit wraps
// ErrErasureQueued; the final transaction's own outcomes are returned as the
// single-transaction erasure returned them.
func (s *AccountService) runErasureJob(ctx context.Context, userID uuid.UUID, mfaCode string) ([]ErasureBatchStat, error) {
	var stats []ErasureBatchStat
	for {
		stat, err := s.runErasureFenceBatch(ctx, userID)
		if err != nil {
			return stats, errors.Join(ErrErasureQueued, err)
		}
		if stat.Channels == 0 {
			break
		}
		stats = append(stats, stat)
	}
	err := s.finishErasureJob(ctx, userID, mfaCode)
	switch {
	case err == nil, errors.Is(err, presencecapture.ErrCommitUnresolved), errors.Is(err, presencecapture.ErrPostCommitDelivery):
		return stats, err
	case errors.Is(err, ErrUserNotFound):
		// Another run finished the job.
		return stats, nil
	default:
		return stats, errors.Join(ErrErasureQueued, err)
	}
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

// erasureJobStateTx reads, under the final transaction's users lock, whether
// any channel is still pending and the audience the request stored.
func erasureJobStateTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (map[uuid.UUID]bool, error) {
	var pending bool
	var stored []string
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM account_erasure_fence_progress WHERE user_id = $1 AND NOT done),
			ARRAY(SELECT unnest(custom_text_audience)::text)
		FROM account_erasure_jobs WHERE user_id = $1`, userID).Scan(&pending, pq.Array(&stored))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("delete account: erasure job missing")
	}
	if err != nil {
		return nil, fmt.Errorf("delete account: read erasure job: %w", err)
	}
	if pending {
		return nil, ErrErasureFencePending
	}
	audience := make(map[uuid.UUID]bool, len(stored))
	for _, viewer := range stored {
		id, err := uuid.Parse(viewer)
		if err != nil {
			return nil, fmt.Errorf("delete account: parse stored audience: %w", err)
		}
		audience[id] = true
	}
	return audience, nil
}

// runErasureFenceBatch fences up to erasureFenceBatchSize pending channels in
// one committed transaction and marks their rows done in it. It returns a
// zero stat when nothing is pending.
func (s *AccountService) runErasureFenceBatch(ctx context.Context, userID uuid.UUID) (stat ErasureBatchStat, returnErr error) {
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
		fence, err := s.fenceErasureBatchServerTx(ctx, tx, userID.String(), group)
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
	stat = ErasureBatchStat{Channels: len(channelIDs), Hold: time.Since(start)}
	s.deliverErasureServerFences(ctx, fences)
	if s.channelDeleted != nil {
		deleted, servers := appendFenceDeletedChannels(nil, nil, fences)
		for index, channelID := range deleted {
			s.channelDeleted(servers[index], channelID)
		}
	}
	return stat, nil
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
func (s *AccountService) fenceErasureBatchServerTx(ctx context.Context, tx *sql.Tx, userID string, group erasureBatchServer) (erasureServerFence, error) {
	if _, err := tx.ExecContext(ctx, `
		SELECT id FROM channels WHERE id = ANY($1::uuid[])
		ORDER BY (linked_voice_channel_id IS NOT NULL), id FOR UPDATE`, pq.Array(group.channelIDs)); err != nil {
		return erasureServerFence{}, fmt.Errorf("erasure batch: lock channels: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, group.serverID, userID); err != nil {
		return erasureServerFence{}, fmt.Errorf("erasure batch: leave server: %w", err)
	}
	rotations, denied, err := s.channelKeyFencer.FenceKnownLossTx(ctx, tx, group.serverID, userID, userID, group.channelIDs)
	if err != nil {
		return erasureServerFence{}, fmt.Errorf("erasure batch: fence channel keys: %w", err)
	}
	return erasureServerFence{serverID: group.serverID, channelIDs: group.channelIDs, rotations: rotations, deniedByChannel: denied}, nil
}
