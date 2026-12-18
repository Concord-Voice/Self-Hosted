package keyrotation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ErrChannelServerMismatch refuses a batch fence that names a channel of a
// server other than the one the caller fences for.
var ErrChannelServerMismatch = errors.New("channel belongs to another server")

// BatchRevocation names one channel of a batch fence and the users whose
// wrapped key and pending request the fence purges from it.
type BatchRevocation struct {
	ChannelID    string
	PurgeUserIDs []string
}

// BatchFenceResult is the outcome of RecordKeyRevocationsAndPurgeUsersBatchTx.
// Rotations is in the order the channels were given. Skipped holds the
// channels an earlier rotation of the same batch deleted; they have no key
// left to revoke and get no rotation.
type BatchFenceResult struct {
	Rotations []Rotation
	Skipped   map[string]struct{}
}

// RecordKeyRevocationsAndPurgeUsersBatchTx records the same key revocations and
// purges as calling RecordKeyRevocationAndPurgeUsersTx once per channel, in
// the given order, while skipping a channel an earlier rotation deleted. It
// does so with a fixed number of statements for the channels whose initial key
// distribution is complete: one channel lock, one initial-distribution lock,
// one epoch read, one multi-row ledger insert and one purge per key table.
// A channel whose initial distribution is incomplete keeps the per-channel
// path, because its rotation can delete it (and its linked chat). Those run
// first, in the given order; a linked chat sorts after its voice channel, so
// a deletion only ever removes a channel later in the order, as in the
// per-channel walk.
//
// Channel IDs must be canonical and distinct, and every channel must belong to
// serverID, the server the caller fences for. A serverID that is not a UUID is
// refused before any statement. The caller holds every channel row already;
// the lock here keeps the per-channel contract (a missing channel is an
// error), takes the rows in the D16 order and refuses the whole batch with
// ErrChannelServerMismatch, before any write, when a locked channel belongs to
// another server.
func RecordKeyRevocationsAndPurgeUsersBatchTx(
	ctx context.Context,
	tx *sql.Tx,
	canDistribute InitialDistributorChecker,
	serverID string,
	revocations []BatchRevocation,
	reason, actorID string,
) (BatchFenceResult, error) {
	result := BatchFenceResult{Skipped: make(map[string]struct{})}
	parsedServerID, err := uuid.Parse(serverID)
	if err != nil {
		return result, fmt.Errorf("batch key revocation server ID: %w", err)
	}
	if len(revocations) == 0 {
		return result, nil
	}
	channelIDs := batchChannelIDs(revocations)
	serverByChannel, err := lockBatchChannelsTx(ctx, tx, parsedServerID.String(), channelIDs)
	if err != nil {
		return result, err
	}
	incomplete, err := lockBatchInitialDistributionsTx(ctx, tx, channelIDs)
	if err != nil {
		return result, err
	}

	byChannel, skipped, err := recordIncompleteBatchTx(ctx, tx, canDistribute, revocations, incomplete, reason, actorID)
	result.Skipped = skipped
	if err != nil {
		return result, err
	}
	complete := completeBatchRevocations(revocations, incomplete, result.Skipped)
	if err := recordCompleteBatchTx(ctx, tx, complete, serverByChannel, reason, actorID, byChannel); err != nil {
		return result, err
	}
	result.Rotations = orderedBatchRotations(revocations, byChannel)
	return result, nil
}

func batchChannelIDs(revocations []BatchRevocation) []string {
	channelIDs := make([]string, len(revocations))
	for i, revocation := range revocations {
		channelIDs[i] = revocation.ChannelID
	}
	return channelIDs
}

// recordIncompleteBatchTx rotates each incomplete channel through the
// per-channel path, in the given order, skipping a channel an earlier rotation
// deleted. It returns the rotations by channel and the set of every other
// channel a rotation deleted.
func recordIncompleteBatchTx(
	ctx context.Context,
	tx *sql.Tx,
	canDistribute InitialDistributorChecker,
	revocations []BatchRevocation,
	incomplete map[string]struct{},
	reason, actorID string,
) (map[string]Rotation, map[string]struct{}, error) {
	byChannel := make(map[string]Rotation, len(revocations))
	skipped := make(map[string]struct{})
	for _, revocation := range revocations {
		if !isIncompleteAndLive(revocation.ChannelID, incomplete, skipped) {
			continue
		}
		rotation, err := RecordKeyRevocationAndPurgeUsersTx(
			ctx, tx, canDistribute, revocation.ChannelID, reason, actorID, revocation.PurgeUserIDs,
		)
		if err != nil {
			return byChannel, skipped, err
		}
		byChannel[revocation.ChannelID] = *rotation
		markDeletedChannelsSkipped(revocation.ChannelID, rotation.DeletedChannelIDs, skipped)
	}
	return byChannel, skipped, nil
}

func isIncompleteAndLive(channelID string, incomplete, skipped map[string]struct{}) bool {
	_, isIncomplete := incomplete[channelID]
	_, gone := skipped[channelID]
	return isIncomplete && !gone
}

func markDeletedChannelsSkipped(channelID string, deletedIDs []string, skipped map[string]struct{}) {
	for _, deletedID := range deletedIDs {
		if deletedID != channelID {
			skipped[deletedID] = struct{}{}
		}
	}
}

// completeBatchRevocations keeps, in order, the revocations whose channel has a
// complete initial distribution and was not deleted earlier in the batch.
func completeBatchRevocations(revocations []BatchRevocation, incomplete, skipped map[string]struct{}) []BatchRevocation {
	complete := make([]BatchRevocation, 0, len(revocations))
	for _, revocation := range revocations {
		_, isIncomplete := incomplete[revocation.ChannelID]
		_, gone := skipped[revocation.ChannelID]
		if !isIncomplete && !gone {
			complete = append(complete, revocation)
		}
	}
	return complete
}

// orderedBatchRotations returns the recorded rotations in the given channel order.
func orderedBatchRotations(revocations []BatchRevocation, byChannel map[string]Rotation) []Rotation {
	rotations := make([]Rotation, 0, len(revocations))
	for _, revocation := range revocations {
		if rotation, ok := byChannel[revocation.ChannelID]; ok {
			rotations = append(rotations, rotation)
		}
	}
	return rotations
}

// lockBatchChannelsTx locks the batch's channel rows in the D16 order and
// returns each channel's server. It refuses a missing channel (sql.ErrNoRows)
// and a channel whose server is not serverID (ErrChannelServerMismatch);
// serverID must be canonical UUID text.
func lockBatchChannelsTx(ctx context.Context, tx *sql.Tx, serverID string, channelIDs []string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id::text, server_id::text FROM channels
		WHERE id = ANY($1::uuid[])
		ORDER BY (linked_voice_channel_id IS NOT NULL), id
		FOR UPDATE`, pq.Array(channelIDs))
	if err != nil {
		return nil, fmt.Errorf("lock channels for key revocation: %w", err)
	}
	serverByChannel := make(map[string]string, len(channelIDs))
	for rows.Next() {
		var channelID, serverID string
		if err := rows.Scan(&channelID, &serverID); err != nil {
			return nil, fmt.Errorf("scan channel for key revocation: %w", errors.Join(err, rows.Close()))
		}
		serverByChannel[channelID] = serverID
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("lock channels for key revocation: %w", err)
	}
	for _, channelID := range channelIDs {
		channelServerID, ok := serverByChannel[channelID]
		if !ok {
			return nil, fmt.Errorf("lock channel for key revocation: %w", sql.ErrNoRows)
		}
		if channelServerID != serverID {
			return nil, fmt.Errorf("lock channel %s for key revocation: %w", channelID, ErrChannelServerMismatch)
		}
	}
	return serverByChannel, nil
}

func lockBatchInitialDistributionsTx(ctx context.Context, tx *sql.Tx, channelIDs []string) (map[string]struct{}, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT channel_id::text FROM channel_initial_key_distributions
		WHERE channel_id = ANY($1::uuid[])
		ORDER BY channel_id
		FOR UPDATE`, pq.Array(channelIDs))
	if err != nil {
		return nil, fmt.Errorf("read initial key distribution: %w", err)
	}
	incomplete := make(map[string]struct{})
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return nil, fmt.Errorf("scan initial key distribution: %w", errors.Join(err, rows.Close()))
		}
		incomplete[channelID] = struct{}{}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("read initial key distribution: %w", err)
	}
	return incomplete, nil
}

// recordCompleteBatchTx advances every channel of complete one epoch, set-based:
// the epoch read, the ledger insert and the purges are one statement each.
func recordCompleteBatchTx(
	ctx context.Context,
	tx *sql.Tx,
	complete []BatchRevocation,
	serverByChannel map[string]string,
	reason, actorID string,
	byChannel map[string]Rotation,
) error {
	if len(complete) == 0 {
		return nil
	}
	channelIDs := batchChannelIDs(complete)
	revokedEpochs, err := readBatchEpochsTx(ctx, tx, channelIDs)
	if err != nil {
		return err
	}
	epochs := make([]int64, len(channelIDs))
	for i, channelID := range channelIDs {
		epochs[i] = int64(revokedEpochs[channelID])
		byChannel[channelID] = Rotation{
			ChannelID:      channelID,
			ServerID:       serverByChannel[channelID],
			RevokedEpoch:   revokedEpochs[channelID],
			SuccessorEpoch: revokedEpochs[channelID] + 1,
			Reason:         reason,
		}
	}
	if err := insertBatchKeyRevocationsTx(ctx, tx, channelIDs, epochs, reason, actorID, byChannel); err != nil {
		return err
	}
	return purgeBatchUsersTx(ctx, tx, complete)
}

func readBatchEpochsTx(ctx context.Context, tx *sql.Tx, channelIDs []string) (map[string]int, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT c.id::text, GREATEST(
			COALESCE((SELECT MAX(k.key_version) FROM channel_keys k WHERE k.channel_id = c.id), 1),
			COALESCE((SELECT MAX(r.successor_epoch) FROM key_revocations r WHERE r.channel_id = c.id), 1)
		)
		FROM unnest($1::uuid[]) AS c(id)`, pq.Array(channelIDs))
	if err != nil {
		return nil, fmt.Errorf("read current key epoch: %w", err)
	}
	epochs := make(map[string]int, len(channelIDs))
	for rows.Next() {
		var channelID string
		var epoch int
		if err := rows.Scan(&channelID, &epoch); err != nil {
			return nil, fmt.Errorf("scan current key epoch: %w", errors.Join(err, rows.Close()))
		}
		epochs[channelID] = epoch
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("read current key epoch: %w", err)
	}
	return epochs, nil
}

// insertBatchKeyRevocationsTx writes one ledger row per channel. A row that
// already exists for a (channel, revoked epoch) keeps its successor and reason,
// exactly as insertKeyRevocationTx reports it.
func insertBatchKeyRevocationsTx(
	ctx context.Context,
	tx *sql.Tx,
	channelIDs []string,
	epochs []int64,
	reason, actorID string,
	byChannel map[string]Rotation,
) error {
	revokedBy := sql.NullString{String: actorID, Valid: actorID != ""}
	rows, err := tx.QueryContext(ctx, `
		INSERT INTO key_revocations (
			channel_id, revoked_epoch, successor_epoch, reason, revoked_by, rotation_distributor_claimed
		)
		SELECT b.channel_id, b.revoked_epoch, b.revoked_epoch + 1, $3, $4::uuid, FALSE
		FROM unnest($1::uuid[], $2::int[]) AS b(channel_id, revoked_epoch)
		ORDER BY b.channel_id
		ON CONFLICT (channel_id, revoked_epoch) DO NOTHING
		RETURNING channel_id::text`,
		pq.Array(channelIDs), pq.Array(epochs), reason, revokedBy)
	if err != nil {
		return fmt.Errorf("insert key revocation: %w", err)
	}
	inserted := make(map[string]struct{}, len(channelIDs))
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return fmt.Errorf("scan key revocation insert: %w", errors.Join(err, rows.Close()))
		}
		inserted[channelID] = struct{}{}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("check key revocation insert: %w", err)
	}
	if len(inserted) == len(channelIDs) {
		return nil
	}
	return readExistingBatchKeyRevocationsTx(ctx, tx, channelIDs, epochs, inserted, byChannel)
}

func readExistingBatchKeyRevocationsTx(
	ctx context.Context,
	tx *sql.Tx,
	channelIDs []string,
	epochs []int64,
	inserted map[string]struct{},
	byChannel map[string]Rotation,
) error {
	existingIDs := make([]string, 0, len(channelIDs)-len(inserted))
	existingEpochs := make([]int64, 0, len(channelIDs)-len(inserted))
	for i, channelID := range channelIDs {
		if _, ok := inserted[channelID]; !ok {
			existingIDs = append(existingIDs, channelID)
			existingEpochs = append(existingEpochs, epochs[i])
		}
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT r.channel_id::text, r.successor_epoch, r.reason
		FROM key_revocations r
		JOIN unnest($1::uuid[], $2::int[]) AS b(channel_id, revoked_epoch)
		  ON r.channel_id = b.channel_id AND r.revoked_epoch = b.revoked_epoch`,
		pq.Array(existingIDs), pq.Array(existingEpochs))
	if err != nil {
		return fmt.Errorf("read existing key revocation: %w", err)
	}
	found := 0
	for rows.Next() {
		var channelID, existingReason string
		var successorEpoch int
		if err := rows.Scan(&channelID, &successorEpoch, &existingReason); err != nil {
			return fmt.Errorf("scan existing key revocation: %w", errors.Join(err, rows.Close()))
		}
		rotation := byChannel[channelID]
		rotation.SuccessorEpoch = successorEpoch
		rotation.Reason = existingReason
		byChannel[channelID] = rotation
		found++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("read existing key revocation: %w", err)
	}
	if found != len(existingIDs) {
		return fmt.Errorf("read existing key revocation: %w", sql.ErrNoRows)
	}
	return nil
}

func purgeBatchUsersTx(ctx context.Context, tx *sql.Tx, revocations []BatchRevocation) error {
	channelIDs := make([]string, 0, len(revocations))
	userIDs := make([]string, 0, len(revocations))
	for _, revocation := range revocations {
		for _, userID := range revocation.PurgeUserIDs {
			channelIDs = append(channelIDs, revocation.ChannelID)
			userIDs = append(userIDs, userID)
		}
	}
	if len(channelIDs) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM channel_keys k
		USING unnest($1::uuid[], $2::uuid[]) AS d(channel_id, user_id)
		WHERE k.channel_id = d.channel_id AND k.user_id = d.user_id`,
		pq.Array(channelIDs), pq.Array(userIDs)); err != nil {
		return fmt.Errorf("purge denied users channel keys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM pending_key_requests p
		USING unnest($1::uuid[], $2::uuid[]) AS d(channel_id, user_id)
		WHERE p.channel_id = d.channel_id AND p.user_id = d.user_id`,
		pq.Array(channelIDs), pq.Array(userIDs)); err != nil {
		return fmt.Errorf("purge denied users pending key requests: %w", err)
	}
	return nil
}
