package keyrotation_test

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// batchFenceFixture is a server with one departed non-member and a mixed
// channel set: complete text channels at epochs 1 and 3, a voice channel whose
// initial distribution is incomplete but whose creator can still distribute
// (it rotates and advances the marker), a voice channel whose creator departed
// (it and its chat are deleted, so the chat is skipped), and a complete chat
// of the first voice channel.
type batchFenceFixture struct {
	departed string
	order    []string // D16 order: non-chats, then chats, each by id
}

func krInsertUser(t *testing.T, db *sql.DB, prefix string) string {
	t.Helper()
	id := uuid.NewString()
	name := prefix + id[:8]
	_, err := db.Exec(`INSERT INTO users (id, email, username, password_hash, age_verified, email_verified)
		VALUES ($1, $2, $3, $4, true, true)`, id, name+"@test.concord.chat", name, krTestPasswordHash)
	require.NoError(t, err)
	return id
}

func seedBatchFenceFixture(t *testing.T, db *sql.DB) batchFenceFixture {
	t.Helper()
	owner, serverID, voiceID := krSeedServerChannel(t, db)
	member := krInsertUser(t, db, "bfm")
	departed := krInsertUser(t, db, "bfd")
	_, err := db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, serverID, member)
	require.NoError(t, err)

	insertChannel := func(kind, linked string) string {
		id := uuid.NewString()
		_, err := db.Exec(`INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id)
			VALUES ($1, $2, $3, $4, NULLIF($5, '')::uuid)`, id, serverID, "bf-"+id[:8], kind, linked)
		require.NoError(t, err)
		return id
	}
	key := func(channelID, userID string) {
		_, err := db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version)
			VALUES ($1, $2, 'wrapped', 1) ON CONFLICT DO NOTHING`, channelID, userID)
		require.NoError(t, err)
	}
	pending := func(channelID, userID string) {
		_, err := db.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, channelID, userID)
		require.NoError(t, err)
	}
	marker := func(channelID, creatorID string) {
		_, err := db.Exec(`INSERT INTO channel_initial_key_distributions (channel_id, creator_id, key_version)
			VALUES ($1, $2, 1)`, channelID, creatorID)
		require.NoError(t, err)
	}

	textA := insertChannel("text", "")
	for _, user := range []string{owner, member, departed} {
		key(textA, user)
	}
	pending(textA, departed)

	textB := insertChannel("text", "")
	key(textB, departed)
	krSeedEpoch(t, db, textB, owner, 3)

	// voiceID: incomplete, its creator (the owner) can still distribute.
	key(voiceID, departed)
	marker(voiceID, owner)
	chat := insertChannel("text", voiceID)
	key(chat, departed)
	key(chat, member)
	pending(chat, departed)

	// A voice channel whose creator departed: it and its chat are deleted.
	orphanVoice := insertChannel("voice", "")
	marker(orphanVoice, departed)
	orphanChat := insertChannel("text", orphanVoice)
	key(orphanChat, departed)

	chats := []string{chat, orphanChat}
	nonChats := make([]string, 0, 4+len(chats))
	nonChats = append(nonChats, textA, textB, voiceID, orphanVoice)
	sort.Strings(nonChats)
	sort.Strings(chats)
	return batchFenceFixture{departed: departed, order: append(nonChats, chats...)}
}

// krSnapshot renders the durable state a fence writes, so two runs can be
// compared without timestamps.
func krSnapshot(t *testing.T, tx *sql.Tx) string {
	t.Helper()
	queries := []string{
		`SELECT channel_id::text || ':' || revoked_epoch || '->' || successor_epoch || ':' || reason || ':' ||
			COALESCE(revoked_by::text, 'null') || ':' || rotation_distributor_claimed
		 FROM key_revocations ORDER BY 1`,
		`SELECT channel_id::text || ':' || user_id::text || ':' || key_version FROM channel_keys ORDER BY 1`,
		`SELECT channel_id::text || ':' || user_id::text FROM pending_key_requests ORDER BY 1`,
		`SELECT id::text FROM channels ORDER BY 1`,
		`SELECT channel_id::text || ':' || key_version FROM channel_initial_key_distributions ORDER BY 1`,
	}
	var out strings.Builder
	for _, query := range queries {
		rows, err := tx.Query(query)
		require.NoError(t, err)
		for rows.Next() {
			var line string
			require.NoError(t, rows.Scan(&line))
			out.WriteString(line + "\n")
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
		out.WriteString("--\n")
	}
	return out.String()
}

func krRotationSummary(rotations []keyrotation.Rotation) []string {
	summary := make([]string, 0, len(rotations))
	for _, rotation := range rotations {
		deleted := append([]string(nil), rotation.DeletedChannelIDs...)
		sort.Strings(deleted)
		summary = append(summary, fmt.Sprintf("%s|%s|%d->%d|%s|%s|%v",
			rotation.ChannelID, rotation.ServerID, rotation.RevokedEpoch, rotation.SuccessorEpoch,
			rotation.Reason, rotation.RemovedUserID, deleted))
	}
	return summary
}

// TestBatchFenceMatchesPerChannelPath runs the per-channel fence walk and the
// batch fence on the same mixed channel set, each in its own rolled-back
// transaction, and requires the same ledger rows, epochs, purges, deleted
// channels, markers and returned rotations.
func TestBatchFenceMatchesPerChannelPath(t *testing.T) {
	db := krSetupDB(t)
	fixture := seedBatchFenceFixture(t, db)
	canDistribute := rbac.NewResolver(db, nil, logger.New("test")).CanDistributeChannelKeyTx
	ctx := context.Background()
	actor := fixture.departed

	perChannel := func() (string, []string, map[string]bool) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		deleted := make(map[string]bool)
		skipped := make(map[string]bool)
		var rotations []keyrotation.Rotation
		for _, channelID := range fixture.order {
			if deleted[channelID] {
				skipped[channelID] = true
				continue
			}
			rotation, err := keyrotation.RecordKeyRevocationAndPurgeUsersTx(
				ctx, tx, canDistribute, channelID, "permission_revocation", actor, []string{fixture.departed})
			require.NoError(t, err)
			rotations = append(rotations, *rotation)
			for _, id := range rotation.DeletedChannelIDs {
				deleted[id] = true
			}
		}
		return krSnapshot(t, tx), krRotationSummary(rotations), skipped
	}
	batch := func() (string, []string, map[string]bool) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		revocations := make([]keyrotation.BatchRevocation, len(fixture.order))
		for i, channelID := range fixture.order {
			revocations[i] = keyrotation.BatchRevocation{ChannelID: channelID, PurgeUserIDs: []string{fixture.departed}}
		}
		result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(
			ctx, tx, canDistribute, revocations, "permission_revocation", actor)
		require.NoError(t, err)
		skipped := make(map[string]bool, len(result.Skipped))
		for id := range result.Skipped {
			skipped[id] = true
		}
		return krSnapshot(t, tx), krRotationSummary(result.Rotations), skipped
	}

	wantState, wantRotations, wantSkipped := perChannel()
	gotState, gotRotations, gotSkipped := batch()
	assert.Equal(t, wantState, gotState, "the batch fence writes the same durable state")
	assert.Equal(t, wantRotations, gotRotations, "the batch fence returns the same rotations in the same order")
	assert.Equal(t, wantSkipped, gotSkipped, "the batch fence skips the same deleted channels")
	assert.Len(t, wantSkipped, 1, "the fixture exercises a chat deleted with its voice channel")
	assert.Contains(t, wantState, ":3->4:permission_revocation:", "the fixture exercises a channel past epoch 1")
}

// TestBatchFenceRefusesMissingChannel keeps the per-channel contract: a channel
// that does not exist is an error and nothing is written.
func TestBatchFenceRefusesMissingChannel(t *testing.T) {
	db := krSetupDB(t)
	_, _, channelID := krSeedServerChannel(t, db)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, nil, []keyrotation.BatchRevocation{
		{ChannelID: channelID}, {ChannelID: uuid.NewString()},
	}, "permission_revocation", "")
	require.ErrorIs(t, err, sql.ErrNoRows)
}

// TestBatchFenceEmptyIsNoop writes nothing and issues no statement.
func TestBatchFenceEmptyIsNoop(t *testing.T) {
	result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(context.Background(), nil, nil, nil, "permission_revocation", "")
	require.NoError(t, err)
	assert.Empty(t, result.Rotations)
}
