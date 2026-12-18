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
	serverID string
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
	return batchFenceFixture{serverID: serverID, departed: departed, order: append(nonChats, chats...)}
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
			ctx, tx, canDistribute, fixture.serverID, revocations, "permission_revocation", actor)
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
	_, serverID, channelID := krSeedServerChannel(t, db)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, nil, serverID, []keyrotation.BatchRevocation{
		{ChannelID: channelID}, {ChannelID: uuid.NewString()},
	}, "permission_revocation", "")
	require.ErrorIs(t, err, sql.ErrNoRows)
}

// TestBatchFenceRefusesAChannelOfAnotherServer: a batch that names a channel of
// a server other than the one it fences for is refused with
// ErrChannelServerMismatch before any write. The fenced server's channel is
// incomplete and distributable, so a check that ran after the per-channel path
// would already have rotated it.
func TestBatchFenceRefusesAChannelOfAnotherServer(t *testing.T) {
	db := krSetupDB(t)
	owner, serverID, ownChannel := krSeedKeyedChannel(t, db)
	_, err := db.Exec(`INSERT INTO channel_initial_key_distributions (channel_id, creator_id) VALUES ($1, $2)`, ownChannel, owner)
	require.NoError(t, err)
	otherOwner := krInsertUser(t, db, "bfo")
	otherServer := uuid.NewString()
	_, err = db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'KR Other Server', $2)`, otherServer, otherOwner)
	require.NoError(t, err)
	otherChannel := uuid.NewString()
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'bf-other', 'text')`, otherChannel, otherServer)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
		otherChannel, otherOwner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, otherChannel, otherOwner)
	require.NoError(t, err)

	canDistribute := rbac.NewResolver(db, nil, logger.New("test")).CanDistributeChannelKeyTx
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	before := krSnapshot(t, tx)
	result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, canDistribute, serverID,
		[]keyrotation.BatchRevocation{
			{ChannelID: ownChannel, PurgeUserIDs: []string{owner}},
			{ChannelID: otherChannel, PurgeUserIDs: []string{otherOwner}},
		}, "permission_revocation", owner)
	require.ErrorIs(t, err, keyrotation.ErrChannelServerMismatch)
	assert.Empty(t, result.Rotations)

	var ledgerRows, keys, pending int
	require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM key_revocations WHERE channel_id IN ($1, $2)`,
		ownChannel, otherChannel).Scan(&ledgerRows))
	assert.Zero(t, ledgerRows, "no ledger row, so no epoch advanced, on either server")
	require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1`, otherChannel).Scan(&keys))
	assert.Equal(t, 1, keys, "the other server's wrapped key is not purged")
	require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1`, otherChannel).Scan(&pending))
	assert.Equal(t, 1, pending, "the other server's pending request is not purged")
	assert.Equal(t, before, krSnapshot(t, tx), "the refused batch writes nothing")
}

// TestBatchFenceAcceptsANonCanonicalSpellingOfItsServer: the server ID is
// compared in canonical form, so an uppercase spelling of the channel's own
// server fences normally.
func TestBatchFenceAcceptsANonCanonicalSpellingOfItsServer(t *testing.T) {
	db := krSetupDB(t)
	_, serverID, channelID := krSeedKeyedChannel(t, db)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, nil, strings.ToUpper(serverID),
		[]keyrotation.BatchRevocation{{ChannelID: channelID}}, "permission_revocation", "")
	require.NoError(t, err)
	require.Len(t, result.Rotations, 1)
	assert.Equal(t, serverID, result.Rotations[0].ServerID)
}

// TestBatchFenceRefusesAMalformedServerID: a server ID that is not a UUID is
// refused before any statement (the tx is nil, so any statement would panic).
func TestBatchFenceRefusesAMalformedServerID(t *testing.T) {
	for name, serverID := range map[string]string{"empty": "", "not a uuid": "not-a-uuid"} {
		t.Run(name, func(t *testing.T) {
			result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(context.Background(), nil, nil, serverID,
				[]keyrotation.BatchRevocation{{ChannelID: uuid.NewString()}}, "permission_revocation", "")
			require.ErrorContains(t, err, "batch key revocation server ID")
			assert.Empty(t, result.Rotations)
		})
	}
}

// TestBatchFenceEmptyIsNoop writes nothing and issues no statement.
func TestBatchFenceEmptyIsNoop(t *testing.T) {
	result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(
		context.Background(), nil, nil, uuid.NewString(), nil, "permission_revocation", "")
	require.NoError(t, err)
	assert.Empty(t, result.Rotations)
}

// krCreateTriggerFunction creates a trigger function inside tx; it rolls back
// with the transaction.
func krCreateTriggerFunction(t *testing.T, tx *sql.Tx, name, body string) {
	t.Helper()
	_, err := tx.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN %s END $$`, name, body))
	require.NoError(t, err)
}

// krFailStatementsOn makes every event statement on table fail inside tx only.
func krFailStatementsOn(t *testing.T, tx *sql.Tx, table, event string) {
	t.Helper()
	krCreateTriggerFunction(t, tx, "kr_fail_statement", `RAISE EXCEPTION 'forced failure';`)
	_, err := tx.Exec(fmt.Sprintf(`CREATE TRIGGER kr_fail_statement BEFORE %s ON %s
		FOR EACH STATEMENT EXECUTE FUNCTION kr_fail_statement()`, event, table))
	require.NoError(t, err)
}

func krRenameTable(table string) func(*testing.T, *sql.Tx) {
	return func(t *testing.T, tx *sql.Tx) {
		_, err := tx.Exec(fmt.Sprintf(`ALTER TABLE %s RENAME TO kr_gone`, table))
		require.NoError(t, err)
	}
}

func krFailOn(table, event string) func(*testing.T, *sql.Tx) {
	return func(t *testing.T, tx *sql.Tx) { krFailStatementsOn(t, tx, table, event) }
}

// krSeedKeyedChannel is a complete channel whose owner holds a wrap at epoch 1.
func krSeedKeyedChannel(t *testing.T, db *sql.DB) (ownerID, serverID, channelID string) {
	t.Helper()
	ownerID, serverID, channelID = krSeedServerChannel(t, db)
	_, err := db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version)
		VALUES ($1, $2, 'wrapped', 1)`, channelID, ownerID)
	require.NoError(t, err)
	return ownerID, serverID, channelID
}

// TestBatchFenceReportsEachStatementFailure: each statement of the batch fence
// names its failure, and the caller gets the error and no rotations.
func TestBatchFenceReportsEachStatementFailure(t *testing.T) {
	db := krSetupDB(t)
	owner, serverID, channelID := krSeedKeyedChannel(t, db)
	revocations := []keyrotation.BatchRevocation{{ChannelID: channelID, PurgeUserIDs: []string{owner}}}
	cases := []struct {
		name    string
		prepare func(*testing.T, *sql.Tx)
		want    string
	}{
		{"initial distribution lock", krRenameTable("channel_initial_key_distributions"), "read initial key distribution"},
		{"epoch read", krRenameTable("key_revocations"), "read current key epoch"},
		{"ledger insert", krFailOn("key_revocations", "INSERT"), "insert key revocation"},
		{"wrapped key purge", krFailOn("channel_keys", "DELETE"), "purge denied users channel keys"},
		{"pending request purge", krFailOn("pending_key_requests", "DELETE"), "purge denied users pending key requests"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			tx, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			tc.prepare(t, tx)
			result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(
				ctx, tx, nil, serverID, revocations, "permission_revocation", owner)
			require.ErrorContains(t, err, tc.want)
			assert.Empty(t, result.Rotations)
		})
	}
}

// TestBatchFenceReportsChannelLockFailure: a channel lock that cannot run
// returns its error before any other statement.
func TestBatchFenceReportsChannelLockFailure(t *testing.T) {
	db := krSetupDB(t)
	_, serverID, channelID := krSeedKeyedChannel(t, db)
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(
		ctx, tx, nil, serverID, []keyrotation.BatchRevocation{{ChannelID: channelID}}, "permission_revocation", "")
	require.ErrorContains(t, err, "lock channels for key revocation")
}

// TestBatchFenceIncompleteChannelErrorStopsTheBatch: an incomplete channel
// takes the per-channel path, and its error (a missing creator checker) stops
// the batch before the complete channel gets a ledger row.
func TestBatchFenceIncompleteChannelErrorStopsTheBatch(t *testing.T) {
	db := krSetupDB(t)
	owner, serverID, voiceID := krSeedServerChannel(t, db)
	_, err := db.Exec(`INSERT INTO channel_initial_key_distributions (channel_id, creator_id) VALUES ($1, $2)`, voiceID, owner)
	require.NoError(t, err)
	textID := uuid.NewString()
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'bf-text', 'text')`, textID, serverID)
	require.NoError(t, err)

	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SAVEPOINT before_fence`)
	require.NoError(t, err)
	_, err = keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, nil, serverID, []keyrotation.BatchRevocation{
		{ChannelID: voiceID}, {ChannelID: textID},
	}, "permission_revocation", owner)
	require.Error(t, err)
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT before_fence`)
	require.NoError(t, err)
	var ledgerRows int
	require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, textID).Scan(&ledgerRows))
	assert.Zero(t, ledgerRows, "the complete channel is not recorded after an incomplete channel fails")
}

// TestBatchFenceAllIncompleteUsesOnlyThePerChannelPath: a batch whose every
// channel is incomplete rotates each through the per-channel path and runs no
// set-based statement.
func TestBatchFenceAllIncompleteUsesOnlyThePerChannelPath(t *testing.T) {
	db := krSetupDB(t)
	owner, serverID, channelID := krSeedKeyedChannel(t, db)
	_, err := db.Exec(`INSERT INTO channel_initial_key_distributions (channel_id, creator_id) VALUES ($1, $2)`, channelID, owner)
	require.NoError(t, err)
	canDistribute := rbac.NewResolver(db, nil, logger.New("test")).CanDistributeChannelKeyTx
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, canDistribute, serverID,
		[]keyrotation.BatchRevocation{{ChannelID: channelID}}, "permission_revocation", owner)
	require.NoError(t, err)
	require.Len(t, result.Rotations, 1)
	assert.Equal(t, channelID, result.Rotations[0].ChannelID)
	assert.Equal(t, 2, result.Rotations[0].SuccessorEpoch)
	var markerEpoch int
	require.NoError(t, tx.QueryRow(`SELECT key_version FROM channel_initial_key_distributions WHERE channel_id = $1`,
		channelID).Scan(&markerEpoch))
	assert.Equal(t, 2, markerEpoch, "the per-channel path advanced the incomplete channel's marker")
}

// TestBatchFenceKeepsAnExistingLedgerRow: when the ledger already holds a row
// for the epoch being revoked, the batch keeps it and reports its successor
// and reason, exactly as the per-channel path does.
func TestBatchFenceKeepsAnExistingLedgerRow(t *testing.T) {
	db := krSetupDB(t)
	owner, serverID, channelID := krSeedKeyedChannel(t, db)
	// A legacy row whose successor does not pass its revoked epoch: the next
	// revocation computes the same revoked epoch and conflicts with it.
	_, err := db.Exec(`INSERT INTO key_revocations (channel_id, revoked_epoch, successor_epoch, reason)
		VALUES ($1, 1, 1, 'earlier_reason')`, channelID)
	require.NoError(t, err)
	ctx := context.Background()

	perChannel := func() keyrotation.Rotation {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		rotation, err := keyrotation.RecordKeyRevocationAndPurgeUsersTx(
			ctx, tx, nil, channelID, "permission_revocation", owner, nil)
		require.NoError(t, err)
		return *rotation
	}()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, nil, serverID,
		[]keyrotation.BatchRevocation{{ChannelID: channelID}}, "permission_revocation", owner)
	require.NoError(t, err)
	require.Len(t, result.Rotations, 1)
	assert.Equal(t, krRotationSummary([]keyrotation.Rotation{perChannel}), krRotationSummary(result.Rotations))
	assert.Equal(t, 1, result.Rotations[0].SuccessorEpoch)
	assert.Equal(t, "earlier_reason", result.Rotations[0].Reason)
}

// TestBatchFenceRefusesASuppressedLedgerInsert: an insert that writes no row
// and leaves no existing row to report is an error, not a silent rotation.
func TestBatchFenceRefusesASuppressedLedgerInsert(t *testing.T) {
	db := krSetupDB(t)
	_, serverID, channelID := krSeedKeyedChannel(t, db)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	krCreateTriggerFunction(t, tx, "kr_skip_row", `RETURN NULL;`)
	_, err = tx.Exec(`CREATE TRIGGER kr_skip_row BEFORE INSERT ON key_revocations
		FOR EACH ROW EXECUTE FUNCTION kr_skip_row()`)
	require.NoError(t, err)
	_, err = keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, nil, serverID,
		[]keyrotation.BatchRevocation{{ChannelID: channelID}}, "permission_revocation", "")
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.ErrorContains(t, err, "read existing key revocation")
}

// TestBatchFenceWithoutPurgeUsersOnlyAdvancesEpochs: a batch that names no
// user records the epoch, purges no key and, with no actor, writes
// revoked_by NULL.
func TestBatchFenceWithoutPurgeUsersOnlyAdvancesEpochs(t *testing.T) {
	db := krSetupDB(t)
	_, serverID, channelID := krSeedKeyedChannel(t, db)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	result, err := keyrotation.RecordKeyRevocationsAndPurgeUsersBatchTx(ctx, tx, nil, serverID,
		[]keyrotation.BatchRevocation{{ChannelID: channelID}}, "permission_revocation", "")
	require.NoError(t, err)
	require.Len(t, result.Rotations, 1)
	assert.Equal(t, 1, result.Rotations[0].RevokedEpoch)
	assert.Equal(t, 2, result.Rotations[0].SuccessorEpoch)
	assert.Empty(t, result.Skipped)
	var keys int
	require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1`, channelID).Scan(&keys))
	assert.Equal(t, 1, keys, "no user named, no key purged")
	var revokedBy sql.NullString
	require.NoError(t, tx.QueryRow(`SELECT revoked_by::text FROM key_revocations WHERE channel_id = $1`, channelID).Scan(&revokedBy))
	assert.False(t, revokedBy.Valid, "an empty actor writes revoked_by NULL")
}
