package voice

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Refresh-only lifecycle authority (room placement) is a sibling write path of
// the Server Voice sink and is bound by the same boot rule.

func TestRefreshOnlyFrameWithoutOriginIsRefused(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	room := uuid.NewString()
	user := uuid.NewString()
	heartbeat, err := json.Marshal(map[string]any{"channelId": room, "userIds": []string{user}, "timestamp": now})
	require.NoError(t, err)
	_, ok := parseRefreshOnlyLifecycleFrame(natsSubjectVoiceHeartbeat, heartbeat)
	require.False(t, ok, "a refresh-only heartbeat with no nodeBootId was accepted")
	joined, err := json.Marshal(map[string]any{"channelId": room, "userId": user, "timestamp": now})
	require.NoError(t, err)
	_, ok = parseRefreshOnlyLifecycleFrame(natsSubjectVoiceJoined, joined)
	require.False(t, ok, "a refresh-only join with no nodeBootId was accepted")

	boot := uuid.New()
	stamped, err := json.Marshal(map[string]any{
		"channelId": room, "userIds": []string{user}, "timestamp": now, "nodeBootId": boot.String(),
	})
	require.NoError(t, err)
	frame, ok := parseRefreshOnlyLifecycleFrame(natsSubjectVoiceHeartbeat, stamped)
	require.True(t, ok)
	require.Equal(t, boot, frame.bootID)
}

func TestRefreshOnlyHeartbeatLeavesForeignBootRow(t *testing.T) {
	subscriber, db, _, target, userID := refreshOnlyTestSubscriber(t)
	bootX, bootY := uuid.New(), uuid.New()
	oldTime := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	_, err := db.Exec(`
		INSERT INTO voice_participants (channel_id, user_id, lifecycle_event_at, media_boot_id)
		VALUES ($1, $2, $3, $4)
	`, target, userID, oldTime, bootY)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Microsecond)

	require.NoError(t, subscriber.refreshOnlyHeartbeat(
		withLifecycleOrigin(context.Background(), bootX), target, []uuid.UUID{userID}, now,
	))
	var eventAt time.Time
	require.NoError(t, db.QueryRow(`SELECT lifecycle_event_at FROM voice_participants WHERE channel_id = $1 AND user_id = $2`, target, userID).Scan(&eventAt))
	require.Equal(t, oldTime, eventAt, "boot X refreshed boot Y's row")

	require.NoError(t, subscriber.refreshOnlyHeartbeat(context.Background(), target, []uuid.UUID{userID}, now))
	require.NoError(t, db.QueryRow(`SELECT lifecycle_event_at FROM voice_participants WHERE channel_id = $1 AND user_id = $2`, target, userID).Scan(&eventAt))
	require.Equal(t, oldTime, eventAt, "a refresh with no origin wrote a row")

	require.NoError(t, subscriber.refreshOnlyHeartbeat(
		withLifecycleOrigin(context.Background(), bootY), target, []uuid.UUID{userID}, now,
	))
	require.NoError(t, db.QueryRow(`SELECT lifecycle_event_at FROM voice_participants WHERE channel_id = $1 AND user_id = $2`, target, userID).Scan(&eventAt))
	require.Equal(t, now, eventAt, "the owning boot must still refresh its row")
}

func TestRefreshOnlyJoinedStampsOrigin(t *testing.T) {
	subscriber, db, _, target, userID := refreshOnlyTestSubscriber(t)
	admissionID := uuid.New()
	_, err := db.Exec(`
		INSERT INTO voice_pending_admissions (channel_id, user_id, admission_id, socket_id, expires_at)
		VALUES ($1, $2, $3, 'socket-boot', clock_timestamp() + INTERVAL '1 minute')
	`, target, userID, admissionID)
	require.NoError(t, err)
	require.NoError(t, subscriber.roomPlacement.MintJoinIntent(t.Context(), target.String(), userID.String()))
	boot := uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)

	require.NoError(t, subscriber.refreshOnlyJoined(
		withLifecycleOrigin(t.Context(), boot), target, userID, now,
		&voiceJoinedAdmission{admissionID: admissionID, socketID: "socket-boot"},
	))
	var stamp uuid.NullUUID
	require.NoError(t, db.QueryRow(`SELECT media_boot_id FROM voice_participants WHERE channel_id = $1 AND user_id = $2`, target, userID).Scan(&stamp))
	require.True(t, stamp.Valid, "a refresh-only join inserted an unstamped row")
	require.Equal(t, boot, stamp.UUID)
}

// A refresh may advance only rows that still belong to members with CONNECT.
// Cover a mixed batch and a pending permission change on the same room.
func TestRefreshOnlyHeartbeatWaitsForPermissionCommit(t *testing.T) {
	subscriber, db, _, channelID, ownerID := refreshOnlyTestSubscriber(t)
	memberID := testdb.CreateUser(t, db)
	nonmemberID := testdb.CreateUser(t, db)
	var serverID uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID))
	_, err := db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, memberID)
	require.NoError(t, err)
	roleID := uuid.New()
	_, err = db.Exec(`
		INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		VALUES ($1, $2, 'Voice member', 1, $3, FALSE, FALSE)`,
		roleID, serverID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, memberID, roleID)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(withLifecycleOrigin(t.Context(), TestMediaBootID), 10*time.Second)
	defer cancel()
	start := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	first, second := start.Add(time.Second), start.Add(2*time.Second)
	ids, err := parseSortedVoiceParticipantIDs([]string{ownerID.String(), memberID.String(), nonmemberID.String()}, maxServerVoiceParticipantIDs)
	require.NoError(t, err)
	for _, id := range ids {
		_, err := db.Exec(`
			INSERT INTO voice_participants (channel_id, user_id, lifecycle_event_at, media_boot_id)
			VALUES ($1, $2, $3, $4)`, channelID, id, start, TestMediaBootID)
		require.NoError(t, err)
	}
	checkTime := func(id uuid.UUID, want time.Time) {
		t.Helper()
		var got time.Time
		require.NoError(t, db.QueryRow(`
			SELECT lifecycle_event_at FROM voice_participants WHERE channel_id = $1 AND user_id = $2`,
			channelID, id).Scan(&got))
		require.Equal(t, want, got)
	}
	require.NoError(t, subscriber.refreshOnlyHeartbeat(ctx, channelID, ids, first))
	checkTime(memberID, first)
	checkTime(nonmemberID, start)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, tx, serverID.String()))
	var blocker int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blocker))
	_, err = tx.ExecContext(ctx, `
		INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, 0, $4)`, uuid.New(), channelID, memberID, int64(rbac.PermJoinVoice))
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- subscriber.refreshOnlyHeartbeat(ctx, channelID, ids, second) }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))
			  AND wait_event = 'advisory'
		)`, blocker).Scan(&waiting)
		return err == nil && waiting
	}, 4*time.Second, 10*time.Millisecond)
	key, err := rbac.ServerVoiceLifecycleAdvisoryKey(memberID)
	require.NoError(t, err)
	var locked bool
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock($1)`, key).Scan(&locked))
	require.True(t, locked, "the visibility writer must still be able to acquire the lifecycle lock")
	require.NoError(t, tx.Commit())
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("refresh-only heartbeat did not finish after the permission commit")
	}
	checkTime(ownerID, second)
	checkTime(memberID, first)
	checkTime(nonmemberID, start)
}

func TestRefreshOnlyJoinedAdmissionReplay(t *testing.T) {
	subscriber, db, _, channelID, userID := refreshOnlyTestSubscriber(t)
	ctx := withLifecycleOrigin(t.Context(), uuid.New())
	at := time.Now().UTC().Truncate(time.Microsecond)
	reserve := func(socket string) *voiceJoinedAdmission {
		t.Helper()
		admission := &voiceJoinedAdmission{admissionID: uuid.New(), socketID: socket}
		_, err := db.Exec(`
            INSERT INTO voice_pending_admissions (channel_id,user_id,admission_id,socket_id,expires_at)
            VALUES ($1,$2,$3,$4,clock_timestamp()+INTERVAL '1 minute')
        `, channelID, userID, admission.admissionID, socket)
		require.NoError(t, err)
		return admission
	}
	join := func(admission *voiceJoinedAdmission) error {
		return subscriber.refreshOnlyJoined(ctx, channelID, userID, at, admission)
	}
	first := reserve("initial")
	require.NoError(t, subscriber.roomPlacement.MintJoinIntent(ctx, channelID.String(), userID.String()))
	require.NoError(t, join(first))
	require.NoError(t, join(first), "duplicate delivery after the insert consumed its reservation")
	_, err := db.Exec(`
        UPDATE voice_participants SET disconnected_at = clock_timestamp(),
            disconnect_expires_at = clock_timestamp() + INTERVAL '1 minute'
        WHERE channel_id=$1 AND user_id=$2
    `, channelID, userID)
	require.NoError(t, err)
	at = at.Add(time.Second)
	second := reserve("replacement")
	require.NoError(t, join(second))
	require.NoError(t, join(second), "duplicate delivery after a soft reconnect")
	require.ErrorIs(t, join(first), errVoicePendingAdmissionMismatch)
	require.ErrorIs(t, join(&voiceJoinedAdmission{admissionID: second.admissionID, socketID: first.socketID}), errVoicePendingAdmissionMismatch)
	require.ErrorIs(t, join(&voiceJoinedAdmission{admissionID: first.admissionID, socketID: second.socketID}), errVoicePendingAdmissionMismatch)
	var stored uuid.UUID
	var socket string
	var connected, consumed bool
	require.NoError(t, db.QueryRow(`
        SELECT admission_id, admission_socket_id, disconnected_at IS NULL,
            NOT EXISTS (SELECT 1 FROM voice_pending_admissions WHERE channel_id=$1 AND user_id=$2)
        FROM voice_participants WHERE channel_id=$1 AND user_id=$2
    `, channelID, userID).Scan(&stored, &socket, &connected, &consumed))
	require.Equal(t, second.admissionID, stored)
	require.Equal(t, second.socketID, socket)
	require.True(t, connected)
	require.True(t, consumed)
}
