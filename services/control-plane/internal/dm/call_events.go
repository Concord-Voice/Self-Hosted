// Package dm — call event row persistence for DM voice calls (#1209).
//
// Per spec §6.4 (post-pivot 2026-05-28): call events persist in
// dm_messages with type='call_event' and a plaintext JSONB payload.
// E2EE on dm_messages.content is client-side; call event payload is
// entirely server-known metadata (caller/callees/timestamps/status),
// so it stores plaintext — defense-in-depth at the DB layer is
// delegated to Postgres data-at-rest encryption.
//
// All call_event_payload INSERTs MUST go through insertCallEvent or
// insertCompletedCallEvent — no raw INSERTs against the column from other
// call sites. This is enforced by convention (Go has no compile-time
// invariant for it).
package dm

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmvisibility"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/reservationquota"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// CallEventStatus classifies a DM voice call. The terminal values are persisted
// in call_event_payload.status; CallEventStarted and CallEventAnswered are live
// states that exist only on the wire (#98). Values are matched 1:1 with the
// renderer's CallEventMessage rendering branch.
type CallEventStatus string

// Call event status constants. The first group classifies how a DM voice
// call ended; the live states below it describe a call in progress.
// Renderer's CallEventMessage component branches on these to choose the
// display string ("Voice call — 5:23" for completed, "Missed voice call"
// for missed, etc.).
const (
	CallEventCompleted CallEventStatus = "completed"
	CallEventMissed    CallEventStatus = "missed"
	CallEventDeclined  CallEventStatus = "declined"
	CallEventCanceled  CallEventStatus = "canceled"
	CallEventFailed    CallEventStatus = "failed"

	// Live states. Never persist these: released clients accept only the
	// terminal values above in a stored row.
	CallEventStarted  CallEventStatus = "started"
	CallEventAnswered CallEventStatus = "answered"

	// dmCallEventType is the WebSocket frame that carries a call's live state
	// or its stored terminal row.
	dmCallEventType = "dm_call_event"

	// dmMessagesCallEventType is the dm_messages.type discriminator value
	// for call-event rows. Matches the partial index in migration 000065
	// (idx_dm_messages_conversation_type_callevent WHERE type='call_event').
	dmMessagesCallEventType = "call_event"
)

// CallEventPayload is the cleartext shape stored as plaintext JSONB in
// dm_messages.call_event_payload. RingID identifies the accepted ring for a
// ring-originated call and is uuid.Nil for a direct call; consumers should read
// Status to discriminate rather than relying on RingID presence.
type CallEventPayload struct {
	RingID             uuid.UUID       `json:"ring_id"`
	CallerUserID       uuid.UUID       `json:"caller_user_id"`
	ParticipantUserIDs []uuid.UUID     `json:"participant_user_ids"`
	StartedAt          time.Time       `json:"started_at"`
	AnsweredAt         time.Time       `json:"answered_at,omitzero"`
	EndedAt            time.Time       `json:"ended_at,omitzero"`
	Status             CallEventStatus `json:"status"`
	DurationSeconds    int             `json:"duration_seconds"`
}

// CallEventRow is one timeline entry for a DM voice call. MessageID is the call
// ID, so the live states and the stored terminal row share one identity.
type CallEventRow struct {
	MessageID uuid.UUID        `json:"message_id"`
	CreatedAt time.Time        `json:"created_at"`
	Payload   CallEventPayload `json:"call_event_payload"`
	// ExpiresAt is the stored row's expiry, nil for a live state. The frame carries
	// it; the snapshot holds live states only.
	ExpiresAt *time.Time `json:"-"`
	// Respawned lists the participants whose hidden conversation this row
	// revealed. The caller publishes them.
	Respawned []uuid.UUID `json:"-"`
}

// Message builds the dm_call_event frame for a conversation's participants.
func (r *CallEventRow) Message(convID uuid.UUID) websocket.OutgoingMessage {
	expiresAt := r.ExpiresAt
	if expiresAt != nil {
		utc := expiresAt.UTC()
		expiresAt = &utc
	}
	return websocket.OutgoingMessage{
		Type: dmCallEventType,
		Data: map[string]any{
			"conversation_id":    convID.String(),
			"message_id":         r.MessageID.String(),
			"created_at":         r.CreatedAt.UTC(),
			"call_event_payload": r.Payload,
			"expires_at":         expiresAt,
		},
	}
}

// liveCallEvent builds the wire-only entry for a ring that is pending (zero
// answeredAt) or answered. It names only the caller: listing who was rung would
// reveal which group members appear online.
func liveCallEvent(callID, callerID uuid.UUID, startedAt, answeredAt time.Time) *CallEventRow {
	status := CallEventStarted
	if !answeredAt.IsZero() {
		status = CallEventAnswered
	}
	return &CallEventRow{
		MessageID: callID,
		CreatedAt: startedAt.UTC(),
		Payload: CallEventPayload{
			RingID:             callID,
			CallerUserID:       callerID,
			ParticipantUserIDs: []uuid.UUID{callerID},
			StartedAt:          startedAt.UTC(),
			AnsweredAt:         answeredAt.UTC(),
			Status:             status,
		},
	}
}

// CompletedCallSummary is the authoritative media-room snapshot emitted with
// voice.room_empty. Unlike dm_voice_participants (live presence), it retains
// every participant after they leave and is tied to one exact room lifecycle.
type CompletedCallSummary struct {
	CallID             uuid.UUID
	RingID             uuid.UUID
	CallerUserID       uuid.UUID
	ParticipantUserIDs []uuid.UUID
	StartedAt          time.Time
	EndedAt            time.Time
	proof              callParticipation
}

// Only the lease verifier creates this proof. The message ID of a terminal
// summary is its call ID. Never carry participation across calls or rooms.
type callParticipation struct {
	conversationID, callID uuid.UUID
	users                  map[uuid.UUID]bool
}

// Call-event history is best effort after the voice transition. Keep a
// capacity refusal distinct from a database fault for operators; the caller
// still completes the call lifecycle without retrying a permanently full quota.
func (h *Handler) logCallEventFailure(message string, err error, attrs ...any) {
	attrs = append(attrs, "error", err)
	if reservationquota.IsExhausted(err) {
		h.log.Warn("DM call history omitted at message storage capacity", append(attrs, "failure_class", "capacity")...)
		return
	}
	h.log.Error(message, attrs...)
}

// insertCallEvent persists a call-event row to dm_messages. The caller_user_id
// is used as the row's user_id (the dm_messages.user_id column is NOT NULL
// per the existing schema; assigning the caller as the "author" of the
// system event matches the call-event semantic — they initiated the ring).
//
// Uses a background-safe context wrapper: callers may pass either a request
// context (handlers) or context.Background() (timer callbacks). Per spec
// §6.1 edge case "Call-event insert on hang-up failure": if the DB insert
// fails the caller logs and proceeds — the call has already ended; missing
// a single history row is best-effort persistence, not a critical failure.
//
// The ring ID is the row ID, so a repeated terminal write is a no-op. The stored
// row is published to participants after it commits.
func (h *Handler) insertCallEvent(ctx context.Context, convID uuid.UUID, payload CallEventPayload) (err error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal call event payload: %w", err)
	}

	row := &CallEventRow{MessageID: payload.RingID, Payload: payload}
	if err := withCallEventTransaction(ctx, h.db, "dm call event transaction", func(tx *sql.Tx) error {
		windowSeconds, err := prepareCallEventInsert(ctx, tx, convID, payload.CallerUserID)
		if err != nil {
			return err
		}
		// Call-event metadata has no ciphertext epoch; 1 is only its schema placeholder.
		err = tx.QueryRowContext(ctx, `
			WITH timestamps AS (SELECT clock_timestamp() AS created_at)
			INSERT INTO dm_messages
			  (id, conversation_id, user_id, content, type, key_version, call_event_payload, created_at, expires_at)
			SELECT $1, $2, $3, '', $4, 1, $5, timestamps.created_at,
			       CASE WHEN $6::integer IS NULL THEN NULL ELSE timestamps.created_at + make_interval(secs => $6) END
			FROM timestamps
			ON CONFLICT (id) DO NOTHING
			RETURNING created_at, expires_at
		`, row.MessageID, convID, payload.CallerUserID, dmMessagesCallEventType, payloadJSON, windowSeconds).Scan(&row.CreatedAt, &row.ExpiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			row = nil
			return nil
		}
		if err != nil {
			return fmt.Errorf("insert dm_messages call_event row: %w", err)
		}
		row.Respawned, err = dmvisibility.Respawn(ctx, tx, convID, row.CreatedAt)
		return err
	}); err != nil {
		return err
	}
	if row == nil || h.hub == nil {
		return nil
	}
	h.hub.PublishDMRespawn(convID, row.Respawned)
	// Queued even if the request that ended the call is gone: the row is committed.
	h.hub.BroadcastToDMMessageViewersContext(context.WithoutCancel(ctx), convID, row.MessageID, row.Message(convID))
	return nil
}

func withCallEventTransaction(
	ctx context.Context,
	db *sql.DB,
	transactionName string,
	write func(*sql.Tx) error,
) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s: %w", transactionName, err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback %s: %w", transactionName, rollbackErr))
		}
	}()
	if err := write(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s: %w", transactionName, err)
	}
	return nil
}

func prepareCallEventInsert(ctx context.Context, tx *sql.Tx, convID, callerID uuid.UUID) (sql.NullInt64, error) {
	windowSeconds, err := lockDMCallEventPolicy(ctx, tx, convID, callerID)
	if err != nil {
		return sql.NullInt64{}, err
	}
	if err := dmvisibility.LockParticipantsForWrite(ctx, tx, convID); err != nil {
		return sql.NullInt64{}, err
	}
	return windowSeconds, nil
}

// lockDMCallEventPolicy keeps background call-event writes in the same
// users-before-conversation lock order as interactive DM writes, without an
// epoch check because timer and media callbacks have no caller credential.
func lockDMCallEventPolicy(ctx context.Context, tx *sql.Tx, convID, callerID uuid.UUID) (sql.NullInt64, error) {
	var lockedUser uuid.UUID
	if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = $1 FOR SHARE`, callerID).Scan(&lockedUser); err != nil {
		return sql.NullInt64{}, fmt.Errorf("lock call-event caller: %w", err)
	}
	var windowSeconds sql.NullInt64
	if err := tx.QueryRowContext(ctx,
		`SELECT expiration_window_seconds FROM dm_conversations WHERE id = $1 FOR NO KEY UPDATE`, convID,
	).Scan(&windowSeconds); err != nil {
		return sql.NullInt64{}, fmt.Errorf("lock call-event conversation: %w", err)
	}
	return windowSeconds, nil
}

// callEventMissed constructs a CallEventPayload for the ring-timeout
// terminal state. Participants = [caller] only (no callees responded).
func callEventMissed(ring *PendingCall) CallEventPayload {
	return CallEventPayload{
		RingID:             ring.RingID,
		CallerUserID:       ring.CallerUserID,
		ParticipantUserIDs: []uuid.UUID{ring.CallerUserID},
		StartedAt:          ring.RingStartedAt,
		EndedAt:            time.Now(),
		Status:             CallEventMissed,
		DurationSeconds:    0,
	}
}

// callEventDeclined constructs a CallEventPayload for the all-callees-declined
// terminal state. Participants = caller + declined callees (records who was
// invited and who said no).
func callEventDeclined(ring *PendingCall) CallEventPayload {
	ring.mu.Lock()
	defer ring.mu.Unlock()

	participants := make([]uuid.UUID, 0, 1+len(ring.DeclinedUserIDs))
	participants = append(participants, ring.CallerUserID)
	for u := range ring.DeclinedUserIDs {
		participants = append(participants, u)
	}
	return CallEventPayload{
		RingID:             ring.RingID,
		CallerUserID:       ring.CallerUserID,
		ParticipantUserIDs: participants,
		StartedAt:          ring.RingStartedAt,
		EndedAt:            time.Now(),
		Status:             CallEventDeclined,
		DurationSeconds:    0,
	}
}

func loadLiveDMCallParticipants(
	ctx context.Context,
	db *sql.DB,
	convID uuid.UUID,
) ([]uuid.UUID, time.Time, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT user_id, joined_at FROM dm_voice_participants
		WHERE conversation_id = $1
		ORDER BY joined_at ASC
	`, convID)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("fetch dm_voice_participants for completed call event: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var participants []uuid.UUID
	var startedAt time.Time
	first := true
	for rows.Next() {
		var uid uuid.UUID
		var joinedAt time.Time
		if err := rows.Scan(&uid, &joinedAt); err != nil {
			return nil, time.Time{}, fmt.Errorf("scan dm_voice_participant row: %w", err)
		}
		participants = append(participants, uid)
		if first {
			startedAt = joinedAt
			first = false
		}
	}
	if err := rows.Err(); err != nil {
		return nil, time.Time{}, fmt.Errorf("dm_voice_participants iteration: %w", err)
	}
	return participants, startedAt, nil
}

// ErrCallParticipantMismatch reports a completed-call summary whose caller or
// listed participants lack both current membership and exact-call proof.
// Nothing is written.
var ErrCallParticipantMismatch = errors.New("dm: completed call names a non-participant")

// CheckCompletedCallParticipants checks a terminal roster without waiting for
// heartbeat row locks. The history write repeats the check under its own locks.
func CheckCompletedCallParticipants(ctx context.Context, db *sql.DB, convID uuid.UUID, summary CompletedCallSummary) error {
	return requireCallParticipants(ctx, db, convID, summary.CallID, summary.CallerUserID, summary.ParticipantUserIDs, &summary)
}

func requireCallParticipants(
	ctx context.Context,
	q dmRowQuerier,
	convID, callID, callerID uuid.UUID,
	participants []uuid.UUID,
	summary *CompletedCallSummary,
) error {
	named := make(map[uuid.UUID]struct{}, len(participants)+1)
	named[callerID] = struct{}{}
	for _, participantID := range participants {
		named[participantID] = struct{}{}
	}
	// A departed member must have committed presence in this exact call.
	// Everyone else, including the caller, still needs a membership row.
	if summary != nil && summary.proof.conversationID == convID && summary.proof.callID == callID {
		for id := range summary.proof.users {
			delete(named, id)
		}
	}
	if len(named) == 0 {
		return nil
	}
	ids := make([]string, 0, len(named))
	for participantID := range named {
		ids = append(ids, participantID.String())
	}
	var matched int
	if err := q.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM dm_participants
		WHERE conversation_id = $1 AND user_id = ANY($2::uuid[])
	`, convID, pq.Array(ids)).Scan(&matched); err != nil {
		return fmt.Errorf("check completed call participants: %w", err)
	}
	if matched != len(named) {
		return ErrCallParticipantMismatch
	}
	return nil
}

func insertCompletedCallEvent(
	ctx context.Context,
	db *sql.DB,
	convID, messageID uuid.UUID,
	payload CallEventPayload,
	terminal *CompletedCallSummary,
) (*CallEventRow, error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal completed call event payload: %w", err)
	}

	row := &CallEventRow{MessageID: messageID, Payload: payload}
	err = withCallEventTransaction(ctx, db, "completed dm call event transaction", func(tx *sql.Tx) error {
		windowSeconds, err := prepareCallEventInsert(ctx, tx, convID, payload.CallerUserID)
		if err != nil {
			return err
		}
		if err := requireCallParticipants(ctx, tx, convID, messageID, payload.CallerUserID, payload.ParticipantUserIDs, terminal); err != nil {
			return err
		}
		// Call-event metadata has no ciphertext epoch; 1 is only its schema placeholder.
		query := `
			WITH timestamps AS (SELECT $6::timestamptz AS created_at)
			INSERT INTO dm_messages
			  (id, conversation_id, user_id, content, type, key_version, call_event_payload, created_at, expires_at)
			SELECT $1, $2, $3, '', $4, 1, $5, timestamps.created_at,
			       CASE WHEN $7::integer IS NULL THEN NULL ELSE timestamps.created_at + make_interval(secs => $7) END
			FROM timestamps
			ON CONFLICT (id) DO NOTHING
			RETURNING created_at, expires_at
		`
		if terminal != nil {
			// An exact heartbeat fallback can arrive before the media plane's richer
			// room-empty snapshot. The authoritative snapshot upgrades that same call
			// row; a later fallback uses DO NOTHING and cannot downgrade it.
			query = `
				WITH timestamps AS (SELECT $6::timestamptz AS created_at)
				INSERT INTO dm_messages
				  (id, conversation_id, user_id, content, type, key_version, call_event_payload, created_at, expires_at)
				SELECT $1, $2, $3, '', $4, 1, $5, timestamps.created_at,
				       CASE WHEN $7::integer IS NULL THEN NULL ELSE timestamps.created_at + make_interval(secs => $7) END
				FROM timestamps
				ON CONFLICT (id) DO UPDATE SET
				  user_id = EXCLUDED.user_id,
				  call_event_payload = EXCLUDED.call_event_payload
				WHERE dm_messages.conversation_id = EXCLUDED.conversation_id
				  AND dm_messages.type = 'call_event'
				  AND (dm_messages.user_id, dm_messages.call_event_payload)
				      IS DISTINCT FROM (EXCLUDED.user_id, EXCLUDED.call_event_payload)
				RETURNING created_at, expires_at
			`
		}
		err = tx.QueryRowContext(
			ctx, query, messageID, convID, payload.CallerUserID,
			dmMessagesCallEventType, payloadJSON, payload.EndedAt, windowSeconds,
		).Scan(&row.CreatedAt, &row.ExpiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			row = nil
			return nil
		}
		if err != nil {
			return fmt.Errorf("insert completed call event row: %w", err)
		}
		row.Respawned, err = dmvisibility.Respawn(ctx, tx, convID, row.CreatedAt)
		return err
	})
	if err != nil {
		return nil, err
	}
	return row, nil
}

// InsertCompletedCallEvent persists one idempotent completed-call row from the
// media plane's terminal room snapshot. The server-authoritative call ID doubles
// as the message ID, so duplicate NATS delivery cannot create duplicate history.
// It returns the stored row for the caller to publish, or nil when nothing was
// written.
func InsertCompletedCallEvent(
	ctx context.Context,
	db *sql.DB,
	convID uuid.UUID,
	summary CompletedCallSummary,
) (*CallEventRow, error) {
	// room_empty is authoritative even when best-effort history persistence
	// fails. Never let an insert error retain the short-lived local handoff and
	// block a later call until its timer expires.
	if summary.RingID != uuid.Nil {
		defer forgetAcceptedDMCall(convID, summary.RingID)
	}
	if summary.CallID == uuid.Nil || summary.CallerUserID == uuid.Nil ||
		len(summary.ParticipantUserIDs) == 0 || summary.StartedAt.IsZero() ||
		summary.EndedAt.IsZero() || summary.EndedAt.Before(summary.StartedAt) {
		return nil, fmt.Errorf("invalid completed call summary")
	}

	durationSeconds := int(summary.EndedAt.Sub(summary.StartedAt).Seconds())
	status := CallEventCompleted
	if summary.RingID != uuid.Nil && len(summary.ParticipantUserIDs) < 2 {
		status = CallEventFailed
	}
	payload := CallEventPayload{
		RingID:             summary.RingID,
		CallerUserID:       summary.CallerUserID,
		ParticipantUserIDs: summary.ParticipantUserIDs,
		StartedAt:          summary.StartedAt,
		EndedAt:            summary.EndedAt,
		Status:             status,
		DurationSeconds:    durationSeconds,
	}
	return insertCompletedCallEvent(ctx, db, convID, summary.CallID, payload, &summary)
}

// InsertCompletedCallEventForDMHeartbeat persists an exact, idempotent
// presence-derived fallback when an empty heartbeat is the first terminal
// signal. A later authoritative room-empty snapshot upgrades the same call-ID
// row through InsertCompletedCallEvent instead of creating duplicate history.
func InsertCompletedCallEventForDMHeartbeat(
	ctx context.Context,
	db *sql.DB,
	convID, callID, ringID, callerUserID uuid.UUID,
	endedAt time.Time,
) (*CallEventRow, error) {
	if callID == uuid.Nil || callerUserID == uuid.Nil || endedAt.IsZero() {
		return nil, fmt.Errorf("invalid completed heartbeat call identity")
	}
	if ringID != uuid.Nil {
		defer forgetAcceptedDMCall(convID, ringID)
	}
	participants, startedAt, err := loadLiveDMCallParticipants(ctx, db, convID)
	if err != nil {
		return nil, err
	}
	if len(participants) == 0 {
		return nil, nil
	}
	if endedAt.Before(startedAt) {
		startedAt = endedAt
	}
	status := CallEventCompleted
	if ringID != uuid.Nil && len(participants) < 2 {
		status = CallEventFailed
	}
	payload := CallEventPayload{
		RingID:             ringID,
		CallerUserID:       callerUserID,
		ParticipantUserIDs: participants,
		StartedAt:          startedAt,
		EndedAt:            endedAt,
		Status:             status,
		DurationSeconds:    int(endedAt.Sub(startedAt).Seconds()),
	}
	return insertCompletedCallEvent(ctx, db, convID, callID, payload, nil)
}

// InsertCompletedCallEventForDMRoom is a best-effort fallback for a legacy media
// plane that emits voice.room_empty without a terminal room snapshot. Control
// and media plane lifecycle versions are deployed together; this fallback can
// recover history only when live presence still exists and no exact shared call
// owns the conversation. New callers must prefer InsertCompletedCallEvent
// because voice.left may already have erased those rows.
func InsertCompletedCallEventForDMRoom(ctx context.Context, db *sql.DB, convID uuid.UUID) (*CallEventRow, error) {
	accepted, hasAccepted := lookupAcceptedDMCallForConversation(convID)
	if hasAccepted {
		// A terminal event must release short-lived caller correlation even when
		// live rows are already gone or best-effort persistence fails.
		defer forgetAcceptedDMCall(convID, accepted.RingID)
	}

	participants, startedAt, err := loadLiveDMCallParticipants(ctx, db, convID)
	if err != nil {
		return nil, err
	}
	if len(participants) == 0 {
		return nil, nil
	}

	callerUserID := participants[0]
	ringID := uuid.Nil
	if hasAccepted {
		callerUserID = accepted.CallerUserID
		ringID = accepted.RingID
	}
	endedAt := time.Now()
	if endedAt.Before(startedAt) {
		// Preserve the best-effort history row during clock skew without
		// persisting a negative duration or future-dating the message row.
		startedAt = endedAt
	}
	payload := CallEventPayload{
		RingID:             ringID,
		CallerUserID:       callerUserID,
		ParticipantUserIDs: participants,
		StartedAt:          startedAt,
		EndedAt:            endedAt,
		Status:             CallEventCompleted,
		DurationSeconds:    int(endedAt.Sub(startedAt).Seconds()),
	}
	messageID := ringID
	if messageID == uuid.Nil {
		messageID = uuid.New()
	}
	return insertCompletedCallEvent(ctx, db, convID, messageID, payload, nil)
}

// callEventCanceled constructs a CallEventPayload for the caller-canceled
// terminal state. Participants = [caller] only (call was canceled before
// any callee got a chance to respond — recording each callee's name would
// imply a response they didn't give).
func callEventCanceled(ring *PendingCall) CallEventPayload {
	return CallEventPayload{
		RingID:             ring.RingID,
		CallerUserID:       ring.CallerUserID,
		ParticipantUserIDs: []uuid.UUID{ring.CallerUserID},
		StartedAt:          ring.RingStartedAt,
		EndedAt:            time.Now(),
		Status:             CallEventCanceled,
		DurationSeconds:    0,
	}
}

// database/sql is already used in this file for sql.DB and ExecContext;
// no need for an unused-import sentinel.
