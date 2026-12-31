package users

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/google/uuid"
)

// TransitionHistoryDM applies the DM portion of an already-authorized scoped
// erasure transition. The caller owns operation idempotency, the durable
// progress row, and the post-commit event obligation; this function owns the
// locked topology and epoch check before removing the departing participant.
func TransitionHistoryDM(
	ctx context.Context,
	tx *sql.Tx,
	operationID, subject uuid.UUID,
	c erasurehistory.Context,
) error {
	if tx == nil {
		return erasurehistory.ErrUnavailable
	}
	if operationID == uuid.Nil || subject == uuid.Nil || c.ID == uuid.Nil ||
		c.Kind != "dm" || c.Effect != "survive" || c.Revision == "" || c.Epoch < 0 {
		return erasurehistory.ErrInvalid
	}
	expectedMembers, ok := canonicalHistoryDMMembers(c.Members)
	if !ok || !slices.Contains(expectedMembers, subject) || len(expectedMembers) < 2 {
		return erasurehistory.ErrConflict
	}

	var (
		creator         sql.NullString
		creatorDeparted bool
		readOnly        bool
	)
	err := tx.QueryRowContext(ctx, `
		SELECT created_by, creator_departed, history_read_only
		FROM dm_conversations
		WHERE id = $1
		FOR UPDATE`, c.ID).Scan(&creator, &creatorDeparted, &readOnly)
	if errors.Is(err, sql.ErrNoRows) {
		return erasurehistory.ErrConflict
	}
	if err != nil {
		return fmt.Errorf("lock history DM conversation: %w", err)
	}
	// The creator may already have departed in a previous operation.
	// A later departure must match that exact state and never appoint a successor.
	if readOnly || creatorDeparted != (c.CreatorID == uuid.Nil) ||
		creator.Valid == creatorDeparted || creator.Valid && creator.String != c.CreatorID.String() {
		return erasurehistory.ErrConflict
	}

	actualMembers, err := lockHistoryDMMembers(ctx, tx, c.ID)
	if err != nil {
		return err
	}
	if !slices.Equal(actualMembers, expectedMembers) {
		return erasurehistory.ErrConflict
	}

	var epoch int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(key_version), 0) FROM dm_channel_keys WHERE conversation_id = $1`, c.ID,
	).Scan(&epoch); err != nil {
		return fmt.Errorf("read history DM epoch: %w", err)
	}
	if epoch != c.Epoch {
		return erasurehistory.ErrConflict
	}

	if _, _, err := keyrotation.RecordDMFenceTx(
		ctx, tx, c.ID.String(), []string{subject.String()}, "account_erased", "",
	); err != nil {
		return fmt.Errorf("record history DM fence: %w", err)
	}

	for _, row := range []struct {
		query string
		name  string
	}{
		{`DELETE FROM dm_voice_participants WHERE conversation_id = $1 AND user_id = $2`, "voice participant"},
		{`DELETE FROM dm_pending_key_requests WHERE conversation_id = $1 AND user_id = $2`, "pending key request"},
		{`DELETE FROM dm_channel_keys WHERE conversation_id = $1 AND user_id = $2`, "key grant"},
		{`DELETE FROM dm_read_states WHERE conversation_id = $1 AND user_id = $2`, "read state"},
	} {
		if _, err := tx.ExecContext(ctx, row.query, c.ID, subject); err != nil {
			return fmt.Errorf("remove history DM %s: %w", row.name, err)
		}
	}
	result, err := tx.ExecContext(ctx,
		`DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, c.ID, subject)
	if err != nil {
		return fmt.Errorf("remove history DM participant: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read history DM participant removal: %w", err)
	}
	if removed != 1 {
		return erasurehistory.ErrConflict
	}

	return updateHistoryDMDeparture(ctx, tx, c.ID, subject, creator, len(actualMembers) == 2)
}

func updateHistoryDMDeparture(ctx context.Context, tx *sql.Tx, conversationID, subject uuid.UUID, creator sql.NullString, readOnly bool) error {
	var result sql.Result
	var err error
	if creator.String == subject.String() {
		result, err = tx.ExecContext(ctx, `
			UPDATE dm_conversations
			SET created_by = NULL, creator_departed = TRUE, history_read_only = $2
			WHERE id = $1 AND created_by = $3
			  AND creator_departed = FALSE AND history_read_only = FALSE`,
			conversationID, readOnly, subject)
	} else {
		result, err = tx.ExecContext(ctx, `
			UPDATE dm_conversations
			SET history_read_only = $2
			WHERE id = $1 AND created_by IS NOT DISTINCT FROM $3::uuid
			  AND history_read_only = FALSE`,
			conversationID, readOnly, creator)
	}
	if err != nil {
		return fmt.Errorf("set history DM departed state: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read history DM departed state: %w", err)
	}
	if updated != 1 {
		return erasurehistory.ErrConflict
	}
	return nil
}

func canonicalHistoryDMMembers(members []uuid.UUID) ([]uuid.UUID, bool) {
	if len(members) == 0 {
		return nil, false
	}
	canonical := slices.Clone(members)
	slices.SortFunc(canonical, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	for i, member := range canonical {
		if member == uuid.Nil || i > 0 && member == canonical[i-1] {
			return nil, false
		}
	}
	return canonical, true
}

func lockHistoryDMMembers(ctx context.Context, tx *sql.Tx, conversationID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT user_id FROM dm_participants
		WHERE conversation_id = $1
		ORDER BY user_id
		FOR UPDATE`, conversationID)
	if err != nil {
		return nil, fmt.Errorf("lock history DM participants: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var members []uuid.UUID
	for rows.Next() {
		var member uuid.UUID
		if err := rows.Scan(&member); err != nil {
			return nil, fmt.Errorf("scan history DM participant: %w", err)
		}
		members = append(members, member)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate history DM participants: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close history DM participants: %w", err)
	}
	return members, nil
}
