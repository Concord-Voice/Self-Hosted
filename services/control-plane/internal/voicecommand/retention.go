package voicecommand

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	retiredBatchSize = 1000
	// stalledAfter is far above a healthy delivery, which takes seconds.
	stalledAfter = time.Hour
)

const (
	// deleteRetiredSQL can only reach the prefix that CompleteRetirement recorded:
	// published, applied and acknowledged by the media plane, and verified gone
	// from the broker. The next append needs the last published command, which is
	// always above that prefix.
	deleteRetiredSQL = `
		DELETE FROM voice_command_outbox WHERE sequence IN (
			SELECT sequence FROM voice_command_outbox
			WHERE sequence <= (SELECT retired_through_sequence FROM voice_command_sequence WHERE id = TRUE)
			  AND published_at IS NOT NULL AND broker_sequence = sequence
			ORDER BY sequence
			LIMIT $1)`

	// overdueCommandsSQL leaves out the last published command, which stays by
	// design. Its own acknowledgement shows only once a later command exists.
	overdueCommandsSQL = `
		SELECT count(*), COALESCE(max(extract(epoch FROM clock_timestamp() - c.created_at)) - $1, 0)
		FROM voice_command_outbox c, voice_command_sequence s
		WHERE s.id = TRUE AND c.sequence <> s.last_published_sequence
		  AND c.created_at <= clock_timestamp() - make_interval(secs => $1)`
)

// SweepRetired deletes the commands that no plane can need again. The
// retirement proof keeps their sequence range, stream generation and
// acknowledgement, so the numbers can never be reused. It reports how many rows
// it deleted, on an error too. Each batch is its own commit.
func SweepRetired(ctx context.Context, db *sql.DB) (deleted int64, err error) {
	for n := int64(retiredBatchSize); n == retiredBatchSize; {
		res, err := db.ExecContext(ctx, deleteRetiredSQL, retiredBatchSize)
		if err != nil {
			return deleted, fmt.Errorf("delete retired voice commands: %w", err)
		}
		if n, err = res.RowsAffected(); err != nil {
			return deleted, fmt.Errorf("delete retired voice commands: rows affected: %w", err)
		}
		deleted += n
	}
	return deleted, nil
}

// OverdueCommands counts the commands that are still stored an hour after they
// were made: not published, not acknowledged, or not swept. They are never
// dropped for their age, because each may still be an ejection that protects
// someone. The count is how an operator learns that delivery has stalled.
func OverdueCommands(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, overdueCommandsSQL, stalledAfter.Seconds()).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("count overdue voice commands: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
