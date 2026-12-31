package users

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	// abandonedBackupEmailLimit is how long an unconfirmed backup address stays.
	// Its code lives in Redis for 10 minutes, and no other code can confirm it.
	abandonedBackupEmailLimit = time.Hour

	retentionBatchSize = 1000
)

// replacedDetails lists what each statement removes. Every one checks its
// condition again on the row it locks, so a confirmation that wins the race
// keeps the address.
var replacedDetails = []struct {
	name, query string
	args        []any
}{
	// Nothing reads the table. The cooldown reads users.username_changed_at. An
	// older server still adds rows during an update or after a rollback.
	{"delete username history", `
		DELETE FROM username_history WHERE id IN (
			SELECT id FROM username_history LIMIT $1 FOR UPDATE SKIP LOCKED)`, nil},
	{"release expired address reservations", `
		DELETE FROM user_email_reservations WHERE id IN (
			SELECT id FROM user_email_reservations WHERE reserved_until <= now()
			LIMIT $1 FOR UPDATE SKIP LOCKED)`, nil},
	{"delete abandoned backup addresses", `
		DELETE FROM user_backup_emails WHERE id IN (
			SELECT id FROM user_backup_emails
			WHERE verified_at IS NULL AND created_at <= now() - make_interval(secs => $2)
			LIMIT $1 FOR UPDATE SKIP LOCKED)`, []any{abandonedBackupEmailLimit.Seconds()}},
	// An assurance outranks an attestation for good, so the older one has no
	// further effect (internal/age, Reconcile).
	{"clear replaced age attestations", `
		UPDATE age_verification_records SET attestation_signature = NULL, attestation_date = NULL
		WHERE id IN (
			SELECT id FROM age_verification_records
			WHERE assurance_provider <> '' AND num_nonnulls(attestation_signature, attestation_date) > 0
			LIMIT $1 FOR UPDATE SKIP LOCKED)`, nil},
}

const overdueReplacedSQL = `
	SELECT count(*), COALESCE(extract(epoch FROM now() - min(due)), 0) FROM (
		SELECT changed_at AS due FROM username_history
		UNION ALL
		SELECT reserved_until FROM user_email_reservations
		UNION ALL
		SELECT created_at + make_interval(secs => $1) FROM user_backup_emails WHERE verified_at IS NULL
		UNION ALL
		SELECT last_change FROM age_verification_records
		WHERE assurance_provider <> '' AND num_nonnulls(attestation_signature, attestation_date) > 0
	) replaced
	WHERE due <= now()`

// SweepReplacedDetails removes old usernames, address reservations that have
// ended, backup addresses that were never confirmed, and age attestations that
// an assurance has replaced. It reports how many rows it changed, on an error
// too. Current addresses, live reservations, the time of the last username
// change and the current age decision stay.
func SweepReplacedDetails(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for _, step := range replacedDetails {
		for n := int64(retentionBatchSize); n == retentionBatchSize; {
			res, err := db.ExecContext(ctx, step.query, append([]any{retentionBatchSize}, step.args...)...)
			if err != nil {
				return changed, fmt.Errorf("%s: %w", step.name, err)
			}
			if n, err = res.RowsAffected(); err != nil {
				return changed, fmt.Errorf("%s: rows affected: %w", step.name, err)
			}
			changed += n
		}
	}
	return changed, nil
}

// OverdueReplacedDetails counts what SweepReplacedDetails should have removed
// and is still stored, and how late the oldest is.
func OverdueReplacedDetails(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	err = db.QueryRowContext(ctx, overdueReplacedSQL, abandonedBackupEmailLimit.Seconds()).Scan(&count, &seconds)
	if err != nil {
		return 0, 0, fmt.Errorf("count overdue replaced details: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
