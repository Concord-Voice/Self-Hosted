package accountguard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// KeepPasswordAgeTx runs write and restores the account's password maturity and
// enrolment as they were before it. The trigger of 000189 stamps every new hash
// as a new password; a credential upgrade stores a new hash of the same
// password. The caller holds the users row lock.
func KeepPasswordAgeTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, write func() error) error {
	if tx == nil {
		return errors.New("accountguard: transaction required")
	}
	var matures, enrolled sql.NullTime
	var class sql.NullInt16
	if err := tx.QueryRowContext(ctx,
		`SELECT password_matures_at, password_enrolled_at, password_enrol_class FROM users WHERE id = $1`, userID,
	).Scan(&matures, &enrolled, &class); err != nil {
		return fmt.Errorf("accountguard: read the password age: %w", err)
	}
	if err := write(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET password_matures_at = $2, password_enrolled_at = $3, password_enrol_class = $4
		WHERE id = $1`, userID, matures, enrolled, class,
	); err != nil {
		return fmt.Errorf("accountguard: restore the password age: %w", err)
	}
	return nil
}
