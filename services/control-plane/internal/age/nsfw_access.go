package age

import (
	"context"
	"database/sql"
	"errors"
)

// QueryRower abstracts *sql.DB and *sql.Tx so NSFW eligibility checks can run
// both inside write transactions and on pooled reads.
type QueryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// HasNSFWEligibility reports whether userID holds a verified 18+ age claim
// (valid_age = TRUE AND nsfw_auth = TRUE). A missing row or DB error fails
// closed (false).
func HasNSFWEligibility(ctx context.Context, q QueryRower, userID string) (bool, error) {
	var validAge, nsfwAuth bool
	err := q.QueryRowContext(ctx,
		`SELECT valid_age, nsfw_auth FROM age_verification_records WHERE user_id = $1`,
		userID,
	).Scan(&validAge, &nsfwAuth)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return validAge && nsfwAuth, nil
}

// CanAccessNSFW reports whether userID is permitted to view or join NSFW
// content: BOTH a verified 18+ age claim (valid_age AND nsfw_auth) AND
// privacy_settings.nsfw_access_enabled = TRUE must hold. A missing row in
// either table or any DB error fails closed (false).
func CanAccessNSFW(ctx context.Context, q QueryRower, userID string) (bool, error) {
	var allowed bool
	err := q.QueryRowContext(ctx, `
		SELECT (a.valid_age AND a.nsfw_auth AND p.nsfw_access_enabled)
		FROM age_verification_records a
		INNER JOIN privacy_settings p ON p.user_id = a.user_id
		WHERE a.user_id = $1
	`, userID).Scan(&allowed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return allowed, nil
}
