package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ErrEmailAddressTaken reports that a normalized email address is already
// claimed by an active primary account, verified backup address, unexpired
// pending registration, or active displaced-primary reservation.
var ErrEmailAddressTaken = errors.New("email address is already in use")

// providerDomainAliases folds equivalent consumer mailbox domains to one
// canonical domain (spec §6.7 LD-51).
var providerDomainAliases = map[string]string{
	"googlemail.com": "gmail.com",
	"me.com":         "icloud.com",
	"mac.com":        "icloud.com",
}

// dotInsensitiveDomains lists domains where the provider ignores dots in the
// local part (spec §6.7 LD-51).
var dotInsensitiveDomains = map[string]bool{
	"gmail.com": true,
}

// NormalizeEmail returns the canonical trimmed, lowercased email address.
func NormalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// MailboxKey folds provider-equivalent addresses (+tag, ignored dots, alias
// domains) into a canonical comparison key per spec §6.7 LD-51.
func MailboxKey(raw string) string {
	normalized := NormalizeEmail(raw)
	local, domain, ok := strings.Cut(normalized, "@")
	if !ok {
		return normalized
	}
	if canonical, aliased := providerDomainAliases[domain]; aliased {
		domain = canonical
	}
	if plusIdx := strings.IndexByte(local, '+'); plusIdx >= 0 {
		local = local[:plusIdx]
	}
	if dotInsensitiveDomains[domain] {
		local = strings.ReplaceAll(local, ".", "")
	}
	return local + "@" + domain
}

// AcquireEmailAddressLockTx takes a transaction-scoped PostgreSQL advisory lock
// on the normalized email address. Callers MUST acquire this lock before
// taking any users-row lock to preserve the global lock order:
// advisory locks -> users -> domain tables.
func AcquireEmailAddressLockTx(ctx context.Context, tx *sql.Tx, rawEmail string) error {
	norm := NormalizeEmail(rawEmail)
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 1131376498))`, norm); err != nil {
		return fmt.Errorf("acquire email address lock: %w", err)
	}
	return nil
}

// CheckAddressAvailableTx verifies that normalizedEmail is not held by any
// active users.email, any verified user_backup_emails row, any unexpired
// pending_registrations row (excluding excludePendingID), or any active
// user_email_reservations row belonging to another user.
func CheckAddressAvailableTx(ctx context.Context, tx *sql.Tx, rawEmail, excludeUserID, excludePendingID string) error {
	norm := NormalizeEmail(rawEmail)
	var conflict bool
	err := tx.QueryRowContext(ctx, `
		SELECT (
			EXISTS (SELECT 1 FROM users WHERE LOWER(email) = $1 AND ($2 = '' OR id::text <> $2))
			OR EXISTS (SELECT 1 FROM user_backup_emails WHERE normalized_email = $1 AND verified_at IS NOT NULL AND ($2 = '' OR user_id::text <> $2))
			OR EXISTS (SELECT 1 FROM pending_registrations WHERE LOWER(email) = $1 AND expires_at > NOW() AND ($3 = '' OR id::text <> $3))
			OR EXISTS (SELECT 1 FROM user_email_reservations WHERE normalized_email = $1 AND reserved_until > NOW() AND ($2 = '' OR user_id::text <> $2))
		)
	`, norm, excludeUserID, excludePendingID).Scan(&conflict)
	if err != nil {
		return fmt.Errorf("check email availability: %w", err)
	}
	if conflict {
		return ErrEmailAddressTaken
	}
	return nil
}
