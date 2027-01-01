package accountrecovery

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// MaskedBackupEmail is a backup address offered as a secondary factor.
type MaskedBackupEmail struct {
	ID          string `json:"id"`
	MaskedEmail string `json:"masked_email"`
}

// FactorAvailability says which out-of-band factors this server can deliver.
type FactorAvailability struct {
	Email bool
	Phone bool
}

// SecondaryFactors is the outcome of LoadSecondaryFactorsTx.
type SecondaryFactors struct {
	// Enrolled holds only the factors that can answer a challenge now.
	Enrolled EnrolledFactors
	// Maturing names the factor families the user has added too recently to
	// count. They must never answer a challenge on the device that added them.
	Maturing []string
	// Removed reports that the user took a factor away within the maturity time.
	Removed      bool
	BackupEmails []MaskedBackupEmail
}

// Offer returns the methods a challenge may offer after the consumed ones.
// waiting reports that none is left only because the user's other factor is
// still maturing, or because one was removed within the same time: the caller
// refuses instead of going on without a factor. Otherwise somebody asked for a
// factor could remove it and go on.
func (f SecondaryFactors) Offer(consumed []string) (methods []string, waiting bool) {
	methods = ComputeUnusedSecondaryMethods(f.Enrolled, consumed)
	if len(methods) > 0 {
		return methods, false
	}
	for _, family := range f.Maturing {
		if !slices.ContainsFunc(consumed, func(c string) bool { return CanonicalFactorFamily(c) == family }) {
			return methods, true
		}
	}
	return methods, f.Removed
}

// LoadSecondaryFactorsTx reads the factors that can answer a secondary-MFA
// challenge. A factor counts only after its maturity time, so somebody who holds
// a session cannot add one and use it at once.
func LoadSecondaryFactorsTx(ctx context.Context, tx *sql.Tx, userID string, avail FactorAvailability) (SecondaryFactors, error) {
	out := SecondaryFactors{BackupEmails: []MaskedBackupEmail{}}
	var totpMaturing, webAuthnMaturing, phoneMaturing bool
	if err := tx.QueryRowContext(ctx, `
		SELECT
			EXISTS (SELECT 1 FROM user_mfa_totp
				WHERE user_id = $1 AND enabled AND confirmed AND matures_at <= clock_timestamp()),
			EXISTS (SELECT 1 FROM user_mfa_totp
				WHERE user_id = $1 AND enabled AND confirmed AND (matures_at > clock_timestamp()) IS NOT FALSE),
			EXISTS (SELECT 1 FROM user_mfa_webauthn
				WHERE user_id = $1 AND matures_at <= clock_timestamp()),
			EXISTS (SELECT 1 FROM user_mfa_webauthn
				WHERE user_id = $1 AND (matures_at > clock_timestamp()) IS NOT FALSE),
			EXISTS (SELECT 1 FROM user_mfa_phone_factors
				WHERE user_id = $1 AND enabled
				  AND enabled_at + (accountguard_maturity_stamp() - now()) <= clock_timestamp()),
			EXISTS (SELECT 1 FROM user_mfa_phone_factors
				WHERE user_id = $1 AND enabled
				  AND enabled_at + (accountguard_maturity_stamp() - now()) > clock_timestamp()),
			EXISTS (SELECT 1 FROM account_factor_removals
				WHERE user_id = $1
				  AND removed_at + (accountguard_maturity_stamp() - now()) > clock_timestamp())`,
		userID,
	).Scan(&out.Enrolled.TOTPConfirmed, &totpMaturing, &out.Enrolled.WebAuthn, &webAuthnMaturing, &out.Enrolled.Phone, &phoneMaturing, &out.Removed); err != nil {
		return SecondaryFactors{}, fmt.Errorf("accountrecovery: read enrolled factors: %w", err)
	}
	out.Enrolled.Phone = out.Enrolled.Phone && avail.Phone
	if totpMaturing {
		out.Maturing = append(out.Maturing, "totp")
	}
	if webAuthnMaturing && !out.Enrolled.WebAuthn {
		out.Maturing = append(out.Maturing, "webauthn")
	}
	if phoneMaturing && avail.Phone {
		out.Maturing = append(out.Maturing, "phone")
	}
	if !avail.Email {
		return out, nil
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT id::text, email
		FROM user_backup_emails
		WHERE user_id = $1
		  AND verified_at IS NOT NULL
		  AND maturity_contested_at IS NULL
		  AND matures_at <= clock_timestamp()
		ORDER BY created_at ASC`, userID)
	if err != nil {
		return SecondaryFactors{}, fmt.Errorf("accountrecovery: read backup emails: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, address string
		if err := rows.Scan(&id, &address); err != nil {
			return SecondaryFactors{}, fmt.Errorf("accountrecovery: scan backup email: %w", err)
		}
		out.BackupEmails = append(out.BackupEmails, MaskedBackupEmail{ID: id, MaskedEmail: MaskEmailAddress(address)})
	}
	if err := rows.Err(); err != nil {
		return SecondaryFactors{}, fmt.Errorf("accountrecovery: iterate backup emails: %w", err)
	}
	out.Enrolled.BackupEmail = len(out.BackupEmails) > 0
	return out, nil
}

// CanonicalFactorFamily collapses backup_code into the totp family, so one
// authenticator enrollment cannot satisfy two distinct steps.
func CanonicalFactorFamily(method string) string {
	m := strings.ToLower(strings.TrimSpace(method))
	if m == "backup_code" {
		return "totp"
	}
	return m
}

// MaskEmailAddress keeps the first letter of the local part and the domain.
func MaskEmailAddress(address string) string {
	local, domain, ok := strings.Cut(strings.TrimSpace(address), "@")
	if !ok || local == "" || domain == "" {
		return "***"
	}
	if len(local) == 1 {
		return "***@" + domain
	}
	return local[:1] + "***@" + domain
}

// GenerateSixDigitCode returns a uniformly random six-digit code.
func GenerateSixDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("generate verification code: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}
