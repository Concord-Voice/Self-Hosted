package accountrecovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// SSOReauthTTL is the lifetime of a single-use SSO re-authentication proof.
	SSOReauthTTL = 5 * time.Minute
	// MaxLiveSSOReauthProofsPerUser caps retained proofs per user on mint.
	MaxLiveSSOReauthProofsPerUser = 8

	// SSOReauthPurposeEmailChange scopes a proof to primary email change.
	SSOReauthPurposeEmailChange = "account.email_change"
	// SSOReauthPurposePasswordChange scopes a proof to password change.
	SSOReauthPurposePasswordChange = "account.password_change"
)

// MintSSOReauthInput describes the claims bound to a fresh SSO re-auth proof.
type MintSSOReauthInput struct {
	UserID          string
	Provider        string
	Purpose         string
	CredentialEpoch string
	LoginFamilyID   string
}

// SpendSSOReauthInput identifies the proof and expected bindings for atomic consumption.
type SpendSSOReauthInput struct {
	Token           string
	UserID          string
	Purpose         string
	CredentialEpoch string
	LoginFamilyID   string
}

func isValidSSOProvider(p string) bool {
	return p == "google" || p == "apple"
}

func isValidSSOReauthPurpose(p string) bool {
	return p == SSOReauthPurposeEmailChange || p == SSOReauthPurposePasswordChange
}

func isValidCredentialEpoch(epoch string) bool {
	if epoch == "" {
		return true
	}
	if len(epoch) != 32 {
		return false
	}
	for i := 0; i < len(epoch); i++ {
		c := epoch[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}

// MintSSOReauthProof generates a 32-byte random base64url token, stores its
// SHA-256 digest in sso_reauth_proofs with a 5-minute TTL, and evicts oldest
// rows beyond 8 live rows for the user.
func MintSSOReauthProof(ctx context.Context, db *sql.DB, in MintSSOReauthInput) (token string, err error) {
	if db == nil ||
		strings.TrimSpace(in.UserID) == "" ||
		strings.TrimSpace(in.LoginFamilyID) == "" ||
		!isValidSSOProvider(in.Provider) ||
		!isValidSSOReauthPurpose(in.Purpose) ||
		!isValidCredentialEpoch(in.CredentialEpoch) {
		return "", ErrInvalidInput
	}

	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", fmt.Errorf("accountrecovery: generate sso reauth token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", fmt.Errorf("accountrecovery: begin sso reauth mint tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, rbErr)
		}
	}()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO sso_reauth_proofs (
			token_hash, user_id, provider, purpose,
			credential_epoch, login_family_id, expires_at, created_at
		) VALUES (
			$1, $2, $3, $4,
			$5, $6, clock_timestamp() + interval '5 minutes', clock_timestamp()
		)`,
		sum[:], in.UserID, in.Provider, in.Purpose,
		in.CredentialEpoch, in.LoginFamilyID,
	)
	if err != nil {
		return "", fmt.Errorf("accountrecovery: insert sso reauth proof: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		DELETE FROM sso_reauth_proofs
		WHERE user_id = $1
		  AND token_hash IN (
			SELECT token_hash
			FROM sso_reauth_proofs
			WHERE user_id = $1
			ORDER BY created_at DESC, token_hash DESC
			OFFSET $2
		  )`,
		in.UserID, MaxLiveSSOReauthProofsPerUser,
	)
	if err != nil {
		return "", fmt.Errorf("accountrecovery: evict excess sso reauth proofs: %w", err)
	}

	if err = tx.Commit(); err != nil {
		return "", fmt.Errorf("accountrecovery: commit sso reauth proof: %w", err)
	}
	return token, nil
}

// SpendSSOReauthProofTx atomically consumes a matching unexpired proof using
// DELETE ... RETURNING provider. If the surrounding transaction rolls back,
// the proof is restored.
func SpendSSOReauthProofTx(ctx context.Context, tx *sql.Tx, in SpendSSOReauthInput) (string, bool, error) {
	if tx == nil ||
		strings.TrimSpace(in.Token) == "" ||
		strings.TrimSpace(in.UserID) == "" ||
		strings.TrimSpace(in.LoginFamilyID) == "" ||
		!isValidSSOReauthPurpose(in.Purpose) ||
		!isValidCredentialEpoch(in.CredentialEpoch) {
		return "", false, ErrInvalidInput
	}

	sum := sha256.Sum256([]byte(strings.TrimSpace(in.Token)))
	var provider string
	err := tx.QueryRowContext(ctx, `
		DELETE FROM sso_reauth_proofs
		WHERE token_hash = $1
		  AND user_id = $2
		  AND purpose = $3
		  AND credential_epoch = $4
		  AND login_family_id = $5
		  AND expires_at > clock_timestamp()
		RETURNING provider`,
		sum[:], in.UserID, in.Purpose, in.CredentialEpoch, in.LoginFamilyID,
	).Scan(&provider)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("accountrecovery: spend sso reauth proof: %w", err)
	}
	return provider, true, nil
}
