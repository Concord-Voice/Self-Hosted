package splitcredential

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// ErrNotLegacy means that the account is split already.
var ErrNotLegacy = errors.New("account is not a legacy account")

// ErrNoAccountKey means that the account does not have exactly one usable
// public key, so nothing can prove its private key.
var ErrNoAccountKey = errors.New("account has no single usable public key")

// ServerKeys reads the server's credential realm and builds its keys.
func ServerKeys(ctx context.Context, q Querier, serverSecret string) (string, Keys, error) {
	var realm string
	var synthetic []byte
	if err := q.QueryRowContext(ctx,
		`SELECT credential_realm::text, synthetic_key FROM server_identity`,
	).Scan(&realm, &synthetic); err != nil {
		return "", Keys{}, fmt.Errorf("read server identity: %w", err)
	}
	keys, err := NewKeys(serverSecret, synthetic)
	return realm, keys, err
}

// StoredBlob is one preference ciphertext with its version. Version is the
// canonical decimal text that the submission repeats; "0" means no row.
type StoredBlob struct {
	Version       string `json:"version"`
	EncryptedData string `json:"encrypted_data"`
}

// Offer is what a client needs to upgrade a legacy account.
type Offer struct {
	Ticket            string `json:"ticket"`
	Challenge         string `json:"challenge"`
	AccountID         string `json:"account_id"`
	PublicKey         string `json:"public_key"`
	WrappedPrivateKey string `json:"wrapped_private_key"`
	KeyDerivationSalt string `json:"key_derivation_salt"`
	KeyDerivationAlg  string `json:"key_derivation_alg"`
	CredentialRealm   string `json:"credential_realm"`
	NextGeneration    int64  `json:"next_generation"`

	Preferences        StoredBlob `json:"preferences"`
	SavedGifs          StoredBlob `json:"saved_gifs"`
	FriendOrganization StoredBlob `json:"friend_organization"`
	LinkPreviewPolicy  StoredBlob `json:"link_preview_policy"`
	PresenceOverrides  StoredBlob `json:"presence_overrides"`
}

// IssueTicketTx makes an upgrade ticket for a legacy account. The caller holds
// the users row lock and has checked the legacy proof, MFA and the credential
// epoch. A new ticket replaces the account's unused ones.
func IssueTicketTx(ctx context.Context, tx *sql.Tx, serverSecret string, userID uuid.UUID) (Offer, error) {
	_, keys, err := ServerKeys(ctx, tx, serverSecret)
	if err != nil {
		return Offer{}, err
	}
	s, err := Read(ctx, tx, userID)
	if err != nil {
		return Offer{}, err
	}
	if s.Protocol != legacyProtocol {
		return Offer{}, ErrNotLegacy
	}
	if s.AccountKeyGeneration == 0 {
		return Offer{}, ErrNoAccountKey
	}

	var publicKey, wrapped, salt []byte
	o := Offer{AccountID: userID.String(), CredentialRealm: s.Realm, NextGeneration: s.NextGeneration}
	if err := tx.QueryRowContext(ctx, `
		SELECT pk.public_key, k.wrapped_private_key, k.key_derivation_salt, k.key_derivation_alg,
		       COALESCE(p.version, 0)::text, COALESCE(p.encrypted_data, ''),
		       COALESCE(g.version, 0)::text, COALESCE(g.encrypted_data, ''),
		       COALESCE(f.version, 0)::text, COALESCE(f.encrypted_data, ''),
		       COALESCE(l.version, 0)::text, COALESCE(l.encrypted_data, ''),
		       COALESCE(o.version, 0)::text, COALESCE(o.encrypted_data, '')
		FROM user_keys k
		JOIN public_keys pk ON pk.user_id = k.user_id
		LEFT JOIN user_preferences p ON p.user_id = k.user_id
		LEFT JOIN saved_gifs g ON g.user_id = k.user_id
		LEFT JOIN friend_organization f ON f.user_id = k.user_id
		LEFT JOIN link_preview_policies l ON l.user_id = k.user_id
		LEFT JOIN presence_override_preferences o ON o.user_id = k.user_id AND o.category = 'custom_text'
		WHERE k.user_id = $1`, userID,
	).Scan(&publicKey, &wrapped, &salt, &o.KeyDerivationAlg,
		&o.Preferences.Version, &o.Preferences.EncryptedData,
		&o.SavedGifs.Version, &o.SavedGifs.EncryptedData,
		&o.FriendOrganization.Version, &o.FriendOrganization.EncryptedData,
		&o.LinkPreviewPolicy.Version, &o.LinkPreviewPolicy.EncryptedData,
		&o.PresenceOverrides.Version, &o.PresenceOverrides.EncryptedData,
	); err != nil {
		return Offer{}, fmt.Errorf("read upgrade material: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return Offer{}, ErrNoAccountKey
	}
	rsaKey, ok := parsed.(*rsa.PublicKey)
	if !ok || rsaKey.N.BitLen() != 4096 {
		return Offer{}, ErrNoAccountKey
	}

	ticket := make([]byte, 32)
	if _, err := rand.Read(ticket); err != nil {
		return Offer{}, fmt.Errorf("make upgrade ticket: %w", err)
	}
	digest := TicketDigest(ticket)
	challenge, err := keys.Challenge(rsaKey, digest)
	if err != nil {
		return Offer{}, fmt.Errorf("make upgrade challenge: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM credential_upgrade_tickets WHERE user_id = $1 AND replay_marker IS NULL`, userID,
	); err != nil {
		return Offer{}, fmt.Errorf("replace upgrade tickets: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO credential_upgrade_tickets
		       (ticket_digest, user_id, credential_epoch, account_key_generation, mfa_enabled_at, expires_at)
		SELECT $1, id, credential_epoch, $2, mfa_enabled_at, NOW() + INTERVAL '5 minutes'
		FROM users WHERE id = $3`, digest[:], s.AccountKeyGeneration, userID,
	); err != nil {
		return Offer{}, fmt.Errorf("store upgrade ticket: %w", err)
	}

	b64 := base64.StdEncoding.EncodeToString
	o.Ticket, o.Challenge, o.PublicKey = b64(ticket), b64(challenge), b64(publicKey)
	o.WrappedPrivateKey, o.KeyDerivationSalt = b64(wrapped), b64(salt)
	return o, nil
}
