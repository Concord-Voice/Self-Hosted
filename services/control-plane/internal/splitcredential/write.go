package splitcredential

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// LegacyAlg is the only key derivation that a legacy write may store.
const LegacyAlg = "argon2id"

const legacyProtocol = "legacy"

var (
	// ErrStale means that the credential or the account key changed after the
	// client read them.
	ErrStale = errors.New("credential changed since it was read")
	// ErrUpgradeRequired means that a legacy account must first go through the
	// credential upgrade.
	ErrUpgradeRequired = errors.New("credential upgrade required")
	// ErrClientUpdate means that the client sent a legacy write for a split
	// account.
	ErrClientUpdate = errors.New("split account needs a credential descriptor")
)

// State is what a client needs to build an account's next credential.
type State struct {
	Protocol       string `json:"protocol"`
	Descriptor     string `json:"descriptor,omitempty"`
	NextGeneration int64  `json:"next_generation"`
	// AccountKeyGeneration is 0 when the account does not have exactly one
	// public key, and no descriptor can then be written.
	AccountKeyGeneration int64 `json:"account_key_generation"`

	// Realm is the server id that a new descriptor names. A legacy account has
	// no descriptor to read it from.
	Realm string `json:"realm"`
}

// Querier is a *sql.DB or a *sql.Tx.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Read returns the account's credential state.
func Read(ctx context.Context, q Querier, userID uuid.UUID) (State, error) {
	var s State
	err := q.QueryRowContext(ctx, `
		SELECT u.credential_protocol, COALESCE(u.credential_descriptor, ''), u.credential_generation + 1,
		       COALESCE((SELECT MAX(key_version) FROM public_keys WHERE user_id = u.id HAVING COUNT(*) = 1), 0),
		       COALESCE((SELECT credential_realm::text FROM server_identity), '')
		FROM users u WHERE u.id = $1`, userID,
	).Scan(&s.Protocol, &s.Descriptor, &s.NextGeneration, &s.AccountKeyGeneration, &s.Realm)
	if err != nil {
		return State{}, fmt.Errorf("read credential state: %w", err)
	}
	return s, nil
}

// Initial is the protocol and the generation of a new account's credential.
type Initial struct {
	Protocol   string
	Generation int64
}

// New returns what the INSERT of a new account stores beside its descriptor,
// which CheckNew has accepted. An empty one makes a legacy account.
func New(descriptor string) Initial {
	if descriptor == "" {
		return Initial{Protocol: legacyProtocol}
	}
	return Initial{Protocol: Protocol, Generation: 1}
}

// CheckNew checks the credential fields of a sign-up.
func CheckNew(ctx context.Context, q Querier, descriptor, alg string, salt []byte) error {
	if descriptor == "" {
		if alg != "" && alg != LegacyAlg {
			return ErrInvalid
		}
		return nil
	}
	var realm string
	if err := q.QueryRowContext(ctx, `SELECT credential_realm::text FROM server_identity`).Scan(&realm); err != nil {
		return fmt.Errorf("read credential realm: %w", err)
	}
	d, err := ParseDescriptor(descriptor, realm)
	if err != nil {
		return err
	}
	if d.Generation != 1 || alg != Protocol || !bytes.Equal(salt, d.Salt[:]) {
		return ErrInvalid
	}
	return nil
}

// Change is one write of an existing account's credential.
type Change struct {
	// Descriptor is empty in a legacy write.
	Descriptor string
	// AccountKeyGeneration is the one the client read beside the generation.
	AccountKeyGeneration int64
	// PasswordHash is the hash of auth beside a descriptor, else of the raw
	// password. It is empty in a legacy write that keeps the password.
	PasswordHash string
	// KeyDerivationAlg and KeyDerivationSalt are what the caller stores in
	// user_keys.
	KeyDerivationAlg  string
	KeyDerivationSalt []byte
	// FromLegacy lets a descriptor move a legacy account to the split
	// credential. Only a caller that proved the account another way sets it.
	FromLegacy bool
}

// Check answers what WriteTx would refuse now, so that a caller can refuse
// before it spends a second factor. WriteTx checks again under the row lock.
func Check(ctx context.Context, q Querier, userID uuid.UUID, c Change) error {
	_, err := check(ctx, q, userID, c)
	return err
}

// check returns the generation of the change's descriptor, or 0 for a legacy
// write.
func check(ctx context.Context, q Querier, userID uuid.UUID, c Change) (int64, error) {
	s, err := Read(ctx, q, userID)
	if err != nil {
		return 0, err
	}
	if c.Descriptor == "" {
		switch {
		case s.Protocol != legacyProtocol:
			return 0, ErrClientUpdate
		case c.KeyDerivationAlg != LegacyAlg:
			return 0, ErrInvalid
		}
		return 0, nil
	}
	d, err := ParseDescriptor(c.Descriptor, s.Realm)
	if err != nil {
		return 0, err
	}
	switch {
	case c.PasswordHash == "" || c.KeyDerivationAlg != Protocol || !bytes.Equal(c.KeyDerivationSalt, d.Salt[:]):
		return 0, ErrInvalid
	case s.Protocol == legacyProtocol && !c.FromLegacy:
		return 0, ErrUpgradeRequired
	case d.Generation != s.NextGeneration || s.AccountKeyGeneration == 0 || c.AccountKeyGeneration != s.AccountKeyGeneration: // pragma: allowlist secret
		return 0, ErrStale
	}
	return d.Generation, nil
}

// WriteTx is the only writer of an existing account's password hash. The caller
// holds the users row lock and runs it before it writes public_keys.
func WriteTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, c Change) error {
	generation, err := check(ctx, tx, userID, c)
	if err != nil {
		return err
	}
	if c.Descriptor == "" {
		if c.PasswordHash == "" {
			return nil
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`, c.PasswordHash, userID,
		); err != nil {
			return fmt.Errorf("write password hash: %w", err)
		}
		return nil
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET password_hash = $1, credential_protocol = $2, credential_descriptor = $3,
		       credential_generation = $4, updated_at = NOW()
		WHERE id = $5`,
		c.PasswordHash, Protocol, c.Descriptor, generation, userID,
	); err != nil {
		return fmt.Errorf("write split credential: %w", err)
	}
	return nil
}
