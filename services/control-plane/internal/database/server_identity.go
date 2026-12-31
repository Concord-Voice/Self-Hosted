package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// ServerIdentity is the one row of server_identity. It never changes.
type ServerIdentity struct {
	// CredentialRealm is the server id that split credentials are tied to.
	CredentialRealm uuid.UUID
	// SyntheticKey makes the settings of unknown email addresses.
	SyntheticKey []byte
	// PublicServiceID is the public pre-auth service identifier, distinct from
	// CredentialRealm and SyntheticKey.
	PublicServiceID uuid.UUID
}

// EnsureServerIdentity returns the server's identity and creates it on the
// first start. authorityRealm is the configured account authority's realm, or
// empty without one: a new identity then gets a random realm. It refuses that
// random realm when an account is already bound to an authority, because the
// missing setting is then a mistake and the choice could not be undone. A
// configured realm is also recorded in authority_realms, so that a later
// authority setup does not take it again.
func EnsureServerIdentity(ctx context.Context, db *sql.DB, authorityRealm string) (ServerIdentity, error) {
	realm := uuid.New()
	if authorityRealm != "" {
		var err error
		if realm, err = uuid.Parse(authorityRealm); err != nil {
			return ServerIdentity{}, fmt.Errorf("parse the authority realm: %w", err)
		}
		// Before the identity row exists: an authority setup that can read that row
		// must also see that this realm is taken.
		if _, err = db.ExecContext(ctx, `INSERT INTO authority_realms (realm_id) VALUES ($1)
			ON CONFLICT DO NOTHING`, realm); err != nil {
			return ServerIdentity{}, fmt.Errorf("record the authority realm: %w", err)
		}
	}
	id, err := readServerIdentity(ctx, db)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, err
	}

	if authorityRealm == "" {
		var bound uuid.UUID
		err = db.QueryRowContext(ctx, `SELECT realm_id FROM account_key_bindings
			WHERE status IN ('pending', 'active', 'blocked') LIMIT 1`).Scan(&bound)
		if err == nil {
			return ServerIdentity{}, fmt.Errorf("accounts are bound to authority realm %s, but ACCOUNT_AUTHORITY_URLS is not set", bound)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return ServerIdentity{}, fmt.Errorf("look for a bound authority realm: %w", err)
		}
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return ServerIdentity{}, fmt.Errorf("make the synthetic key: %w", err)
	}
	publicServiceID := uuid.New()
	// Two servers can start at once. The first insert wins and both read it.
	if _, err = db.ExecContext(ctx, `INSERT INTO server_identity (credential_realm, synthetic_key, public_service_id)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, realm, key, publicServiceID); err != nil {
		return ServerIdentity{}, fmt.Errorf("store the server identity: %w", err)
	}
	return readServerIdentity(ctx, db)
}

func readServerIdentity(ctx context.Context, db *sql.DB) (ServerIdentity, error) {
	var id ServerIdentity
	if err := db.QueryRowContext(ctx, `SELECT credential_realm, synthetic_key, public_service_id FROM server_identity`).
		Scan(&id.CredentialRealm, &id.SyntheticKey, &id.PublicServiceID); err != nil {
		return ServerIdentity{}, fmt.Errorf("read the server identity: %w", err)
	}
	return id, nil
}
