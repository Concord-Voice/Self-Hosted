package cvnetoidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

const (
	// SigningAlgES384 is the only signing algorithm minted by the CVNet OIDC OP.
	SigningAlgES384 = "ES384"

	// KeyStatusStaged publishes a key in JWKS before activating it for signing.
	KeyStatusStaged = "staged"
	// KeyStatusActive identifies the single key signing new ID tokens.
	KeyStatusActive = "active"
	// KeyStatusVerifyOnly keeps a retired key published for verifying in-flight tokens.
	KeyStatusVerifyOnly = "verify_only"
	// KeyStatusRevoked removes a key from JWKS and prevents signing.
	KeyStatusRevoked = "revoked"
)

// ErrNoActiveSigningKey is returned when no active ES384 signing key exists.
var ErrNoActiveSigningKey = errors.New("cvnet oidc no active signing key")

// SigningKeyMetadata describes one key row without private key material.
type SigningKeyMetadata struct {
	ID          uuid.UUID
	KID         string
	Alg         string
	KEKVersion  int
	Status      string
	ActivatedAt sql.NullTime
	RetiredAt   sql.NullTime
	RevokedAt   sql.NullTime
	CreatedAt   time.Time
}

// ActiveKey holds the decrypted ECDSA P-384 signing key ready for JWS signing.
type ActiveKey struct {
	KID        string
	Alg        string
	PrivateKey *ecdsa.PrivateKey
}

type generatedKey struct {
	kid     string
	pubJSON []byte
	enc     []byte
	nonce   []byte
	kekVer  int
}

func (s *Store) generateWrappedKey() (*generatedKey, error) {
	if s.keyring == nil {
		return nil, fmt.Errorf("cvnet oidc keyring is required")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate p384 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal pkcs8 key: %w", err)
	}
	kidBytes := make([]byte, 12)
	if _, err := rand.Read(kidBytes); err != nil {
		return nil, fmt.Errorf("generate kid: %w", err)
	}
	kid := "cvk_" + hex.EncodeToString(kidBytes)
	pubJWK := jose.JSONWebKey{
		Key:       &priv.PublicKey,
		KeyID:     kid,
		Algorithm: SigningAlgES384,
		Use:       "sig",
	}
	pubJSON, err := json.Marshal(pubJWK)
	if err != nil {
		return nil, fmt.Errorf("marshal public jwk: %w", err)
	}
	enc, nonce, kekVer, err := s.keyring.Seal(kid, SigningAlgES384, der)
	if err != nil {
		return nil, err
	}
	return &generatedKey{kid: kid, pubJSON: pubJSON, enc: enc, nonce: nonce, kekVer: kekVer}, nil
}

// StageKey generates a new ES384 keypair and inserts it as 'staged' so relying
// parties can cache the public JWK before PromoteKey activates signing.
func (s *Store) StageKey(ctx context.Context) (*SigningKeyMetadata, error) {
	gk, err := s.generateWrappedKey()
	if err != nil {
		return nil, err
	}
	var m SigningKeyMetadata
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO cvnet_oidc_signing_keys (
			kid, alg, public_jwk, private_key_enc, private_key_nonce, kek_version, status
		)
		VALUES ($1, $2, $3, $4, $5, $6, 'staged')
		RETURNING id, kid, alg, kek_version, status, activated_at, retired_at, revoked_at, created_at`,
		gk.kid, SigningAlgES384, gk.pubJSON, gk.enc, gk.nonce, gk.kekVer,
	).Scan(&m.ID, &m.KID, &m.Alg, &m.KEKVersion, &m.Status, &m.ActivatedAt, &m.RetiredAt, &m.RevokedAt, &m.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("stage signing key: %w", err)
	}
	return &m, nil
}

// PromoteKey atomically demotes the current active key to verify_only and
// promotes a staged key to active.
func (s *Store) PromoteKey(ctx context.Context, kid string) (*SigningKeyMetadata, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin promote tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('cvnet_oidc_signing_keys'))`); err != nil {
		return nil, fmt.Errorf("lock signing keys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE cvnet_oidc_signing_keys
		   SET status = 'verify_only', retired_at = NOW()
		 WHERE status = 'active'`); err != nil {
		return nil, fmt.Errorf("demote active key: %w", err)
	}
	var m SigningKeyMetadata
	err = tx.QueryRowContext(ctx, `
		UPDATE cvnet_oidc_signing_keys
		   SET status = 'active', activated_at = NOW()
		 WHERE kid = $1 AND status = 'staged'
		RETURNING id, kid, alg, kek_version, status, activated_at, retired_at, revoked_at, created_at`,
		kid,
	).Scan(&m.ID, &m.KID, &m.Alg, &m.KEKVersion, &m.Status, &m.ActivatedAt, &m.RetiredAt, &m.RevokedAt, &m.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("staged signing key %q not found", kid)
	}
	if err != nil {
		return nil, fmt.Errorf("promote staged key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit promote tx: %w", err)
	}
	return &m, nil
}

// RotateKey generates a fresh ES384 keypair, demotes any active key to
// verify_only, and activates the new key in one transaction.
func (s *Store) RotateKey(ctx context.Context) (*SigningKeyMetadata, error) {
	gk, err := s.generateWrappedKey()
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin rotate tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('cvnet_oidc_signing_keys'))`); err != nil {
		return nil, fmt.Errorf("lock signing keys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE cvnet_oidc_signing_keys
		   SET status = 'verify_only', retired_at = NOW()
		 WHERE status = 'active'`); err != nil {
		return nil, fmt.Errorf("demote active key: %w", err)
	}
	var m SigningKeyMetadata
	err = tx.QueryRowContext(ctx, `
		INSERT INTO cvnet_oidc_signing_keys (
			kid, alg, public_jwk, private_key_enc, private_key_nonce, kek_version, status, activated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, 'active', NOW())
		RETURNING id, kid, alg, kek_version, status, activated_at, retired_at, revoked_at, created_at`,
		gk.kid, SigningAlgES384, gk.pubJSON, gk.enc, gk.nonce, gk.kekVer,
	).Scan(&m.ID, &m.KID, &m.Alg, &m.KEKVersion, &m.Status, &m.ActivatedAt, &m.RetiredAt, &m.RevokedAt, &m.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("insert active key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit rotate tx: %w", err)
	}
	return &m, nil
}

// RevokeKey marks a signing key revoked, removing it from JWKS. Refuses to
// revoke the sole active key unless force is true.
func (s *Store) RevokeKey(ctx context.Context, kid string, force bool) (*SigningKeyMetadata, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin revoke tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var status string
	if err := tx.QueryRowContext(ctx,
		`SELECT status FROM cvnet_oidc_signing_keys WHERE kid = $1 FOR UPDATE`, kid,
	).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("signing key %q not found", kid)
		}
		return nil, fmt.Errorf("lookup signing key: %w", err)
	}
	if status == KeyStatusActive && !force {
		return nil, fmt.Errorf("refusing to revoke active key without --force")
	}
	var m SigningKeyMetadata
	err = tx.QueryRowContext(ctx, `
		UPDATE cvnet_oidc_signing_keys
		   SET status = 'revoked', revoked_at = NOW()
		 WHERE kid = $1
		RETURNING id, kid, alg, kek_version, status, activated_at, retired_at, revoked_at, created_at`,
		kid,
	).Scan(&m.ID, &m.KID, &m.Alg, &m.KEKVersion, &m.Status, &m.ActivatedAt, &m.RetiredAt, &m.RevokedAt, &m.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("revoke signing key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit revoke tx: %w", err)
	}
	return &m, nil
}

// ListKeys lists metadata for all signing keys without exposing private bytes.
func (s *Store) ListKeys(ctx context.Context) ([]SigningKeyMetadata, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, kid, alg, kek_version, status, activated_at, retired_at, revoked_at, created_at
		  FROM cvnet_oidc_signing_keys
		 ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list signing keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []SigningKeyMetadata{}
	for rows.Next() {
		var m SigningKeyMetadata
		if err := rows.Scan(&m.ID, &m.KID, &m.Alg, &m.KEKVersion, &m.Status, &m.ActivatedAt, &m.RetiredAt, &m.RevokedAt, &m.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan signing key: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate signing keys: %w", err)
	}
	return out, nil
}

// ActiveSigningKey loads and decrypts the active ES384 signing key.
func (s *Store) ActiveSigningKey(ctx context.Context) (*ActiveKey, error) {
	var kid, alg string
	var enc, nonce []byte
	var kekVer int
	err := s.db.QueryRowContext(ctx, `
		SELECT kid, alg, private_key_enc, private_key_nonce, kek_version
		  FROM cvnet_oidc_signing_keys
		 WHERE status = 'active'
		 LIMIT 1`,
	).Scan(&kid, &alg, &enc, &nonce, &kekVer)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoActiveSigningKey
	}
	if err != nil {
		return nil, fmt.Errorf("load active signing key: %w", err)
	}
	der, err := s.keyring.Open(kid, alg, kekVer, enc, nonce)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse pkcs8 signing key: %w", err)
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P384() {
		return nil, fmt.Errorf("active signing key is not ECDSA P-384")
	}
	return &ActiveKey{KID: kid, Alg: alg, PrivateKey: ecKey}, nil
}

// PublicJWKS returns the RFC 7517 JWK set containing staged, active, and
// verify_only keys. Revoked keys and private key fields are never included.
func (s *Store) PublicJWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT public_jwk
		  FROM cvnet_oidc_signing_keys
		 WHERE status IN ('staged', 'active', 'verify_only')
		 ORDER BY created_at DESC`)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("load public jwks: %w", err)
	}
	defer func() { _ = rows.Close() }()

	keys := []jose.JSONWebKey{}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return jose.JSONWebKeySet{}, fmt.Errorf("scan public jwk: %w", err)
		}
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(raw, &jwk); err != nil || !jwk.IsPublic() {
			return jose.JSONWebKeySet{}, fmt.Errorf("invalid public jwk stored")
		}
		keys = append(keys, jwk)
	}
	if err := rows.Err(); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("iterate public jwks: %w", err)
	}
	return jose.JSONWebKeySet{Keys: keys}, nil
}

// IDTokenClaims contains the minimal, consented claims signed into a CVNet
// OIDC id_token. Ordinary CVNet tokens/keys/memberships are never included.
type IDTokenClaims struct {
	Issuer        string `json:"iss"`
	Subject       string `json:"sub"`
	Audience      string `json:"aud"`
	IssuedAt      int64  `json:"iat"`
	ExpiresAt     int64  `json:"exp"`
	AuthTime      int64  `json:"auth_time"`
	Nonce         string `json:"nonce"`
	JTI           string `json:"jti"`
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
}

// SignIDToken serializes claims as a compact ES384 JWS signed by activeKey.
func SignIDToken(activeKey *ActiveKey, claims IDTokenClaims) (string, error) {
	if activeKey == nil || activeKey.PrivateKey == nil {
		return "", ErrNoActiveSigningKey
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal id_token claims: %w", err)
	}
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", activeKey.KID)
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES384,
		Key:       activeKey.PrivateKey,
	}, opts)
	if err != nil {
		return "", fmt.Errorf("init es384 signer: %w", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("sign id_token: %w", err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("serialize id_token: %w", err)
	}
	return compact, nil
}
