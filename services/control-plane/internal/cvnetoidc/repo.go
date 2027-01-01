package cvnetoidc

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	// ClientStatusActive allows new authorizations and token exchanges.
	ClientStatusActive = "active"
	// ClientStatusSuspended temporarily blocks authorizations and token exchanges.
	ClientStatusSuspended = "suspended"
	// ClientStatusRevoked permanently disables a relying service registration.
	ClientStatusRevoked = "revoked"
)

var (
	// ErrClientNotFound is returned when no matching relying service exists.
	ErrClientNotFound = errors.New("cvnet oidc client not found")
	// ErrClientInactive is returned when a client is suspended or revoked.
	ErrClientInactive = errors.New("cvnet oidc client is not active")
	// ErrClientRevoked is returned when attempting to reactivate a revoked client.
	ErrClientRevoked = errors.New("revoked client cannot be reactivated")
)

// Client represents a registered self-hosted relying service.
type Client struct {
	ID                  uuid.UUID
	ClientID            string
	PublicServiceID     uuid.UUID
	DisplayName         string
	ServiceOrigin       string
	RedirectPolicy      string
	AllowedRedirectURIs []string
	PairwiseSectorSalt  []byte
	AllowEmailClaim     bool
	Status              string
	RevokedAt           sql.NullTime
	RevokedReason       sql.NullString
	CreatedBy           string
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// RegisterClientInput contains operator-supplied parameters for registering a
// self-hosted relying service.
type RegisterClientInput struct {
	PublicServiceID     uuid.UUID
	DisplayName         string
	ServiceOrigin       string
	RedirectPolicy      string
	AllowedRedirectURIs []string
	AllowEmailClaim     bool
	CreatedBy           string
}

// UpdateClientInput updates mutable relying-service metadata. Identity fields
// (client_id, public_service_id, pairwise_sector_salt) are immutable.
type UpdateClientInput struct {
	ClientID            string
	DisplayName         *string
	ServiceOrigin       *string
	RedirectPolicy      *string
	AllowedRedirectURIs []string
	ReplaceRedirects    bool
	AllowEmailClaim     *bool
}

// Store persists CVNet OIDC clients and signing keys.
type Store struct {
	db      *sql.DB
	keyring *Keyring
}

// NewStore creates a Store backed by db and optional keyring (required for key ops).
func NewStore(db *sql.DB, keyring *Keyring) *Store {
	return &Store{db: db, keyring: keyring}
}

// RegisterClient creates a registered relying-service record with a fresh
// CSPRNG client_id and 32-byte immutable pairwise_sector_salt.
func (s *Store) RegisterClient(ctx context.Context, in RegisterClientInput) (*Client, error) {
	if in.PublicServiceID == uuid.Nil {
		return nil, fmt.Errorf("public_service_id is required")
	}
	if err := ValidateDisplayName(in.DisplayName); err != nil {
		return nil, err
	}
	if err := ValidateServiceOriginMetadata(in.ServiceOrigin); err != nil {
		return nil, err
	}
	policy, uris, err := validateRedirectPolicyConfig(in.RedirectPolicy, in.AllowedRedirectURIs)
	if err != nil {
		return nil, err
	}
	createdBy := strings.TrimSpace(in.CreatedBy)
	if createdBy == "" {
		createdBy = "cli"
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("generate client_id: %w", err)
	}
	salt := make([]byte, pairwiseSecretLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate pairwise_sector_salt: %w", err)
	}
	clientID := "cvrp_" + hex.EncodeToString(idBytes)

	var c Client
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO cvnet_oidc_clients (
			client_id, public_service_id, display_name, service_origin,
			redirect_policy, allowed_redirect_uris, pairwise_sector_salt,
			allow_email_claim, status, created_by
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', $9)
		RETURNING id, client_id, public_service_id, display_name, service_origin,
		          redirect_policy, allowed_redirect_uris, pairwise_sector_salt,
		          allow_email_claim, status, revoked_at, revoked_reason,
		          created_by, created_at, updated_at`,
		clientID, in.PublicServiceID, strings.TrimSpace(in.DisplayName),
		strings.TrimSpace(in.ServiceOrigin), policy, pq.Array(uris),
		salt, in.AllowEmailClaim, createdBy,
	).Scan(
		&c.ID, &c.ClientID, &c.PublicServiceID, &c.DisplayName, &c.ServiceOrigin,
		&c.RedirectPolicy, pq.Array(&c.AllowedRedirectURIs), &c.PairwiseSectorSalt,
		&c.AllowEmailClaim, &c.Status, &c.RevokedAt, &c.RevokedReason,
		&c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("insert cvnet oidc client: %w", err)
	}
	return &c, nil
}

// GetClientByClientID returns the client for clientID, or ErrClientNotFound.
func (s *Store) GetClientByClientID(ctx context.Context, clientID string) (*Client, error) {
	var c Client
	err := s.db.QueryRowContext(ctx, `
		SELECT id, client_id, public_service_id, display_name, service_origin,
		       redirect_policy, allowed_redirect_uris, pairwise_sector_salt,
		       allow_email_claim, status, revoked_at, revoked_reason,
		       created_by, created_at, updated_at
		  FROM cvnet_oidc_clients
		 WHERE client_id = $1`,
		strings.TrimSpace(clientID),
	).Scan(
		&c.ID, &c.ClientID, &c.PublicServiceID, &c.DisplayName, &c.ServiceOrigin,
		&c.RedirectPolicy, pq.Array(&c.AllowedRedirectURIs), &c.PairwiseSectorSalt,
		&c.AllowEmailClaim, &c.Status, &c.RevokedAt, &c.RevokedReason,
		&c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrClientNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lookup cvnet oidc client: %w", err)
	}
	return &c, nil
}

// ListClients returns all registered relying services ordered by created_at DESC.
func (s *Store) ListClients(ctx context.Context) ([]Client, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, client_id, public_service_id, display_name, service_origin,
		       redirect_policy, allowed_redirect_uris, pairwise_sector_salt,
		       allow_email_claim, status, revoked_at, revoked_reason,
		       created_by, created_at, updated_at
		  FROM cvnet_oidc_clients
		 ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list cvnet oidc clients: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []Client{}
	for rows.Next() {
		var c Client
		if err := rows.Scan(
			&c.ID, &c.ClientID, &c.PublicServiceID, &c.DisplayName, &c.ServiceOrigin,
			&c.RedirectPolicy, pq.Array(&c.AllowedRedirectURIs), &c.PairwiseSectorSalt,
			&c.AllowEmailClaim, &c.Status, &c.RevokedAt, &c.RevokedReason,
			&c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan cvnet oidc client: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cvnet oidc clients: %w", err)
	}
	return out, nil
}

// UpdateClient applies validated metadata updates to an existing client.
func (s *Store) UpdateClient(ctx context.Context, in UpdateClientInput) (*Client, error) {
	current, err := s.GetClientByClientID(ctx, in.ClientID)
	if err != nil {
		return nil, err
	}
	displayName := current.DisplayName
	if in.DisplayName != nil {
		if err := ValidateDisplayName(*in.DisplayName); err != nil {
			return nil, err
		}
		displayName = strings.TrimSpace(*in.DisplayName)
	}
	origin := current.ServiceOrigin
	if in.ServiceOrigin != nil {
		if err := ValidateServiceOriginMetadata(*in.ServiceOrigin); err != nil {
			return nil, err
		}
		origin = strings.TrimSpace(*in.ServiceOrigin)
	}
	policy := current.RedirectPolicy
	if in.RedirectPolicy != nil {
		policy = *in.RedirectPolicy
	}
	uris := current.AllowedRedirectURIs
	if in.ReplaceRedirects {
		uris = in.AllowedRedirectURIs
	}
	policy, uris, err = validateRedirectPolicyConfig(policy, uris)
	if err != nil {
		return nil, err
	}
	allowEmail := current.AllowEmailClaim
	if in.AllowEmailClaim != nil {
		allowEmail = *in.AllowEmailClaim
	}

	var updated Client
	err = s.db.QueryRowContext(ctx, `
		UPDATE cvnet_oidc_clients
		   SET display_name = $2,
		       service_origin = $3,
		       redirect_policy = $4,
		       allowed_redirect_uris = $5,
		       allow_email_claim = $6,
		       updated_at = NOW()
		 WHERE client_id = $1
		RETURNING id, client_id, public_service_id, display_name, service_origin,
		          redirect_policy, allowed_redirect_uris, pairwise_sector_salt,
		          allow_email_claim, status, revoked_at, revoked_reason,
		          created_by, created_at, updated_at`,
		current.ClientID, displayName, origin, policy, pq.Array(uris), allowEmail,
	).Scan(
		&updated.ID, &updated.ClientID, &updated.PublicServiceID, &updated.DisplayName, &updated.ServiceOrigin,
		&updated.RedirectPolicy, pq.Array(&updated.AllowedRedirectURIs), &updated.PairwiseSectorSalt,
		&updated.AllowEmailClaim, &updated.Status, &updated.RevokedAt, &updated.RevokedReason,
		&updated.CreatedBy, &updated.CreatedAt, &updated.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("update cvnet oidc client: %w", err)
	}
	return &updated, nil
}

// SetClientStatus transitions a client between active, suspended, and revoked.
// Revoked clients cannot be reactivated.
func (s *Store) SetClientStatus(ctx context.Context, clientID, status, reason string) (*Client, error) {
	if status != ClientStatusActive && status != ClientStatusSuspended && status != ClientStatusRevoked {
		return nil, fmt.Errorf("invalid client status %q", status)
	}
	current, err := s.GetClientByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if current.Status == ClientStatusRevoked && status != ClientStatusRevoked {
		return nil, fmt.Errorf("revoked client cannot be reactivated")
	}

	var revokedAt any
	var revokedReason any
	if status == ClientStatusRevoked {
		revokedAt = time.Now().UTC()
		if trimmed := strings.TrimSpace(reason); trimmed != "" {
			revokedReason = trimmed
		}
	}

	var updated Client
	err = s.db.QueryRowContext(ctx, `
		UPDATE cvnet_oidc_clients
		   SET status = $2,
		       revoked_at = $3,
		       revoked_reason = $4,
		       updated_at = NOW()
		 WHERE client_id = $1
		   AND ($2 = 'revoked' OR status <> 'revoked')
		RETURNING id, client_id, public_service_id, display_name, service_origin,
		          redirect_policy, allowed_redirect_uris, pairwise_sector_salt,
		          allow_email_claim, status, revoked_at, revoked_reason,
		          created_by, created_at, updated_at`,
		current.ClientID, status, revokedAt, revokedReason,
	).Scan(
		&updated.ID, &updated.ClientID, &updated.PublicServiceID, &updated.DisplayName, &updated.ServiceOrigin,
		&updated.RedirectPolicy, pq.Array(&updated.AllowedRedirectURIs), &updated.PairwiseSectorSalt,
		&updated.AllowEmailClaim, &updated.Status, &updated.RevokedAt, &updated.RevokedReason,
		&updated.CreatedBy, &updated.CreatedAt, &updated.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		if _, checkErr := s.GetClientByClientID(ctx, current.ClientID); errors.Is(checkErr, ErrClientNotFound) {
			return nil, ErrClientNotFound
		}
		return nil, ErrClientRevoked
	}
	if err != nil {
		return nil, fmt.Errorf("update cvnet oidc client status: %w", err)
	}
	return &updated, nil
}

func validateRedirectPolicyConfig(policy string, uris []string) (string, []string, error) {
	trimmed := strings.TrimSpace(policy)
	if trimmed == "" {
		trimmed = RedirectPolicyLoopbackOnly
	}
	switch trimmed {
	case RedirectPolicyLoopbackOnly:
		if len(uris) > 0 {
			return "", nil, fmt.Errorf("allowed_redirect_uris must be empty for loopback_only policy")
		}
		return trimmed, []string{}, nil
	case RedirectPolicyExplicit:
		if len(uris) == 0 {
			return "", nil, fmt.Errorf("at least one redirect uri is required for explicit policy")
		}
		clean := make([]string, 0, len(uris))
		for _, uri := range uris {
			u := strings.TrimSpace(uri)
			if err := ValidateExplicitRedirectURI(u); err != nil {
				return "", nil, err
			}
			clean = append(clean, u)
		}
		return trimmed, clean, nil
	default:
		return "", nil, fmt.Errorf("invalid redirect policy %q", trimmed)
	}
}
