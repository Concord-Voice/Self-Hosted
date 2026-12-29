package serviceinvites

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"
)

// Service orchestrates one-time self-hosted service admission invites.
type Service struct {
	db        *sql.DB
	repo      *Repo
	serviceID uuid.UUID
}

// NewService constructs a Service bound to the immutable public_service_id.
func NewService(db *sql.DB, serviceID uuid.UUID) *Service {
	return &Service{
		db:        db,
		repo:      NewRepo(db),
		serviceID: serviceID,
	}
}

// ServiceID returns the bound public service ID.
func (s *Service) ServiceID() uuid.UUID {
	return s.serviceID
}

// ValidateEnvelope validates a submitted invite code format and service binding without DB I/O.
func (s *Service) ValidateEnvelope(raw string) (*ParsedCode, error) {
	return ParseCode(raw, s.serviceID)
}

// Issue creates a new CSPRNG-backed invite bound to this service.
// owner_bootstrap invites are restricted to host-shell CLI callers.
func (s *Service) Issue(ctx context.Context, req IssueRequest) (*IssuedInvite, error) {
	if req.Kind == "" {
		req.Kind = KindMember
	}
	if req.Kind == KindOwnerBootstrap && req.Actor.Via != ViaCLI {
		return nil, ErrForbidden
	}
	if req.TTL == 0 {
		req.TTL = DefaultTTL
	}
	if req.TTL < MinTTL || req.TTL > MaxTTL {
		return nil, ErrInvalidRequest
	}
	code, digest, err := GenerateCode(s.serviceID, req.Kind)
	if err != nil {
		return nil, err
	}
	hint, err := GenerateCodeHint()
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().UTC().Add(req.TTL)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	summary, err := s.repo.InsertInvite(ctx, tx, s.serviceID, digest, hint, req, expiresAt)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &IssuedInvite{Summary: summary, Code: code}, nil
}

// List returns safe invite summaries (never secrets or digests).
func (s *Service) List(ctx context.Context, limit int) ([]InviteSummary, error) {
	return s.repo.List(ctx, s.serviceID, limit)
}

// Revoke revokes a non-terminal invite.
func (s *Service) Revoke(ctx context.Context, inviteID uuid.UUID, actor Actor) (InviteSummary, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return InviteSummary{}, err
	}
	defer func() { _ = tx.Rollback() }()
	summary, err := s.repo.RevokeTx(ctx, tx, s.serviceID, inviteID, actor)
	if err != nil {
		return InviteSummary{}, err
	}
	if err := tx.Commit(); err != nil {
		return InviteSummary{}, err
	}
	return summary, nil
}

// HasInviteAuthority checks `service_roles` for owner/admin invite issuance authority.
func (s *Service) HasInviteAuthority(ctx context.Context, userID uuid.UUID) (bool, Role, error) {
	return s.repo.HasInviteAuthority(ctx, userID)
}

// GrantRole assigns a service role (CLI/operator path).
func (s *Service) GrantRole(ctx context.Context, req GrantRoleRequest) error {
	return s.repo.GrantRole(ctx, req)
}

// RevokeRole removes a service role (CLI/operator path).
func (s *Service) RevokeRole(ctx context.Context, userID uuid.UUID) (bool, error) {
	return s.repo.RevokeRole(ctx, userID)
}

// ReserveTx atomically reserves an invite inside an existing transaction.
func (s *Service) ReserveTx(ctx context.Context, tx *sql.Tx, in ReserveInput) (uuid.UUID, error) {
	parsed, err := s.ValidateEnvelope(in.Code)
	if err != nil {
		return uuid.Nil, err
	}
	return s.repo.ReserveTx(ctx, tx, s.serviceID, parsed, in)
}

// Reserve reserves an invite in its own transaction (used by SSO initiate).
func (s *Service) Reserve(ctx context.Context, in ReserveInput) (uuid.UUID, error) {
	parsed, err := s.ValidateEnvelope(in.Code)
	if err != nil {
		return uuid.Nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { _ = tx.Rollback() }()
	id, err := s.repo.ReserveTx(ctx, tx, s.serviceID, parsed, in)
	if err != nil {
		return uuid.Nil, err
	}
	if err := tx.Commit(); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// RebindReservationTx re-binds a live reservation to a new owner digest inside tx.
func (s *Service) RebindReservationTx(ctx context.Context, tx *sql.Tx, oldOwnerDigest, newOwnerDigest []byte, newExpiresAt time.Time) (bool, error) {
	return s.repo.RebindReservationTx(ctx, tx, oldOwnerDigest, newOwnerDigest, newExpiresAt)
}

// ReleaseByOwnerDigest releases any reserved invite bound to ownerDigest using the pool.
func (s *Service) ReleaseByOwnerDigest(ctx context.Context, ownerDigest []byte) error {
	return s.repo.ReleaseByOwnerDigest(ctx, s.db, ownerDigest)
}

// ReleaseByOwnerDigestTx releases any reserved invite bound to ownerDigest inside tx.
func (s *Service) ReleaseByOwnerDigestTx(ctx context.Context, tx *sql.Tx, ownerDigest []byte) error {
	return s.repo.ReleaseByOwnerDigest(ctx, tx, ownerDigest)
}

// ReleaseReservation releases a specific reservation ID matching ownerDigest.
func (s *Service) ReleaseReservation(ctx context.Context, reservationID uuid.UUID, ownerDigest []byte) error {
	return s.repo.ReleaseReservation(ctx, reservationID, ownerDigest)
}

// ConsumeReservationTx atomically consumes a reserved invite inside tx.
func (s *Service) ConsumeReservationTx(ctx context.Context, tx *sql.Tx, in ConsumeInput) (InviteKind, error) {
	return s.repo.ConsumeReservationTx(ctx, tx, s.serviceID, in)
}

// SweepExpiredReservations releases expired reservations back to active.
func (s *Service) SweepExpiredReservations(ctx context.Context) (int64, error) {
	return s.repo.SweepExpiredReservations(ctx)
}
