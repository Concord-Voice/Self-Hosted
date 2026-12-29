package serviceinvites

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Repo owns all PostgreSQL persistence for service_invites and service_roles.
type Repo struct {
	db *sql.DB
}

// NewRepo constructs a Repo backed by db.
func NewRepo(db *sql.DB) *Repo {
	return &Repo{db: db}
}

func nullableUUID(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return *id
}

func nullableNote(note string) any {
	trimmed := strings.TrimSpace(note)
	if trimmed == "" {
		return nil
	}
	if utf8.RuneCountInString(trimmed) > MaxNoteLength {
		runes := []rune(trimmed)
		trimmed = string(runes[:MaxNoteLength])
	}
	return trimmed
}

func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}

func scanSummary(row interface{ Scan(dest ...any) error }) (InviteSummary, error) {
	var s InviteSummary
	var note, consumedVia, revokedVia, resKind sql.NullString
	var consumedAt, revokedAt sql.NullTime
	var consumedBy uuid.NullUUID
	err := row.Scan(
		&s.ID,
		&s.CodeHint,
		&s.InviteKind,
		&note,
		&s.Status,
		&s.ExpiresAt,
		&s.IssuedVia,
		&consumedAt,
		&consumedBy,
		&consumedVia,
		&revokedAt,
		&revokedVia,
		&resKind,
		&s.CreatedAt,
	)
	if err != nil {
		return InviteSummary{}, err
	}
	if note.Valid {
		s.Note = &note.String
	}
	if consumedAt.Valid {
		t := consumedAt.Time
		s.ConsumedAt = &t
	}
	if consumedBy.Valid {
		id := consumedBy.UUID
		s.ConsumedByUser = &id
	}
	if consumedVia.Valid {
		s.ConsumedVia = &consumedVia.String
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		s.RevokedAt = &t
	}
	if revokedVia.Valid {
		s.RevokedVia = &revokedVia.String
	}
	if resKind.Valid {
		s.ReservationKind = &resKind.String
	}
	return s, nil
}

// InsertInvite persists a newly generated invite inside tx.
func (r *Repo) InsertInvite(ctx context.Context, tx *sql.Tx, serviceID uuid.UUID, digest []byte, hint string, req IssueRequest, expiresAt time.Time) (InviteSummary, error) {
	var activeCount int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM service_invites WHERE public_service_id = $1 AND status IN ('active', 'reserved') AND expires_at > NOW()`,
		serviceID,
	).Scan(&activeCount); err != nil {
		return InviteSummary{}, err
	}
	if activeCount >= MaxActiveInvites {
		return InviteSummary{}, ErrTooManyActiveInvites
	}
	if req.Kind == KindOwnerBootstrap {
		var ownerExists bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM service_roles WHERE role = 'owner')`,
		).Scan(&ownerExists); err != nil {
			return InviteSummary{}, err
		}
		if ownerExists {
			return InviteSummary{}, ErrOwnerExists
		}
	}

	row := tx.QueryRowContext(ctx,
		`INSERT INTO service_invites (
			public_service_id, invite_kind, code_digest, code_hint, note,
			status, expires_at, issued_by_user_id, issued_by_admin_id, issued_via
		) VALUES ($1, $2, $3, $4, $5, 'active', $6, $7, $8, $9)
		RETURNING id, code_hint, invite_kind, note, status, expires_at, issued_via,
		          consumed_at, consumed_by_user_id, consumed_via,
		          revoked_at, revoked_via, reservation_kind, created_at`,
		serviceID, req.Kind, digest, hint, nullableNote(req.Note),
		expiresAt, nullableUUID(req.Actor.UserID), nullableUUID(req.Actor.AdminID), req.Actor.Via,
	)
	summary, err := scanSummary(row)
	if err != nil {
		if isUniqueViolation(err) {
			return InviteSummary{}, ErrInvalidRequest
		}
		return InviteSummary{}, err
	}
	return summary, nil
}

// List returns recent invites (safe summary fields only, never secret or digest).
func (r *Repo) List(ctx context.Context, serviceID uuid.UUID, limit int) ([]InviteSummary, error) {
	if limit <= 0 || limit > MaxListLimit {
		limit = DefaultListLimit
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, code_hint, invite_kind, note, status, expires_at, issued_via,
		        consumed_at, consumed_by_user_id, consumed_via,
		        revoked_at, revoked_via, reservation_kind, created_at
		   FROM service_invites
		  WHERE public_service_id = $1
		  ORDER BY created_at DESC
		  LIMIT $2`,
		serviceID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]InviteSummary, 0)
	for rows.Next() {
		s, err := scanSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// RevokeTx transitions an active or reserved invite to revoked inside tx.
func (r *Repo) RevokeTx(ctx context.Context, tx *sql.Tx, serviceID, inviteID uuid.UUID, actor Actor) (InviteSummary, error) {
	var currentStatus string
	err := tx.QueryRowContext(ctx,
		`SELECT status FROM service_invites WHERE id = $1 AND public_service_id = $2 FOR UPDATE`,
		inviteID, serviceID,
	).Scan(&currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return InviteSummary{}, ErrNotFound
	}
	if err != nil {
		return InviteSummary{}, err
	}
	if currentStatus == string(StatusConsumed) || currentStatus == string(StatusRevoked) {
		return InviteSummary{}, ErrAlreadyTerminal
	}

	row := tx.QueryRowContext(ctx,
		`UPDATE service_invites
		    SET status = 'revoked',
		        reservation_id = NULL,
		        reservation_kind = NULL,
		        reservation_owner_digest = NULL,
		        reserved_at = NULL,
		        reservation_expires_at = NULL,
		        revoked_at = NOW(),
		        revoked_by_user_id = $3,
		        revoked_by_admin_id = $4,
		        revoked_via = $5,
		        updated_at = NOW()
		  WHERE id = $1 AND public_service_id = $2
		  RETURNING id, code_hint, invite_kind, note, status, expires_at, issued_via,
		            consumed_at, consumed_by_user_id, consumed_via,
		            revoked_at, revoked_via, reservation_kind, created_at`,
		inviteID, serviceID, nullableUUID(actor.UserID), nullableUUID(actor.AdminID), actor.Via,
	)
	return scanSummary(row)
}

// HasInviteAuthority checks `service_roles` only (never community RBAC).
func (r *Repo) HasInviteAuthority(ctx context.Context, userID uuid.UUID) (bool, Role, error) {
	var role string
	err := r.db.QueryRowContext(ctx,
		`SELECT role FROM service_roles WHERE user_id = $1`,
		userID,
	).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	return role == string(RoleOwner) || role == string(RoleAdmin), Role(role), nil
}

// GrantRole upserts a service_roles entry. Fails closed if granting owner when another owner exists.
func (r *Repo) GrantRole(ctx context.Context, req GrantRoleRequest) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO service_roles (user_id, role, granted_via, granted_by_user_id, granted_by_admin_id)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (user_id) DO UPDATE
		    SET role = EXCLUDED.role,
		        granted_via = EXCLUDED.granted_via,
		        granted_by_user_id = EXCLUDED.granted_by_user_id,
		        granted_by_admin_id = EXCLUDED.granted_by_admin_id,
		        updated_at = NOW()`,
		req.UserID, req.Role, req.GrantedVia, nullableUUID(req.GrantedByUserID), nullableUUID(req.GrantedByAdmin),
	)
	if isUniqueViolation(err) {
		return ErrOwnerExists
	}
	return err
}

// RevokeRole removes a user's service_roles entry.
func (r *Repo) RevokeRole(ctx context.Context, userID uuid.UUID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM service_roles WHERE user_id = $1`, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

type lockedInvite struct {
	id                   uuid.UUID
	kind                 InviteKind
	storedDigest         []byte
	status               string
	expiresAt            time.Time
	reservationExpiresAt sql.NullTime
	reservationCount     int
	revokedAt            sql.NullTime
	consumedAt           sql.NullTime
}

func canReserveLocked(row lockedInvite, now time.Time) bool {
	if row.revokedAt.Valid || row.consumedAt.Valid {
		return false
	}
	if !row.expiresAt.After(now) {
		return false
	}
	if row.reservationCount >= MaxInviteReservations {
		return false
	}
	if row.status == string(StatusActive) {
		return true
	}
	return row.status == string(StatusReserved) && row.reservationExpiresAt.Valid && !row.reservationExpiresAt.Time.After(now)
}

// ReserveTx atomically locks and reserves an invite matching code inside tx.
func (r *Repo) ReserveTx(ctx context.Context, tx *sql.Tx, serviceID uuid.UUID, parsed *ParsedCode, in ReserveInput) (uuid.UUID, error) {
	var row lockedInvite
	err := tx.QueryRowContext(ctx,
		`SELECT id, invite_kind, code_digest, status, expires_at, reservation_expires_at,
		        reservation_count, revoked_at, consumed_at
		   FROM service_invites
		  WHERE code_digest = $1 AND public_service_id = $2 AND invite_kind = $3
		  FOR UPDATE`,
		parsed.Digest, serviceID, parsed.Kind,
	).Scan(
		&row.id, &row.kind, &row.storedDigest, &row.status, &row.expiresAt,
		&row.reservationExpiresAt, &row.reservationCount, &row.revokedAt, &row.consumedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrInvalidInvite
	}
	if err != nil {
		return uuid.Nil, err
	}
	if !VerifyDigest(row.storedDigest, parsed.Digest) {
		return uuid.Nil, ErrInvalidInvite
	}
	now := time.Now().UTC()
	if !canReserveLocked(row, now) {
		return uuid.Nil, ErrInvalidInvite
	}

	resExp := in.ExpiresAt.UTC()
	if resExp.After(row.expiresAt) {
		resExp = row.expiresAt
	}
	if !resExp.After(now) {
		return uuid.Nil, ErrInvalidInvite
	}

	_, err = tx.ExecContext(ctx,
		`UPDATE service_invites
		    SET status = 'reserved',
		        reservation_id = $2,
		        reservation_kind = $3,
		        reservation_owner_digest = $4,
		        reserved_at = $5,
		        reservation_expires_at = $6,
		        reservation_count = reservation_count + 1,
		        updated_at = NOW()
		  WHERE id = $1`,
		row.id, in.ReservationID, in.ReservationKind, in.OwnerDigest, now, resExp,
	)
	if err != nil {
		return uuid.Nil, err
	}
	return row.id, nil
}

// RebindReservationTx moves a live reservation to a new owner digest (e.g. SSO token or MFA challenge handoff).
func (r *Repo) RebindReservationTx(ctx context.Context, tx *sql.Tx, oldOwnerDigest, newOwnerDigest []byte, newExpiresAt time.Time) (bool, error) {
	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx,
		`UPDATE service_invites
		    SET reservation_owner_digest = $2,
		        reservation_expires_at = LEAST(expires_at, $3),
		        updated_at = NOW()
		  WHERE reservation_owner_digest = $1
		    AND status = 'reserved'
		    AND reservation_expires_at > $4
		    AND expires_at > $4
		    AND revoked_at IS NULL`,
		oldOwnerDigest, newOwnerDigest, newExpiresAt.UTC(), now,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ReleaseByOwnerDigest transitions a reserved invite back to active. Safe no-op if already terminal/released.
func (r *Repo) ReleaseByOwnerDigest(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, ownerDigest []byte) error {
	_, err := q.ExecContext(ctx,
		`UPDATE service_invites
		    SET status = 'active',
		        reservation_id = NULL,
		        reservation_kind = NULL,
		        reservation_owner_digest = NULL,
		        reserved_at = NULL,
		        reservation_expires_at = NULL,
		        updated_at = NOW()
		  WHERE reservation_owner_digest = $1
		    AND status = 'reserved'`,
		ownerDigest,
	)
	return err
}

// ReleaseReservation releases a specific reservation ID matching ownerDigest.
func (r *Repo) ReleaseReservation(ctx context.Context, reservationID uuid.UUID, ownerDigest []byte) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE service_invites
		    SET status = 'active',
		        reservation_id = NULL,
		        reservation_kind = NULL,
		        reservation_owner_digest = NULL,
		        reserved_at = NULL,
		        reservation_expires_at = NULL,
		        updated_at = NOW()
		  WHERE reservation_id = $1
		    AND reservation_owner_digest = $2
		    AND status = 'reserved'`,
		reservationID, ownerDigest,
	)
	return err
}

// ConsumeReservationTx atomically consumes a live reservation inside tx and grants
// owner role when consuming an owner_bootstrap invite.
func (r *Repo) ConsumeReservationTx(ctx context.Context, tx *sql.Tx, serviceID uuid.UUID, in ConsumeInput) (InviteKind, error) {
	var id uuid.UUID
	var kind InviteKind
	var expiresAt, resExpiresAt time.Time
	var revokedAt sql.NullTime
	err := tx.QueryRowContext(ctx,
		`SELECT id, invite_kind, expires_at, reservation_expires_at, revoked_at
		   FROM service_invites
		  WHERE reservation_owner_digest = $1
		    AND public_service_id = $2
		    AND status = 'reserved'
		  FOR UPDATE`,
		in.OwnerDigest, serviceID,
	).Scan(&id, &kind, &expiresAt, &resExpiresAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrInvalidInvite
	}
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if revokedAt.Valid || !expiresAt.After(now) || !resExpiresAt.After(now) {
		return "", ErrInvalidInvite
	}
	if kind == KindOwnerBootstrap && in.Via == ConsumedSSOExistingFallback {
		return "", ErrInvalidInvite
	}

	if kind == KindOwnerBootstrap {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO service_roles (user_id, role, granted_via)
			 VALUES ($1, 'owner', 'owner_bootstrap')`,
			in.UserID,
		); err != nil {
			if isUniqueViolation(err) {
				return "", ErrOwnerExists
			}
			return "", err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE service_invites
		    SET status = 'consumed',
		        reservation_id = NULL,
		        reservation_kind = NULL,
		        reservation_owner_digest = NULL,
		        reserved_at = NULL,
		        reservation_expires_at = NULL,
		        consumed_at = $2,
		        consumed_by_user_id = $3,
		        consumed_via = $4,
		        updated_at = NOW()
		  WHERE id = $1`,
		id, now, in.UserID, in.Via,
	); err != nil {
		return "", err
	}
	return kind, nil
}

// SweepExpiredReservations returns expired reservations to active so codes are never stranded.
func (r *Repo) SweepExpiredReservations(ctx context.Context) (int64, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE service_invites
		    SET status = 'active',
		        reservation_id = NULL,
		        reservation_kind = NULL,
		        reservation_owner_digest = NULL,
		        reserved_at = NULL,
		        reservation_expires_at = NULL,
		        updated_at = NOW()
		  WHERE status = 'reserved'
		    AND reservation_expires_at <= NOW()`,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
