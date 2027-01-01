package accountrecovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	// PortalSessionSlidingTTL is the sliding idle expiration window for a recovery portal session.
	PortalSessionSlidingTTL = 30 * time.Minute
	// PortalSessionMaxTTL is the absolute maximum lifetime of a recovery portal session.
	PortalSessionMaxTTL = 2 * time.Hour

	maxPortalUserAgentBytes = 512
	opaqueTokenByteLen      = 32
	sha256ByteLen           = 32
)

// PortalPurpose scopes what stage of the recovery portal a session may access.
type PortalPurpose string

const (
	// PortalPurposeContainment identifies a session issued right after Step 1 containment.
	PortalPurposeContainment PortalPurpose = "containment"
	// PortalPurposeCrucible identifies a session currently completing Step 4a crucible checks.
	PortalPurposeCrucible PortalPurpose = "crucible"
	// PortalPurposeRemediation identifies a session authorized for Step 4b remediation and Step 6 completion.
	PortalPurposeRemediation PortalPurpose = "remediation"
)

// ValidPortalPurpose reports whether p is one of the closed PortalPurpose values.
func ValidPortalPurpose(p PortalPurpose) bool {
	switch p {
	case PortalPurposeContainment, PortalPurposeCrucible, PortalPurposeRemediation:
		return true
	default:
		return false
	}
}

// ErrPortalSessionInvalid is returned when a portal session token is missing,
// malformed, revoked, expired, or does not match an active database row.
var ErrPortalSessionInvalid = errors.New("recovery portal session invalid")

// PortalSession represents a row in recovery_portal_sessions.
type PortalSession struct {
	ID                   string
	UserID               string
	SnapshotID           string
	DeviceCredentialHash []byte
	CredentialEpoch      string
	Purpose              PortalPurpose
	CrucibleVerifiedAt   *time.Time
	PasswordRemediatedAt *time.Time
	RevokedAt            *time.Time
	OriginIP             string
	UserAgent            string
	LastSeenAt           time.Time
	ExpiresAt            time.Time
	CreatedAt            time.Time
}

// CreatePortalSessionInput holds the validated fields required to create a new portal session.
type CreatePortalSessionInput struct {
	UserID               string
	SnapshotID           string
	DeviceCredentialHash []byte
	CredentialEpoch      string
	Purpose              PortalPurpose
	OriginIP             string
	UserAgent            string
}

// GenerateOpaqueToken creates a 256-bit random base64url token and its SHA-256 digest.
func GenerateOpaqueToken() (raw string, hash []byte, err error) {
	buf := make([]byte, opaqueTokenByteLen)
	if _, err = rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("accountrecovery: generate opaque token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(raw))
	return raw, sum[:], nil
}

// HashOpaqueToken returns the SHA-256 digest of a trimmed opaque token string.
func HashOpaqueToken(raw string) []byte {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return sum[:]
}

func nullableOriginIP(raw string) any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return nil
	}
	return addr.Unmap().String()
}

func truncatePortalUserAgent(raw string) any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > maxPortalUserAgentBytes {
		trimmed = trimmed[:maxPortalUserAgentBytes]
	}
	return trimmed
}

func scanPortalSession(row interface{ Scan(dest ...any) error }) (PortalSession, error) {
	var (
		s              PortalSession
		purpose        string
		crucibleAt     sql.NullTime
		passwordAt     sql.NullTime
		revokedAt      sql.NullTime
		originIP       sql.NullString
		userAgent      sql.NullString
	)
	err := row.Scan(
		&s.ID,
		&s.UserID,
		&s.SnapshotID,
		&s.DeviceCredentialHash,
		&s.CredentialEpoch,
		&purpose,
		&crucibleAt,
		&passwordAt,
		&originIP,
		&userAgent,
		&s.LastSeenAt,
		&revokedAt,
		&s.ExpiresAt,
		&s.CreatedAt,
	)
	if err != nil {
		return PortalSession{}, err
	}
	s.Purpose = PortalPurpose(purpose)
	if crucibleAt.Valid {
		t := crucibleAt.Time.UTC()
		s.CrucibleVerifiedAt = &t
	}
	if passwordAt.Valid {
		t := passwordAt.Time.UTC()
		s.PasswordRemediatedAt = &t
	}
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		s.RevokedAt = &t
	}
	if originIP.Valid {
		s.OriginIP = originIP.String
	}
	if userAgent.Valid {
		s.UserAgent = userAgent.String
	}
	s.LastSeenAt = s.LastSeenAt.UTC()
	s.ExpiresAt = s.ExpiresAt.UTC()
	s.CreatedAt = s.CreatedAt.UTC()
	return s, nil
}

// CreatePortalSessionTx inserts a new opaque recovery portal session and returns
// both the persisted session record and the raw bearer token.
func CreatePortalSessionTx(ctx context.Context, tx *sql.Tx, in CreatePortalSessionInput) (PortalSession, string, error) {
	if tx == nil ||
		strings.TrimSpace(in.UserID) == "" ||
		strings.TrimSpace(in.SnapshotID) == "" ||
		len(in.DeviceCredentialHash) != sha256ByteLen ||
		!isValidCredentialEpoch(in.CredentialEpoch) ||
		!ValidPortalPurpose(in.Purpose) {
		return PortalSession{}, "", ErrInvalidInput
	}

	raw, tokenHash, err := GenerateOpaqueToken()
	if err != nil {
		return PortalSession{}, "", err
	}

	row := tx.QueryRowContext(ctx, `
		INSERT INTO recovery_portal_sessions (
			token_hash, user_id, snapshot_id, device_credential_hash,
			credential_epoch, purpose, origin_ip, user_agent,
			last_seen_at, expires_at, created_at
		) VALUES (
			$1, $2, $3, $4,
			$5, $6, $7::inet, $8,
			clock_timestamp(), clock_timestamp() + $9 * interval '1 second', clock_timestamp()
		)
		RETURNING
			id, user_id, snapshot_id, device_credential_hash, credential_epoch,
			purpose, crucible_verified_at, password_remediated_at,
			COALESCE(host(origin_ip), ''), COALESCE(user_agent, ''),
			last_seen_at, revoked_at, expires_at, created_at`,
		tokenHash, in.UserID, in.SnapshotID, in.DeviceCredentialHash,
		in.CredentialEpoch, string(in.Purpose),
		nullableOriginIP(in.OriginIP), truncatePortalUserAgent(in.UserAgent),
		int64(PortalSessionSlidingTTL/time.Second),
	)
	sess, err := scanPortalSession(row)
	if err != nil {
		return PortalSession{}, "", fmt.Errorf("accountrecovery: create portal session: %w", err)
	}
	return sess, raw, nil
}

// LoadPortalSessionByToken fetches an active (non-revoked, unexpired) portal session.
// Returns ErrPortalSessionInvalid when the token is empty, missing, revoked, or expired.
func LoadPortalSessionByToken(ctx context.Context, db *sql.DB, rawToken string) (PortalSession, error) {
	if db == nil {
		return PortalSession{}, ErrInvalidInput
	}
	if strings.TrimSpace(rawToken) == "" {
		return PortalSession{}, ErrPortalSessionInvalid
	}

	tokenHash := HashOpaqueToken(rawToken)
	row := db.QueryRowContext(ctx, `
		SELECT
			id, user_id, snapshot_id, device_credential_hash, credential_epoch,
			purpose, crucible_verified_at, password_remediated_at,
			COALESCE(host(origin_ip), ''), COALESCE(user_agent, ''),
			last_seen_at, revoked_at, expires_at, created_at
		FROM recovery_portal_sessions
		WHERE token_hash = $1
		  AND revoked_at IS NULL
		  AND expires_at > clock_timestamp()`,
		tokenHash,
	)
	sess, err := scanPortalSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PortalSession{}, ErrPortalSessionInvalid
	}
	if err != nil {
		return PortalSession{}, fmt.Errorf("accountrecovery: load portal session: %w", err)
	}
	return sess, nil
}

// LoadPortalSessionForUpdateTx fetches and locks an active portal session row FOR UPDATE.
// Returns ErrPortalSessionInvalid when the token is empty, missing, revoked, or expired.
func LoadPortalSessionForUpdateTx(ctx context.Context, tx *sql.Tx, rawToken string) (PortalSession, error) {
	if tx == nil {
		return PortalSession{}, ErrInvalidInput
	}
	if strings.TrimSpace(rawToken) == "" {
		return PortalSession{}, ErrPortalSessionInvalid
	}

	tokenHash := HashOpaqueToken(rawToken)
	row := tx.QueryRowContext(ctx, `
		SELECT
			id, user_id, snapshot_id, device_credential_hash, credential_epoch,
			purpose, crucible_verified_at, password_remediated_at,
			COALESCE(host(origin_ip), ''), COALESCE(user_agent, ''),
			last_seen_at, revoked_at, expires_at, created_at
		FROM recovery_portal_sessions
		WHERE token_hash = $1
		  AND revoked_at IS NULL
		  AND expires_at > clock_timestamp()
		FOR UPDATE`,
		tokenHash,
	)
	sess, err := scanPortalSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PortalSession{}, ErrPortalSessionInvalid
	}
	if err != nil {
		return PortalSession{}, fmt.Errorf("accountrecovery: load portal session for update: %w", err)
	}
	return sess, nil
}

// TouchPortalSessionTx slides expires_at forward by PortalSessionSlidingTTL,
// capped at created_at + PortalSessionMaxTTL.
func TouchPortalSessionTx(ctx context.Context, tx *sql.Tx, sessionID string) (time.Time, error) {
	if tx == nil || strings.TrimSpace(sessionID) == "" {
		return time.Time{}, ErrInvalidInput
	}

	var expiresAt time.Time
	err := tx.QueryRowContext(ctx, `
		UPDATE recovery_portal_sessions
		SET last_seen_at = clock_timestamp(),
		    expires_at = LEAST(
		        clock_timestamp() + $2 * interval '1 second',
		        created_at + $3 * interval '1 second'
		    )
		WHERE id = $1
		  AND revoked_at IS NULL
		  AND expires_at > clock_timestamp()
		RETURNING expires_at`,
		sessionID,
		int64(PortalSessionSlidingTTL/time.Second),
		int64(PortalSessionMaxTTL/time.Second),
	).Scan(&expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrPortalSessionInvalid
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("accountrecovery: touch portal session: %w", err)
	}
	return expiresAt.UTC(), nil
}

// MarkPortalSessionCrucibleVerifiedTx records crucible verification and promotes
// the session purpose to remediation.
func MarkPortalSessionCrucibleVerifiedTx(ctx context.Context, tx *sql.Tx, sessionID string) error {
	if tx == nil || strings.TrimSpace(sessionID) == "" {
		return ErrInvalidInput
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE recovery_portal_sessions
		SET crucible_verified_at = COALESCE(crucible_verified_at, clock_timestamp()),
		    purpose = $2,
		    last_seen_at = clock_timestamp()
		WHERE id = $1
		  AND revoked_at IS NULL
		  AND expires_at > clock_timestamp()`,
		sessionID, string(PortalPurposeRemediation),
	)
	if err != nil {
		return fmt.Errorf("accountrecovery: mark portal session crucible verified: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("accountrecovery: mark portal session crucible verified rows: %w", err)
	}
	if affected == 0 {
		return ErrPortalSessionInvalid
	}
	return nil
}

// MarkPortalSessionPasswordRemediatedTx records password remediation and updates
// the session's bound credential_epoch.
func MarkPortalSessionPasswordRemediatedTx(ctx context.Context, tx *sql.Tx, sessionID, newEpoch string) error {
	if tx == nil || strings.TrimSpace(sessionID) == "" || !isValidCredentialEpoch(newEpoch) {
		return ErrInvalidInput
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE recovery_portal_sessions
		SET password_remediated_at = COALESCE(password_remediated_at, clock_timestamp()),
		    credential_epoch = $2,
		    last_seen_at = clock_timestamp()
		WHERE id = $1
		  AND revoked_at IS NULL
		  AND expires_at > clock_timestamp()`,
		sessionID, newEpoch,
	)
	if err != nil {
		return fmt.Errorf("accountrecovery: mark portal session password remediated: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("accountrecovery: mark portal session password remediated rows: %w", err)
	}
	if affected == 0 {
		return ErrPortalSessionInvalid
	}
	return nil
}

// RevokePortalSessionTx marks a single portal session as revoked.
func RevokePortalSessionTx(ctx context.Context, tx *sql.Tx, sessionID string) error {
	if tx == nil || strings.TrimSpace(sessionID) == "" {
		return ErrInvalidInput
	}

	_, err := tx.ExecContext(ctx, `
		UPDATE recovery_portal_sessions
		SET revoked_at = COALESCE(revoked_at, clock_timestamp())
		WHERE id = $1`,
		sessionID,
	)
	if err != nil {
		return fmt.Errorf("accountrecovery: revoke portal session: %w", err)
	}
	return nil
}

// RevokeAllPortalSessionsTx revokes all active portal sessions for a user,
// acquiring row locks ordered by id ASC to respect canonical lock ordering.
func RevokeAllPortalSessionsTx(ctx context.Context, tx *sql.Tx, userID string) (int64, error) {
	if tx == nil || strings.TrimSpace(userID) == "" {
		return 0, ErrInvalidInput
	}

	res, err := tx.ExecContext(ctx, `
		WITH target AS (
			SELECT id
			FROM recovery_portal_sessions
			WHERE user_id = $1
			  AND revoked_at IS NULL
			ORDER BY id ASC
			FOR UPDATE
		)
		UPDATE recovery_portal_sessions s
		SET revoked_at = clock_timestamp()
		FROM target
		WHERE s.id = target.id`,
		userID,
	)
	if err != nil {
		return 0, fmt.Errorf("accountrecovery: revoke all portal sessions: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("accountrecovery: revoke all portal sessions rows: %w", err)
	}
	return affected, nil
}
