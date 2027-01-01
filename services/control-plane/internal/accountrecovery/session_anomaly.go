package accountrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	// MaxSessionAnomalies caps the number of refresh-token sessions captured per snapshot.
	MaxSessionAnomalies = 50
	// SessionAnomalyLookback bounds how far back session anomalies are collected.
	SessionAnomalyLookback = 48 * time.Hour

	ipv4MaskBits = 24
	ipv6MaskBits = 48
)

// SessionAnomaly represents a row in account_recovery_session_anomalies.
type SessionAnomaly struct {
	ID                    string     `json:"id"`
	SnapshotID            string     `json:"snapshot_id"`
	UserID                string     `json:"user_id"`
	SessionID             string     `json:"session_id"`
	FamilyID              string     `json:"family_id"`
	DeviceName            string     `json:"device_name"`
	UserAgent             string     `json:"user_agent"`
	IPPrefix              string     `json:"ip_prefix"`
	DeviceFingerprintHMAC []byte     `json:"-"`
	SessionCreatedAt      time.Time  `json:"session_created_at"`
	LastUsedAt            time.Time  `json:"last_used_at"`
	RevokedAt             *time.Time `json:"revoked_at,omitempty"`
	UsedNewCredentials    bool       `json:"used_new_credentials"`
	IsSuspicious          bool       `json:"is_suspicious"`
}

// MaskIPPrefix masks an IP address or CIDR to /24 (IPv4) or /48 (IPv6).
// Returns "" for empty or invalid input.
func MaskIPPrefix(rawIP string) string {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return ""
	}
	var addr netip.Addr
	if pfx, err := netip.ParsePrefix(trimmed); err == nil {
		addr = pfx.Addr().Unmap()
	} else if parsed, err := netip.ParseAddr(trimmed); err == nil {
		addr = parsed.Unmap()
	} else {
		return ""
	}

	bits := ipv6MaskBits
	if addr.Is4() {
		bits = ipv4MaskBits
	}
	masked, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return masked.String()
}

func computeDeviceFingerprintHMAC(hmacKey []byte, snapshotID, machineID string) []byte {
	trimmed := strings.TrimSpace(machineID)
	if trimmed == "" || len(hmacKey) == 0 {
		return nil
	}
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(snapshotID))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(trimmed))
	return mac.Sum(nil)
}

type capturedSessionRow struct {
	sessionID  string
	familyID   string
	famEpoch   string
	deviceName string
	userAgent  string
	rawIP      string
	machineID  string
	createdAt  time.Time
	lastUsedAt time.Time
	revokedAt  sql.NullTime
}

func nullableStringArg(s string) any {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	return trimmed
}

func isAnomalySuspicious(famEpoch, preChangeEpoch string, createdAt, snapshotCreatedAt time.Time) (usedNew, suspicious bool) {
	if preChangeEpoch != "" && famEpoch != "" && famEpoch != preChangeEpoch {
		return true, true
	}
	if !snapshotCreatedAt.IsZero() && createdAt.After(snapshotCreatedAt) {
		return true, true
	}
	if !snapshotCreatedAt.IsZero() && !createdAt.Before(snapshotCreatedAt.Add(-time.Hour)) {
		return false, true
	}
	return false, false
}

// CaptureSessionAnomaliesTx snapshots up to 50 most recent refresh_tokens sessions
// from the preceding 48 hours into account_recovery_session_anomalies.
// Sessions already captured for snapshotID are skipped. When hmacKey is empty,
// a fresh random 32-byte per-snapshot salt is generated.
func CaptureSessionAnomaliesTx(
	ctx context.Context,
	tx *sql.Tx,
	userID, snapshotID, preChangeEpoch string,
	snapshotCreatedAt time.Time,
	hmacKey []byte,
) (int, error) {
	if tx == nil ||
		strings.TrimSpace(userID) == "" ||
		strings.TrimSpace(snapshotID) == "" ||
		!isValidCredentialEpoch(preChangeEpoch) {
		return 0, ErrInvalidInput
	}

	if len(hmacKey) == 0 {
		var salt [sha256ByteLen]byte
		if _, err := rand.Read(salt[:]); err != nil {
			return 0, fmt.Errorf("accountrecovery: generate session anomaly salt: %w", err)
		}
		hmacKey = salt[:]
	}

	refTime := snapshotCreatedAt.UTC()
	if refTime.IsZero() {
		refTime = time.Now().UTC()
	}
	cutoff := refTime.Add(-SessionAnomalyLookback)

	rows, err := tx.QueryContext(ctx, `
		SELECT
			r.id::text,
			COALESCE(lfs.family_id::text, ''),
			COALESCE(lf.credential_epoch, ''),
			COALESCE(r.device_name, ''),
			COALESCE(r.user_agent, ''),
			COALESCE(host(r.ip_address), ''),
			COALESCE(r.machine_id, ''),
			r.created_at,
			COALESCE(r.last_used_at, r.created_at),
			r.revoked_at
		FROM refresh_tokens r
		LEFT JOIN login_family_sids lfs ON lfs.sid = r.id AND lfs.user_id = r.user_id
		LEFT JOIN login_families lf ON lf.family_id = lfs.family_id AND lf.user_id = r.user_id
		WHERE r.user_id = $1
		  AND GREATEST(r.created_at, COALESCE(r.last_used_at, r.created_at)) >= $2
		  AND NOT EXISTS (
			SELECT 1
			FROM account_recovery_session_anomalies a
			WHERE a.snapshot_id = $4 AND a.session_id = r.id
		  )
		ORDER BY GREATEST(r.created_at, COALESCE(r.last_used_at, r.created_at)) DESC, r.id ASC
		LIMIT $3`,
		userID, cutoff, MaxSessionAnomalies, snapshotID,
	)
	if err != nil {
		return 0, fmt.Errorf("accountrecovery: query session anomalies: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var captured []capturedSessionRow
	for rows.Next() {
		var r capturedSessionRow
		if err := rows.Scan(
			&r.sessionID, &r.familyID, &r.famEpoch,
			&r.deviceName, &r.userAgent, &r.rawIP, &r.machineID,
			&r.createdAt, &r.lastUsedAt, &r.revokedAt,
		); err != nil {
			return 0, fmt.Errorf("accountrecovery: scan session anomaly source: %w", err)
		}
		captured = append(captured, r)
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("accountrecovery: iterate session anomaly source: %w", err)
	}

	inserted := 0
	for _, r := range captured {
		ipPrefix := MaskIPPrefix(r.rawIP)
		fpHMAC := computeDeviceFingerprintHMAC(hmacKey, snapshotID, r.machineID)
		usedNew, suspicious := isAnomalySuspicious(r.famEpoch, preChangeEpoch, r.createdAt.UTC(), refTime)

		var revokedArg any
		if r.revokedAt.Valid {
			revokedArg = r.revokedAt.Time.UTC()
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO account_recovery_session_anomalies (
				snapshot_id, user_id, session_id, family_id,
				device_name, user_agent, ip_prefix, device_fingerprint_hmac,
				session_created_at, last_used_at, revoked_at,
				used_new_credentials, is_suspicious
			) VALUES (
				$1, $2, $3, $4,
				$5, $6, $7, $8,
				$9, $10, $11,
				$12, $13
			)`,
			snapshotID, userID, nullableStringArg(r.sessionID), nullableStringArg(r.familyID),
			nullableStringArg(r.deviceName), nullableStringArg(r.userAgent), nullableStringArg(ipPrefix), fpHMAC,
			r.createdAt.UTC(), r.lastUsedAt.UTC(), revokedArg,
			usedNew, suspicious,
		); err != nil {
			return inserted, fmt.Errorf("accountrecovery: insert session anomaly: %w", err)
		}
		inserted++
	}
	return inserted, nil
}

// ListSessionAnomalies returns all captured session anomalies for snapshotID,
// ordered most recently active first.
func ListSessionAnomalies(ctx context.Context, db *sql.DB, snapshotID string) ([]SessionAnomaly, error) {
	if db == nil || strings.TrimSpace(snapshotID) == "" {
		return nil, ErrInvalidInput
	}

	rows, err := db.QueryContext(ctx, `
		SELECT
			id::text, snapshot_id::text, user_id::text,
			COALESCE(session_id::text, ''), COALESCE(family_id::text, ''),
			COALESCE(device_name, ''), COALESCE(user_agent, ''), COALESCE(ip_prefix, ''),
			device_fingerprint_hmac,
			session_created_at, last_used_at, revoked_at,
			used_new_credentials, is_suspicious
		FROM account_recovery_session_anomalies
		WHERE snapshot_id = $1
		ORDER BY COALESCE(last_used_at, session_created_at) DESC, id ASC`,
		snapshotID,
	)
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: list session anomalies: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]SessionAnomaly, 0)
	for rows.Next() {
		var (
			a         SessionAnomaly
			createdAt sql.NullTime
			lastUsed  sql.NullTime
			revokedAt sql.NullTime
		)
		if err := rows.Scan(
			&a.ID, &a.SnapshotID, &a.UserID,
			&a.SessionID, &a.FamilyID,
			&a.DeviceName, &a.UserAgent, &a.IPPrefix,
			&a.DeviceFingerprintHMAC,
			&createdAt, &lastUsed, &revokedAt,
			&a.UsedNewCredentials, &a.IsSuspicious,
		); err != nil {
			return nil, fmt.Errorf("accountrecovery: scan session anomaly: %w", err)
		}
		if createdAt.Valid {
			a.SessionCreatedAt = createdAt.Time.UTC()
		}
		if lastUsed.Valid {
			a.LastUsedAt = lastUsed.Time.UTC()
		}
		if revokedAt.Valid {
			t := revokedAt.Time.UTC()
			a.RevokedAt = &t
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("accountrecovery: iterate session anomalies: %w", err)
	}
	return out, nil
}
