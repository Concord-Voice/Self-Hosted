package accountrecovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// IOCRetention is the retention period for append-only IOC evidence rows.
	IOCRetention = 90 * 24 * time.Hour

	maxIOCMetadataStringLen = 256
)

// IOCKind identifies the category of indicator-of-compromise evidence.
type IOCKind string

// Supported indicator-of-compromise categories.
const (
	IOCKindEmailChange IOCKind = "email_change"
	IOCKindBackupEmail IOCKind = "backup_email"
	IOCKindPhone       IOCKind = "phone"
	IOCKindMFAFactor   IOCKind = "mfa_factor"
	IOCKindSession     IOCKind = "session"
	IOCKindSSOIdentity IOCKind = "sso_identity"
)

// ValidIOCKind reports whether k is one of the six closed IOCKind values.
func ValidIOCKind(k IOCKind) bool {
	switch k {
	case IOCKindEmailChange, IOCKindBackupEmail, IOCKindPhone,
		IOCKindMFAFactor, IOCKindSession, IOCKindSSOIdentity:
		return true
	default:
		return false
	}
}

// RecordIOCInput holds the validated fields required to append an IOC record.
type RecordIOCInput struct {
	UserID      string
	SnapshotID  string
	Kind        IOCKind
	ValueDigest []byte
	Metadata    map[string]any
	ObservedAt  time.Time
}

// IOCRecord represents an append-only row in account_recovery_iocs.
type IOCRecord struct {
	ID          string
	UserID      string
	SnapshotID  string
	EvidenceRef string
	Kind        IOCKind
	Metadata    map[string]any
	ObservedAt  time.Time
	ReportedAt  time.Time
	ExpiresAt   time.Time
}

var allowedIOCMetadataKeys = map[string]struct{}{
	"ip_prefix":   {},
	"factor_type": {},
	"timestamp":   {},
	"session_id":  {},
}

func sanitizeIOCMetadataValue(key string, raw any) (string, error) {
	if key == "timestamp" {
		if t, ok := raw.(time.Time); ok {
			return t.UTC().Format(time.RFC3339), nil
		}
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%w: ioc metadata %s must be string", ErrInvalidInput, key)
	}
	trimmed := strings.TrimSpace(s)
	if len(trimmed) > maxIOCMetadataStringLen {
		return "", fmt.Errorf("%w: ioc metadata %s exceeds max length", ErrInvalidInput, key)
	}
	if key == "ip_prefix" && trimmed != "" {
		masked := MaskIPPrefix(trimmed)
		if masked == "" {
			return "", fmt.Errorf("%w: ioc metadata ip_prefix must be a valid IP address or CIDR prefix", ErrInvalidInput)
		}
		return masked, nil
	}
	return trimmed, nil
}

// SanitizeIOCMetadata filters metadata through a closed allowlist
// (ip_prefix, factor_type, timestamp, session_id), dropping unknown keys and
// rejecting non-string or oversized values.
func SanitizeIOCMetadata(in map[string]any) (map[string]any, error) {
	out := make(map[string]any)
	for k, v := range in {
		if _, ok := allowedIOCMetadataKeys[k]; !ok {
			continue
		}
		if v == nil {
			continue
		}
		sanitized, err := sanitizeIOCMetadataValue(k, v)
		if err != nil {
			return nil, err
		}
		if sanitized != "" {
			out[k] = sanitized
		}
	}
	return out, nil
}

// RecordIOCTx appends a PII-free IOC evidence row with a generated evidence_ref UUID
// and 90-day retention deadline.
func RecordIOCTx(ctx context.Context, tx *sql.Tx, in RecordIOCInput) (IOCRecord, error) {
	if tx == nil ||
		strings.TrimSpace(in.UserID) == "" ||
		!ValidIOCKind(in.Kind) ||
		len(in.ValueDigest) != sha256ByteLen {
		return IOCRecord{}, ErrInvalidInput
	}

	metadata, err := SanitizeIOCMetadata(in.Metadata)
	if err != nil {
		return IOCRecord{}, err
	}
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return IOCRecord{}, fmt.Errorf("accountrecovery: marshal ioc metadata: %w", err)
	}

	observedAt := in.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}

	var snapshotArg any
	snapshotID := strings.TrimSpace(in.SnapshotID)
	if snapshotID != "" {
		snapshotArg = snapshotID
	}

	evidenceRef := uuid.NewString()
	rec := IOCRecord{
		UserID:      in.UserID,
		SnapshotID:  snapshotID,
		EvidenceRef: evidenceRef,
		Kind:        in.Kind,
		Metadata:    metadata,
	}

	err = tx.QueryRowContext(ctx, `
		INSERT INTO account_recovery_iocs (
			user_id, snapshot_id, evidence_ref, kind,
			value_digest, metadata_redacted, observed_at,
			reported_at, expires_at
		) VALUES (
			$1, $2, $3, $4,
			$5, $6::jsonb, $7,
			clock_timestamp(), clock_timestamp() + $8 * interval '1 second'
		)
		RETURNING id, evidence_ref, observed_at, reported_at, expires_at`,
		in.UserID, snapshotArg, evidenceRef, string(in.Kind),
		in.ValueDigest, string(metadataJSON), observedAt,
		int64(IOCRetention/time.Second),
	).Scan(&rec.ID, &rec.EvidenceRef, &rec.ObservedAt, &rec.ReportedAt, &rec.ExpiresAt)
	if err != nil {
		return IOCRecord{}, fmt.Errorf("accountrecovery: record ioc: %w", err)
	}
	rec.ObservedAt = rec.ObservedAt.UTC()
	rec.ReportedAt = rec.ReportedAt.UTC()
	rec.ExpiresAt = rec.ExpiresAt.UTC()
	return rec, nil
}

// PruneExpiredIOCs deletes up to limit expired IOC rows. Note that the runtime
// database role has DELETE revoked on account_recovery_iocs; retention pruning
// runs under a privileged maintenance connection.
func PruneExpiredIOCs(ctx context.Context, db *sql.DB, limit int) (int64, error) {
	if db == nil || limit <= 0 {
		return 0, ErrInvalidInput
	}

	res, err := db.ExecContext(ctx, `
		DELETE FROM account_recovery_iocs
		WHERE id IN (
			SELECT id
			FROM account_recovery_iocs
			WHERE expires_at <= clock_timestamp()
			ORDER BY expires_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)`,
		limit,
	)
	if err != nil {
		return 0, fmt.Errorf("accountrecovery: prune expired iocs: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("accountrecovery: prune expired iocs rows: %w", err)
	}
	return affected, nil
}
