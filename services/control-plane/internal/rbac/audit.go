package rbac

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
)

var (
	// ErrNilAuditWriter is returned when LogTx is called on a nil AuditWriter.
	ErrNilAuditWriter = errors.New("rbac: audit writer is nil")
	// ErrNilAuditTx is returned when LogTx is called with a nil transaction.
	ErrNilAuditTx = errors.New("rbac: audit transaction is nil")
)

const insertAuditLogQuery = `
	INSERT INTO audit_log (id, server_id, actor_id, action, target_type, target_id, metadata, created_at)
	VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
`

// AuditReceipt represents a staged audit_log row inserted inside a caller's
// transaction. Call Confirm only after the transaction has committed; the zero
// value is inert.
type AuditReceipt struct {
	writer      *AuditWriter
	serverID    string
	actorID     *string
	action      string
	targetType  string
	evidenceRef string
}

// Confirm emits the post-commit security event and info log for the audit row.
// It must only be called after the enclosing transaction commits cleanly.
func (r AuditReceipt) Confirm(ctx context.Context) {
	if r.writer == nil {
		return
	}
	r.writer.emitAuditCommitted(ctx, r.action, r.evidenceRef)
	r.writer.log.Info("Audit log entry created", "action", r.action, "server_id", r.serverID, "actor_id", r.actorID, "target_type", r.targetType)
}

// AuditWriter logs permission-related administrative actions to the audit_log table
type AuditWriter struct {
	db               *sql.DB
	log              *logger.Logger
	securityEventsMu sync.RWMutex
	securityEvents   securityevent.Emitter
}

// NewAuditWriter creates a new audit log writer
func NewAuditWriter(db *sql.DB, log *logger.Logger) *AuditWriter {
	return &AuditWriter{
		db:             db,
		log:            log,
		securityEvents: securityevent.Discard,
	}
}

// SetSecurityEvents injects bounded Nightwatch telemetry without changing the
// high-fanout audit-writer constructor.
func (a *AuditWriter) SetSecurityEvents(events securityevent.Emitter) {
	if events == nil {
		events = securityevent.Discard
	}
	a.securityEventsMu.Lock()
	a.securityEvents = events
	a.securityEventsMu.Unlock()
}

func (a *AuditWriter) securityEventEmitter() securityevent.Emitter {
	a.securityEventsMu.RLock()
	events := a.securityEvents
	a.securityEventsMu.RUnlock()
	return events
}

// Log writes an audit log entry
// - serverID: the server where the action occurred
// - actorID: the user who performed the action (nil for system actions)
// - action: the type of action (e.g., "role_created", "permission_granted")
// - targetType: the type of resource affected ("role", "member", "channel", "permission")
// - targetID: the ID of the affected resource (nil if not applicable)
// - metadata: additional context as key-value pairs (marshaled to JSONB)
func (a *AuditWriter) Log(ctx context.Context, serverID string, actorID *string, action, targetType string, targetID *string, metadata map[string]interface{}) error {
	metadataJSON, err := a.marshalMetadata(ctx, metadata)
	if err != nil {
		return err
	}

	id := uuid.New().String()
	_, err = a.db.ExecContext(ctx, insertAuditLogQuery, id, serverID, actorID, action, targetType, targetID, metadataJSON)
	if err != nil {
		a.log.Error("Failed to write audit log", "error", err, "action", action, "server_id", serverID)
		a.emitAuditWriteFailure(ctx)
		return err
	}

	a.emitAuditCommitted(ctx, action, id)
	a.log.Info("Audit log entry created", "action", action, "server_id", serverID, "actor_id", actorID, "target_type", targetType)
	return nil
}

// AuditLogEntry holds the fields for an audit_log row written inside a transaction.
type AuditLogEntry struct {
	ServerID   string
	ActorID    *string
	Action     string
	TargetType string
	TargetID   *string
	Metadata   map[string]interface{}
}

// LogTx inserts an audit_log entry inside tx and returns an AuditReceipt to
// confirm after tx.Commit succeeds. It never emits ReasonAuditCommitted itself;
// on failure it emits ReasonAuditWriteFailed immediately and returns the error.
func (a *AuditWriter) LogTx(ctx context.Context, tx *sql.Tx, entry AuditLogEntry) (AuditReceipt, error) {
	if a == nil {
		return AuditReceipt{}, ErrNilAuditWriter
	}
	if tx == nil {
		return AuditReceipt{}, ErrNilAuditTx
	}

	metadataJSON, err := a.marshalMetadata(ctx, entry.Metadata)
	if err != nil {
		return AuditReceipt{}, err
	}

	id := uuid.New().String()
	if _, err := tx.ExecContext(ctx, insertAuditLogQuery, id, entry.ServerID, entry.ActorID, entry.Action, entry.TargetType, entry.TargetID, metadataJSON); err != nil {
		a.log.Error("Failed to write audit log", "error", err, "action", entry.Action, "server_id", entry.ServerID)
		a.emitAuditWriteFailure(ctx)
		return AuditReceipt{}, err
	}

	return AuditReceipt{
		writer:      a,
		serverID:    entry.ServerID,
		actorID:     entry.ActorID,
		action:      entry.Action,
		targetType:  entry.TargetType,
		evidenceRef: id,
	}, nil
}

func (a *AuditWriter) marshalMetadata(ctx context.Context, metadata map[string]interface{}) ([]byte, error) {
	metadataJSON, err := marshalAuditMetadata(metadata)
	if err != nil {
		a.log.Error("Failed to marshal audit metadata", "error", err)
		a.emitAuditWriteFailure(ctx)
		return nil, err
	}
	return metadataJSON, nil
}

func (a *AuditWriter) emitAuditCommitted(ctx context.Context, action, evidenceRef string) {
	switch action {
	case "role_created", "role_updated", "role_deleted", "roles_reordered", "role_assigned", "role_unassigned",
		"channel_override_created", "channel_override_updated", "channel_override_deleted", "channel_override_administrator_revoked",
		"category_override_created", "category_override_updated", "category_override_deleted", "channel_sync_updated",
		"channel_updated", "channel_deleted", "channel_expiration_updated",
		"member_timed_out", "member_timeout_removed", "member_banned", "member_updated", "member_removed", "member_left", "member_unbanned",
		"member_server_muted", "member_server_unmuted", "member_server_deafened", "member_server_undeafened",
		"ownership_transfer_initiated", "ownership_transfer_cancelled", "ownership_transfer_reversed", "ownership_transferred", "voice_member_moved",
		"voice_moderation_any_rank":
		a.securityEventEmitter().Emit(ctx, securityevent.Event{
			EventType: securityevent.EventAudit, Outcome: securityevent.OutcomeSuccess,
			Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonAuditCommitted, EvidenceRef: evidenceRef,
		})
	}
}

func (a *AuditWriter) emitAuditWriteFailure(ctx context.Context) {
	a.securityEventEmitter().Emit(ctx, securityevent.Event{
		EventType: securityevent.EventAudit, Outcome: securityevent.OutcomeFailure,
		Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonAuditWriteFailed,
	})
}

// AuditEntry represents a single audit log entry (for API responses)
type AuditEntry struct {
	ID         string                 `json:"id"`
	ServerID   string                 `json:"server_id"`
	ActorID    *string                `json:"actor_id,omitempty"`
	Action     string                 `json:"action"`
	TargetType string                 `json:"target_type"`
	TargetID   *string                `json:"target_id,omitempty"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"`
	CreatedAt  string                 `json:"created_at"`
}

// GetAuditLog retrieves audit log entries for a server (paginated)
func (a *AuditWriter) GetAuditLog(ctx context.Context, serverID string, limit, offset int) ([]AuditEntry, error) {
	query := `
		SELECT id, server_id, actor_id, action, target_type, target_id, metadata, created_at
		FROM audit_log
		WHERE server_id = $1
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3
	`

	rows, err := a.db.QueryContext(ctx, query, serverID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck

	entries := []AuditEntry{}
	for rows.Next() {
		var entry AuditEntry
		var metadataJSON []byte

		if err := rows.Scan(
			&entry.ID, &entry.ServerID, &entry.ActorID, &entry.Action,
			&entry.TargetType, &entry.TargetID, &metadataJSON, &entry.CreatedAt,
		); err != nil {
			a.log.Error("Failed to scan audit log entry", "error", err)
			continue
		}

		// Unmarshal metadata JSONB (bitfield keys re-emitted exactly, #3406)
		if len(metadataJSON) > 0 {
			meta, err := decodeAuditMetadata(entry.Action, metadataJSON)
			if err != nil {
				a.log.Error("Failed to unmarshal audit metadata", "error", err)
				meta = map[string]interface{}{"_error": "failed to parse metadata"}
			}
			entry.Metadata = meta
		}

		entries = append(entries, entry)
	}

	return entries, rows.Err()
}

// auditMetadataForStorage returns a copy of metadata in which every
// Permission value is its exact decimal string, because a JSON number above
// 2^53 loses its low bits in any float64 reader (#3406). It keys on the
// Permission type, not on int64: AuditWriter also records non-permission
// events, and a member timeout's duration_seconds must stay a number. A writer
// that records a bitfield passes it as Permission, which keeps a new audit
// action from needing an auditBitfieldKeys entry to stay exact.
func auditMetadataForStorage(metadata map[string]interface{}) map[string]interface{} {
	if metadata == nil {
		return nil
	}
	out := make(map[string]interface{}, len(metadata))
	for k, v := range metadata {
		cleanKey := stripNUL(k)
		if p, ok := v.(Permission); ok {
			out[cleanKey] = strconv.FormatInt(int64(p), 10)
			continue
		}
		out[cleanKey] = v
	}
	return out
}

func marshalAuditMetadata(metadata map[string]interface{}) ([]byte, error) {
	raw, err := json.Marshal(auditMetadataForStorage(metadata))
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(raw, []byte(`\u0000`)) {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded interface{}
	if err := dec.Decode(&decoded); err != nil {
		return nil, err
	}
	return json.Marshal(stripNULValue(decoded))
}

func stripNUL(s string) string {
	if !strings.ContainsRune(s, 0) {
		return s
	}
	return strings.ReplaceAll(s, "\x00", "")
}

func stripNULValue(v interface{}) interface{} {
	switch tv := v.(type) {
	case string:
		return stripNUL(tv)
	case []interface{}:
		out := make([]interface{}, len(tv))
		for i, elem := range tv {
			out[i] = stripNULValue(elem)
		}
		return out
	case map[string]interface{}:
		out := make(map[string]interface{}, len(tv))
		for k, val := range tv {
			out[stripNUL(k)] = stripNULValue(val)
		}
		return out
	default:
		return v
	}
}

// auditBitfieldKeys names, per audit action, the metadata keys that carry a
// permission bitfield in rows written before #3406, when writers stored them
// as JSON numbers. JSONB keeps those exactly as numeric, and stored rows are
// never rewritten, so GetAuditLog re-emits exactly these keys as decimal
// strings. Rows written since store the writers' Permission values as strings
// already (auditMetadataForStorage) and pass through unchanged.
var auditBitfieldKeys = map[string][]string{
	"role_created":              {"permissions"},
	"role_updated":              {"new_permissions"},
	"channel_override_created":  {"allow", "deny"},
	"channel_override_updated":  {"allow", "deny"},
	"category_override_created": {"allow", "deny"},
	"category_override_updated": {"allow", "deny"},
}

// errAuditMetadataTrailingData refuses a second value after the metadata
// document, which json.Unmarshal refused before #3406.
var errAuditMetadataTrailingData = errors.New("trailing data after audit metadata document")

// decodeAuditMetadata decodes a stored metadata document without losing
// numeric precision: UseNumber keeps every number as its exact digits, so a
// value above 2^53 re-marshals unchanged. The bitfield keys registered for
// the action then become decimal strings. The conversion is keyed by action,
// never by key name alone, and never clamps: a negative value written before
// #2869 is audit evidence and is re-emitted as it was stored.
func decodeAuditMetadata(action string, raw []byte) (map[string]interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var meta map[string]interface{}
	if err := dec.Decode(&meta); err != nil {
		return nil, err
	}
	// json.Unmarshal, which this reader used before #3406, refuses a second
	// value after the document; a streaming Decoder does not, so check for it.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errAuditMetadataTrailingData
	}
	for _, key := range auditBitfieldKeys[action] {
		if n, ok := meta[key].(json.Number); ok {
			meta[key] = n.String()
		}
	}
	return meta, nil
}
