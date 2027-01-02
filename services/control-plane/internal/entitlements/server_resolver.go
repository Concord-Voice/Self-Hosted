package entitlements

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ServerTierResolver resolves a server's tier on the server axis (#1521).
// Callers use this rather than querying a table directly so the read-through
// cache and live resolver sit behind one mockable contract.
type ServerTierResolver interface {
	GetServerTier(ctx context.Context, serverID string) string
	// GetServerTiers resolves a batch of server IDs in one pass and returns a
	// map keyed by unique non-empty serverID. Any failure falls back to
	// TierGroundspeed for affected IDs (fail-closed).
	GetServerTiers(ctx context.Context, serverIDs []string) map[string]string
}

// serverTierResolveFailedMsg is the one message every server-tier resolve
// failure logs. The failure_class attribute says which step failed; no server
// id or other request-derived string goes in the message.
const serverTierResolveFailedMsg = "entitlements: server tier resolve failed"

func normalizeServerTier(tier string) string {
	switch tier {
	case TierMach1, TierMach2, TierMach3:
		return tier
	default:
		return TierGroundspeed
	}
}

func canonicalServerUUID(serverID string) (string, bool) {
	parsed, err := uuid.Parse(serverID)
	if err != nil {
		return "", false
	}
	return parsed.String(), true
}

// ResolveServerTier resolves a server's current tier from server_subscriptions.
// Fails closed to TierGroundspeed when db is nil, serverID is empty or not a
// valid UUID, no live subscription row exists, or a database error occurs.
func ResolveServerTier(ctx context.Context, db *sql.DB, serverID string) string {
	tier, err := ResolveServerTierChecked(ctx, db, serverID)
	if err != nil {
		return TierGroundspeed
	}
	return tier
}

// ResolveServerTierChecked resolves a server's current tier from
// server_subscriptions and returns any database error separately so callers
// such as ServerCache can avoid caching a fail-closed fallback on transient DB
// errors.
func ResolveServerTierChecked(ctx context.Context, db *sql.DB, serverID string) (string, error) {
	return ResolveServerTierCheckedTx(ctx, db, serverID)
}

// ResolveServerTierForInstanceTx resolves a server's current tier inside an
// existing transaction, short-circuiting self-hosted deployments to TierSelfHost
// before querying server_subscriptions (matching ServerCache.GetServerTier).
func ResolveServerTierForInstanceTx(ctx context.Context, q Querier, serverID, instanceType string) (string, error) {
	if config.IsSelfHostedInstance(instanceType) {
		return TierSelfHost, nil
	}
	return ResolveServerTierCheckedTx(ctx, q, serverID)
}

// ResolveServerTierCheckedTx resolves a server's current tier using an
// existing Querier (*sql.DB or *sql.Tx) so transactional callers can verify
// entitlements without Redis I/O or extra pool connections.
func ResolveServerTierCheckedTx(ctx context.Context, q Querier, serverID string) (string, error) {
	if isNilQuerier(q) || serverID == "" {
		return TierGroundspeed, nil
	}
	canonicalID, ok := canonicalServerUUID(serverID)
	if !ok {
		return TierGroundspeed, nil
	}

	rows, err := q.QueryContext(ctx, `
		SELECT tier
		FROM server_subscriptions
		WHERE server_id = $1
		  AND status IN ('active', 'trialing', 'past_due')
		  AND (
			(source IN ('stripe', 'afterburner') AND current_period_end > NOW() - INTERVAL '6 hours')
			OR (source = 'bundle_slot' AND (current_period_end IS NULL OR current_period_end > NOW() - INTERVAL '6 hours'))
			OR (source = 'code' AND (current_period_end IS NULL OR current_period_end > NOW()))
		  )
		ORDER BY CASE tier
			WHEN 'mach3' THEN 3
			WHEN 'mach2' THEN 2
			WHEN 'mach1' THEN 1
			ELSE 0
		END DESC
		LIMIT 1
	`, canonicalID)
	if err != nil {
		slog.Error(serverTierResolveFailedMsg, "failure_class", "server_tier_query", "error", err)
		return TierGroundspeed, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			slog.Warn("failed to close server tier rows", "error", closeErr)
		}
	}()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			slog.Error(serverTierResolveFailedMsg, "failure_class", "server_tier_query", "error", err)
			return TierGroundspeed, err
		}
		return TierGroundspeed, nil
	}

	var tier string
	if err := rows.Scan(&tier); err != nil {
		slog.Error(serverTierResolveFailedMsg, "failure_class", "server_tier_query", "error", err)
		return TierGroundspeed, err
	}
	if err := rows.Err(); err != nil {
		slog.Error(serverTierResolveFailedMsg, "failure_class", "server_tier_query", "error", err)
		return TierGroundspeed, err
	}
	return normalizeServerTier(tier), nil
}

func isNilQuerier(q Querier) bool {
	if q == nil {
		return true
	}
	switch v := q.(type) {
	case *sql.DB:
		return v == nil
	case *sql.Tx:
		return v == nil
	default:
		return false
	}
}

// ResolveServerTiers resolves a batch of server IDs against
// server_subscriptions in a single query. Empty inputs return nil; duplicate
// and empty IDs are collapsed. Non-UUID or missing IDs fail closed to
// TierGroundspeed.
func ResolveServerTiers(ctx context.Context, db Querier, serverIDs []string) map[string]string {
	out, _ := ResolveServerTiersChecked(ctx, db, serverIDs)
	return out
}

func collectValidServerIDs(unique []string) (out map[string]string, byCanonical map[string][]string, validIDs []string) {
	out = make(map[string]string, len(unique))
	// Map canonical lowercase UUID -> all caller-supplied keys (e.g. uppercase
	// UUIDs) so DB results populate every matching entry in out.
	byCanonical = make(map[string][]string, len(unique))
	validIDs = make([]string, 0, len(unique))
	for _, id := range unique {
		out[id] = TierGroundspeed
		canonicalID, ok := canonicalServerUUID(id)
		if !ok {
			continue
		}
		if _, seen := byCanonical[canonicalID]; !seen {
			validIDs = append(validIDs, canonicalID)
		}
		byCanonical[canonicalID] = append(byCanonical[canonicalID], id)
	}
	return out, byCanonical, validIDs
}

func scanServerTierRows(rows *sql.Rows, byCanonical map[string][]string, out map[string]string) error {
	for rows.Next() {
		var id, tier string
		if scanErr := rows.Scan(&id, &tier); scanErr != nil {
			slog.Error(serverTierResolveFailedMsg, "failure_class", "server_tiers_scan", "error", scanErr)
			return scanErr
		}
		normalized := normalizeServerTier(tier)
		for _, callerID := range byCanonical[id] {
			out[callerID] = normalized
		}
	}
	if err := rows.Err(); err != nil {
		slog.Error(serverTierResolveFailedMsg, "failure_class", "server_tiers_rows", "error", err)
		return err
	}
	return nil
}

// ResolveServerTiersChecked resolves a batch of server IDs against
// server_subscriptions and returns any database error separately so callers
// such as ServerCache can avoid caching fail-closed fallbacks on transient DB
// errors.
func ResolveServerTiersChecked(ctx context.Context, db Querier, serverIDs []string) (map[string]string, error) {
	unique := dedupeServerIDs(serverIDs)
	if len(unique) == 0 {
		return nil, nil
	}
	out, byCanonical, validIDs := collectValidServerIDs(unique)
	if isNilQuerier(db) || len(validIDs) == 0 {
		return out, nil
	}

	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT ON (server_id) server_id::text, tier
		FROM server_subscriptions
		WHERE server_id = ANY($1::uuid[])
		  AND status IN ('active', 'trialing', 'past_due')
		  AND (
			(source IN ('stripe', 'afterburner') AND current_period_end > NOW() - INTERVAL '6 hours')
			OR (source = 'bundle_slot' AND (current_period_end IS NULL OR current_period_end > NOW() - INTERVAL '6 hours'))
			OR (source = 'code' AND (current_period_end IS NULL OR current_period_end > NOW()))
		  )
		ORDER BY server_id, CASE tier
			WHEN 'mach3' THEN 3
			WHEN 'mach2' THEN 2
			WHEN 'mach1' THEN 1
			ELSE 0
		END DESC
	`, pq.Array(validIDs))
	if err != nil {
		slog.Error(serverTierResolveFailedMsg, "failure_class", "server_tiers_query", "count", len(validIDs), "error", err)
		return out, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			slog.Error(serverTierResolveFailedMsg, "failure_class", "server_tiers_rows_close", "error", closeErr)
		}
	}()

	if err := scanServerTierRows(rows, byCanonical, out); err != nil {
		return out, err
	}
	return out, nil
}
