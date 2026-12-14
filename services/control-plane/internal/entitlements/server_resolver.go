package entitlements

import (
	"context"
	"database/sql"
	"errors"
	"log"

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

func normalizeServerTier(tier string) string {
	switch tier {
	case TierMach1, TierMach2, TierMach3:
		return tier
	default:
		return TierGroundspeed
	}
}

// ResolveServerTier resolves a server's current tier from server_subscriptions.
// Fails closed to TierGroundspeed when db is nil, serverID is empty or not a
// valid UUID, no live subscription row exists, or a database error occurs.
func ResolveServerTier(ctx context.Context, db *sql.DB, serverID string) string {
	if db == nil || serverID == "" {
		return TierGroundspeed
	}
	if _, err := uuid.Parse(serverID); err != nil {
		return TierGroundspeed
	}

	var tier string
	err := db.QueryRowContext(ctx, `
		SELECT tier
		FROM server_subscriptions
		WHERE server_id = $1
		  AND status IN ('active', 'trialing', 'past_due')
		  AND (current_period_end IS NULL OR current_period_end > NOW())
		ORDER BY CASE tier
			WHEN 'mach3' THEN 3
			WHEN 'mach2' THEN 2
			WHEN 'mach1' THEN 1
			ELSE 0
		END DESC
		LIMIT 1
	`, serverID).Scan(&tier)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("entitlements: ResolveServerTier query failed for server %q: %v", serverID, err)
		}
		return TierGroundspeed
	}
	return normalizeServerTier(tier)
}

// ResolveServerTiers resolves a batch of server IDs against
// server_subscriptions in a single query. Empty inputs return nil; duplicate
// and empty IDs are collapsed. Non-UUID or missing IDs fail closed to
// TierGroundspeed.
func ResolveServerTiers(ctx context.Context, db *sql.DB, serverIDs []string) map[string]string {
	unique := dedupeServerIDs(serverIDs)
	if len(unique) == 0 {
		return nil
	}
	out := make(map[string]string, len(unique))
	validIDs := make([]string, 0, len(unique))
	for _, id := range unique {
		out[id] = TierGroundspeed
		if _, err := uuid.Parse(id); err == nil {
			validIDs = append(validIDs, id)
		}
	}
	if db == nil || len(validIDs) == 0 {
		return out
	}

	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT ON (server_id) server_id::text, tier
		FROM server_subscriptions
		WHERE server_id = ANY($1::uuid[])
		  AND status IN ('active', 'trialing', 'past_due')
		  AND (current_period_end IS NULL OR current_period_end > NOW())
		ORDER BY server_id, CASE tier
			WHEN 'mach3' THEN 3
			WHEN 'mach2' THEN 2
			WHEN 'mach1' THEN 1
			ELSE 0
		END DESC
	`, pq.Array(validIDs))
	if err != nil {
		log.Printf("entitlements: ResolveServerTiers query failed: %v", err)
		return out
	}
	defer rows.Close()

	for rows.Next() {
		var id, tier string
		if scanErr := rows.Scan(&id, &tier); scanErr != nil {
			log.Printf("entitlements: ResolveServerTiers scan failed: %v", scanErr)
			continue
		}
		out[id] = normalizeServerTier(tier)
	}
	if err := rows.Err(); err != nil {
		log.Printf("entitlements: ResolveServerTiers rows error: %v", err)
	}
	return out
}
