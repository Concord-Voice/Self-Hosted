package entitlements

import (
	"context"
	"database/sql"
)

// ServerTierResolver resolves a server's current subscription tier. *ServerCache
// satisfies it (Redis read-through, fail-closed to Groundspeed). Handlers depend
// on this interface so enforcement logic can be tested with a stub, without a
// live Redis — mirroring TierResolver on the user axis.
type ServerTierResolver interface {
	GetServerTier(ctx context.Context, serverID string) string
	GetServerTiers(ctx context.Context, serverIDs []string) map[string]string
}

// ResolveServerTier returns the server's current tier. This is the SINGLE,
// inert "Mach hook" seam: there is no server-subscription table yet (only the
// user-scoped subscriptions table exists), so EVERY server resolves to
// TierGroundspeed today.
//
// When server subscriptions ship (v1.0 / #211, group plans #1150), the real
// query lands HERE and nowhere else — the cache, the endpoint, and downstream
// gates already read through this function, so no caller changes. The query
// MUST fail closed to TierGroundspeed on sql.ErrNoRows OR any error (least
// privilege): a DB hiccup can never escalate a server to Mach. entitlements
// ForServer() is the fail-closed validation chokepoint for the returned string.
//
// The db parameter is accepted now (mirroring ResolveTier) so the signature is
// stable when the real query lands; it is intentionally unused today.
func ResolveServerTier(_ context.Context, _ *sql.DB, _ string) string {
	// Inert hook — see doc comment. No server-subscription source exists yet.
	return TierGroundspeed
}

// ResolveServerTiers returns the current tiers for a batch of server IDs.
// This is the batched companion to ResolveServerTier and shares the same inert
// seam until server subscriptions (#1556) ship: every unique non-empty ID
// resolves to TierGroundspeed (least privilege). Returns nil when serverIDs
// contains no non-empty IDs.
func ResolveServerTiers(_ context.Context, _ *sql.DB, serverIDs []string) map[string]string {
	if len(serverIDs) == 0 {
		return nil
	}
	res := make(map[string]string, len(serverIDs))
	for _, id := range serverIDs {
		if id == "" {
			continue
		}
		res[id] = TierGroundspeed
	}
	if len(res) == 0 {
		return nil
	}
	return res
}
