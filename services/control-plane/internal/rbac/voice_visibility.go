package rbac

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
)

var errResolverDBUnavailable = errors.New("rbac resolver database is unavailable")

// FilterVisibleChannelIDsForUser narrows candidate voice channel IDs to the
// subset the user can currently view across all servers they belong to, in one
// SQL round-trip.
//
// It reuses the exact RBAC + SBAC visibility rules of GetAllVisibleChannelIDs
// narrowed to voice channels (c.type = 'voice', c.linked_voice_channel_id IS NULL)
// against PermViewVoiceChannels (1 << 9): server membership is mandatory,
// owners and raw Administrators bypass SBAC (preserving MFA visibility
// invariance I-2), role overrides are server-scoped (#2869), and temporary
// move_granted user overrides in channel_permission_overrides are honored.
//
// Empty channelIDs returns (nil, nil) after validating the resolver and userID.
// Nil DB or any malformed UUID fails closed with an error.
func (r *Resolver) FilterVisibleChannelIDsForUser(
	ctx context.Context,
	userID string,
	channelIDs []string,
) (visibleIDs []string, returnErr error) {
	if r == nil || r.db == nil {
		return nil, errResolverDBUnavailable
	}

	canonicalUserID, err := requestid.Canonical(userID)
	if err != nil {
		return nil, fmt.Errorf("invalid user ID: %w", err)
	}

	uniqueChannelIDs, err := dedupeCanonicalUUIDs(channelIDs, "channel")
	if err != nil {
		return nil, err
	}
	if len(uniqueChannelIDs) == 0 {
		return nil, nil
	}

	const query = `
		WITH target_channels AS (
			SELECT c.id, c.server_id
			FROM channels c
			WHERE c.id = ANY($2::uuid[])
			  AND c.type = 'voice'
			  AND c.linked_voice_channel_id IS NULL
		),
		memberships AS (
			SELECT sm.server_id
			FROM server_members sm
			WHERE sm.user_id = $1
			  AND sm.server_id IN (SELECT DISTINCT server_id FROM target_channels)
		),
		user_roles AS (
			SELECT mr.role_id, mr.server_id
			FROM member_roles mr
			INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
			WHERE mr.user_id = $1
			  AND mr.server_id IN (SELECT server_id FROM memberships)
		),
		base_perms AS (
			SELECT mr.server_id,
				COALESCE(BIT_OR(r.permissions), 0) AS perms
			FROM member_roles mr
			INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
			WHERE mr.user_id = $1
			  AND mr.server_id IN (SELECT server_id FROM memberships)
			GROUP BY mr.server_id
		),
		channel_overrides AS (
			SELECT
				cpo.channel_id,` + sbacChannelOverrideColumns + `
			FROM channel_permission_overrides cpo
			INNER JOIN target_channels tc ON tc.id = cpo.channel_id
			INNER JOIN memberships m ON m.server_id = tc.server_id
			WHERE (
				(cpo.target_type = 'role' AND cpo.target_id IN (
					SELECT ur.role_id FROM user_roles ur WHERE ur.server_id = tc.server_id
				))
				OR (cpo.target_type = 'user' AND cpo.target_id = $1)
			)
			GROUP BY cpo.channel_id
		)
		SELECT tc.id
		FROM target_channels tc
		INNER JOIN memberships m ON m.server_id = tc.server_id
		INNER JOIN servers s ON s.id = tc.server_id
		LEFT JOIN base_perms bp ON bp.server_id = tc.server_id
		LEFT JOIN channel_overrides co ON co.channel_id = tc.id
		WHERE
			s.owner_id = $1
			OR (COALESCE(bp.perms, 0) & $3::bigint) != 0
			OR (
				(
					(
						(COALESCE(bp.perms, 0) | COALESCE(co.role_allow, 0)) & ~COALESCE(co.role_deny, 0)
						| COALESCE(co.user_allow, 0)
					) & ~COALESCE(co.user_deny, 0)
				) & $4::bigint
				!= 0
			)
		ORDER BY tc.id
	`

	rows, err := r.db.QueryContext(
		ctx,
		query,
		canonicalUserID,
		pq.Array(uniqueChannelIDs),
		int64(PermAdministrator),
		int64(PermViewVoiceChannels),
	)
	if err != nil {
		return nil, fmt.Errorf("query visible voice channels for user: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			visibleIDs = nil
			returnErr = errors.Join(returnErr, fmt.Errorf("close visible voice channel rows: %w", closeErr))
		}
	}()

	visibleIDs = make([]string, 0, len(uniqueChannelIDs))
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return nil, fmt.Errorf("scan visible voice channel row: %w", err)
		}
		visibleIDs = append(visibleIDs, channelID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate visible voice channel rows: %w", err)
	}
	sort.Strings(visibleIDs)
	return visibleIDs, nil
}

// FilterVisibleUsersForChannelsFresh evaluates all candidate voice channels in
// serverID against candidateUserIDs in one fresh SQL round-trip, bypassing the
// permission cache.
//
// It generalizes filterVisibleUserIDsForChannel across multiple voice channels
// (c.type = 'voice', c.linked_voice_channel_id IS NULL) in serverID, enforcing
// active server membership, owner/raw-Administrator bypasses (preserving MFA
// visibility invariance I-2), server-scoped role permissions and role overrides
// (#2869), synced category overrides materialized into channel_permission_overrides,
// and user overrides (including is_temporary = TRUE move_granted rows) against
// PermViewVoiceChannels (1 << 9).
//
// Returns map[channelID][]sortedVisibleUserID. Empty channelIDs or
// candidateUserIDs returns an empty map after validating inputs. Nil DB or any
// malformed UUID fails closed with an error.
func (r *Resolver) FilterVisibleUsersForChannelsFresh(
	ctx context.Context,
	serverID string,
	channelIDs []string,
	candidateUserIDs []string,
) (visibleByChannel map[string][]string, returnErr error) {
	if r == nil || r.db == nil {
		return nil, errResolverDBUnavailable
	}

	canonicalServerID, err := requestid.Canonical(serverID)
	if err != nil {
		return nil, fmt.Errorf("invalid server ID: %w", err)
	}

	uniqueChannelIDs, err := dedupeCanonicalUUIDs(channelIDs, "channel")
	if err != nil {
		return nil, err
	}
	uniqueCandidateIDs, err := dedupeCanonicalUUIDs(candidateUserIDs, "candidate user")
	if err != nil {
		return nil, err
	}
	if len(uniqueChannelIDs) == 0 || len(uniqueCandidateIDs) == 0 {
		return map[string][]string{}, nil
	}

	const query = `
		WITH targets AS (
			SELECT c.id AS channel_id
			FROM channels c
			WHERE c.server_id = $1
			  AND c.id = ANY($2::uuid[])
			  AND c.type = 'voice'
			  AND c.linked_voice_channel_id IS NULL
		),
		candidates AS (
			SELECT DISTINCT candidate_id AS user_id
			FROM unnest($3::uuid[]) AS supplied(candidate_id)
		),
		members AS (
			SELECT candidates.user_id
			FROM candidates
			JOIN server_members sm
			  ON sm.server_id = $1 AND sm.user_id = candidates.user_id
		),
		member_server_roles AS (
			SELECT members.user_id, roles.id AS role_id, roles.permissions
			FROM members
			JOIN member_roles mr
			  ON mr.server_id = $1 AND mr.user_id = members.user_id
			JOIN roles
			  ON roles.id = mr.role_id AND roles.server_id = $1
		),
		base_permissions AS (
			SELECT members.user_id,
			       COALESCE(BIT_OR(msr.permissions), 0) AS permissions
			FROM members
			LEFT JOIN member_server_roles msr
			  ON msr.user_id = members.user_id
			GROUP BY members.user_id
		),
		role_overrides AS (
			SELECT cpo.channel_id,
			       msr.user_id,
			       COALESCE(BIT_OR(cpo.allow), 0) AS role_allow,
			       COALESCE(BIT_OR(cpo.deny), 0) AS role_deny
			FROM channel_permission_overrides cpo
			JOIN targets t
			  ON t.channel_id = cpo.channel_id
			JOIN member_server_roles msr
			  ON cpo.target_type = 'role' AND cpo.target_id = msr.role_id
			GROUP BY cpo.channel_id, msr.user_id
		),
		user_overrides AS (
			SELECT cpo.channel_id,
			       members.user_id,
			       COALESCE(BIT_OR(cpo.allow), 0) AS user_allow,
			       COALESCE(BIT_OR(cpo.deny), 0) AS user_deny
			FROM channel_permission_overrides cpo
			JOIN targets t
			  ON t.channel_id = cpo.channel_id
			JOIN members
			  ON cpo.target_type = 'user' AND cpo.target_id = members.user_id
			GROUP BY cpo.channel_id, members.user_id
		)
		SELECT t.channel_id, members.user_id
		FROM targets t
		CROSS JOIN members
		JOIN servers s ON s.id = $1
		JOIN base_permissions bp ON bp.user_id = members.user_id
		LEFT JOIN role_overrides ro
		  ON ro.channel_id = t.channel_id AND ro.user_id = members.user_id
		LEFT JOIN user_overrides uo
		  ON uo.channel_id = t.channel_id AND uo.user_id = members.user_id
		WHERE
			s.owner_id = members.user_id
			OR (bp.permissions & $4::bigint) != 0
			OR (
				(
					(
						(bp.permissions | COALESCE(ro.role_allow, 0)) & ~COALESCE(ro.role_deny, 0)
						| COALESCE(uo.user_allow, 0)
					) & ~COALESCE(uo.user_deny, 0)
				) & $5::bigint
				!= 0
			)
		ORDER BY t.channel_id, members.user_id
	`

	rows, err := r.db.QueryContext(
		ctx,
		query,
		canonicalServerID,
		pq.Array(uniqueChannelIDs),
		pq.Array(uniqueCandidateIDs),
		int64(PermAdministrator),
		int64(PermViewVoiceChannels),
	)
	if err != nil {
		return nil, fmt.Errorf("query visible users for voice channels: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			visibleByChannel = nil
			returnErr = errors.Join(returnErr, fmt.Errorf("close visible users for voice channels rows: %w", closeErr))
		}
	}()

	visibleByChannel = make(map[string][]string, len(uniqueChannelIDs))
	for rows.Next() {
		var channelID, userID string
		if err := rows.Scan(&channelID, &userID); err != nil {
			return nil, fmt.Errorf("scan visible user for voice channel row: %w", err)
		}
		visibleByChannel[channelID] = append(visibleByChannel[channelID], userID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate visible users for voice channels rows: %w", err)
	}
	for channelID := range visibleByChannel {
		sort.Strings(visibleByChannel[channelID])
	}
	return visibleByChannel, nil
}

func dedupeCanonicalUUIDs(rawIDs []string, label string) ([]string, error) {
	if len(rawIDs) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(rawIDs))
	unique := make([]string, 0, len(rawIDs))
	for _, raw := range rawIDs {
		canonical, err := requestid.Canonical(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid %s ID: %w", label, err)
		}
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		unique = append(unique, canonical)
	}
	sort.Strings(unique)
	return unique, nil
}
