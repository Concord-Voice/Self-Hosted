package channelperm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"
)

// Queryer is the minimal query surface shared by *sql.DB and *sql.Tx.
type Queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

const visibleChannelsUserChunkSize = 500

const channelViewersQuery = `
	WITH target AS (
		SELECT p.id, p.type
		FROM channels c
		JOIN channels p
		  ON p.id = COALESCE(c.linked_voice_channel_id, c.id)
		 AND p.server_id = $1
		 AND (c.linked_voice_channel_id IS NULL OR p.type = 'voice')
		WHERE c.id = $2
		  AND c.server_id = $1
		  AND c.type IN ('text', 'bulletin', 'voice')
		  AND p.type IN ('text', 'bulletin', 'voice')
	),
	members AS (
		SELECT sm.user_id
		FROM server_members sm
		WHERE sm.server_id = $1
		  AND ($3::bool OR sm.user_id = ANY($4::uuid[]))
	),
	base_permissions AS (
		SELECT members.user_id,
		       COALESCE(BIT_OR(roles.permissions), 0) AS permissions
		FROM members
		LEFT JOIN member_roles mr
		  ON mr.server_id = $1 AND mr.user_id = members.user_id
		LEFT JOIN roles
		  ON roles.id = mr.role_id AND roles.server_id = $1
		GROUP BY members.user_id
	),
	role_overrides AS (
		SELECT members.user_id,
		       COALESCE(BIT_OR(cpo.allow), 0) AS role_allow,
		       COALESCE(BIT_OR(` + ExpandedChannelDenySQL + `), 0) AS role_deny
		FROM members
		LEFT JOIN member_roles mr
		  ON mr.server_id = $1 AND mr.user_id = members.user_id
		LEFT JOIN roles override_roles
		  ON override_roles.id = mr.role_id AND override_roles.server_id = $1
		LEFT JOIN channel_permission_overrides cpo
		  ON cpo.channel_id = (SELECT target.id FROM target)
		 AND cpo.target_type = 'role'
		 AND cpo.target_id = override_roles.id
		GROUP BY members.user_id
	),
	user_overrides AS (
		SELECT members.user_id,
		       COALESCE(BIT_OR(cpo.allow), 0) AS user_allow,
		       COALESCE(BIT_OR(` + ExpandedChannelDenySQL + `), 0) AS user_deny
		FROM members
		LEFT JOIN channel_permission_overrides cpo
		  ON cpo.channel_id = (SELECT target.id FROM target)
		 AND cpo.target_type = 'user'
		 AND cpo.target_id = members.user_id
		GROUP BY members.user_id
	)
	SELECT members.user_id
	FROM members
	CROSS JOIN target
	JOIN servers s ON s.id = $1
	JOIN base_permissions bp ON bp.user_id = members.user_id
	JOIN role_overrides ro ON ro.user_id = members.user_id
	JOIN user_overrides uo ON uo.user_id = members.user_id
	WHERE (
		s.owner_id = members.user_id
		OR (bp.permissions & $5::bigint) != 0
		OR (
			(
				(
					(bp.permissions | ro.role_allow) & ~ro.role_deny
					| uo.user_allow
				) & ~uo.user_deny
			) &
			CASE WHEN target.type = 'voice' THEN $7::bigint ELSE $6::bigint END
			= CASE WHEN target.type = 'voice' THEN $7::bigint ELSE $6::bigint END
		)
	)
	ORDER BY members.user_id
`

const visibleChannelPermissionCTEs = `,
	members AS (
		SELECT DISTINCT candidate_id AS user_id
		FROM unnest($2::uuid[]) AS supplied(candidate_id)
		JOIN server_members sm
		  ON sm.server_id = $1 AND sm.user_id = supplied.candidate_id
	),
	base_permissions AS (
		SELECT members.user_id,
		       COALESCE(BIT_OR(roles.permissions), 0) AS permissions
		FROM members
		LEFT JOIN member_roles mr
		  ON mr.server_id = $1 AND mr.user_id = members.user_id
		LEFT JOIN roles
		  ON roles.id = mr.role_id AND roles.server_id = $1
		GROUP BY members.user_id
	),
	role_overrides AS (
		SELECT members.user_id,
		       cpo.channel_id AS authority_id,
		       COALESCE(BIT_OR(cpo.allow), 0) AS role_allow,
		       COALESCE(BIT_OR(` + ExpandedChannelDenySQL + `), 0) AS role_deny
		FROM members
		JOIN member_roles mr
		  ON mr.server_id = $1 AND mr.user_id = members.user_id
		JOIN roles override_roles
		  ON override_roles.id = mr.role_id AND override_roles.server_id = $1
		JOIN channel_permission_overrides cpo
		  ON cpo.target_type = 'role'
		 AND cpo.target_id = override_roles.id
		 AND cpo.channel_id IN (SELECT DISTINCT authority_id FROM targets)
		GROUP BY members.user_id, cpo.channel_id
	),
	user_overrides AS (
		SELECT members.user_id,
		       cpo.channel_id AS authority_id,
		       COALESCE(BIT_OR(cpo.allow), 0) AS user_allow,
		       COALESCE(BIT_OR(` + ExpandedChannelDenySQL + `), 0) AS user_deny
		FROM members
		JOIN channel_permission_overrides cpo
		  ON cpo.target_type = 'user'
		 AND cpo.target_id = members.user_id
		 AND cpo.channel_id IN (SELECT DISTINCT authority_id FROM targets)
		GROUP BY members.user_id, cpo.channel_id
	)
`

const visibleChannelPermissionFrom = `
	FROM members
	CROSS JOIN targets
	JOIN servers s ON s.id = $1
	JOIN base_permissions bp ON bp.user_id = members.user_id
	LEFT JOIN role_overrides ro
	  ON ro.user_id = members.user_id AND ro.authority_id = targets.authority_id
	LEFT JOIN user_overrides uo
	  ON uo.user_id = members.user_id AND uo.authority_id = targets.authority_id
`

const visibleChannelPermissionWhere = `
	WHERE (
		s.owner_id = members.user_id
		OR (bp.permissions & $4::bigint) != 0
		OR (
			(
				(
					(bp.permissions | COALESCE(ro.role_allow, 0)) & ~COALESCE(ro.role_deny, 0)
					| COALESCE(uo.user_allow, 0)
				) & ~COALESCE(uo.user_deny, 0)
			) &
			CASE WHEN targets.authority_type = 'voice' THEN $6::bigint ELSE $5::bigint END
			= CASE WHEN targets.authority_type = 'voice' THEN $6::bigint ELSE $5::bigint END
		)
	)
`

const visibleChannelsQuery = `
	WITH targets AS (
		SELECT c.id AS channel_id, p.id AS authority_id, p.type AS authority_type
		FROM unnest($3::uuid[]) AS wanted(id)
		JOIN channels c
		  ON c.id = wanted.id
		 AND c.server_id = $1
		 AND c.type IN ('text', 'bulletin', 'voice')
		JOIN channels p
		  ON p.id = COALESCE(c.linked_voice_channel_id, c.id)
		 AND p.server_id = $1
		 AND (c.linked_voice_channel_id IS NULL OR p.type = 'voice')
		 AND p.type IN ('text', 'bulletin', 'voice')
	)
` + visibleChannelPermissionCTEs + `
	SELECT members.user_id, targets.channel_id
` + visibleChannelPermissionFrom + `
` + visibleChannelPermissionWhere + `
	ORDER BY members.user_id, targets.channel_id
`

// ChannelPageCursor is the stable keyset position for one visible-channel
// traversal. It deliberately carries no visibility decision.
type ChannelPageCursor struct {
	Position int
	Created  *time.Time
	ID       string
}

const visibleChannelPageQuery = `
	WITH targets AS (
		SELECT c.id AS channel_id, c.position, c.created_at,
		       p.id AS authority_id, p.type AS authority_type
		FROM channels c
		JOIN channels p
		  ON p.id = COALESCE(c.linked_voice_channel_id, c.id)
		 AND p.server_id = $1
		 AND (c.linked_voice_channel_id IS NULL OR p.type = 'voice')
		WHERE c.server_id = $1
		  AND c.type IN ('text', 'bulletin', 'voice')
		  AND p.type IN ('text', 'bulletin', 'voice')
		  AND ($3::integer IS NULL OR c.position > $3 OR
		       (c.position = $3 AND ((c.created_at IS NULL AND ($7::timestamptz IS NOT NULL OR c.id > $8))
		        OR (c.created_at, c.id) > ($7, $8))))
	)
` + visibleChannelPermissionCTEs + `
	SELECT targets.channel_id
` + visibleChannelPermissionFrom + `
` + visibleChannelPermissionWhere + `
	ORDER BY targets.position ASC, targets.created_at ASC NULLS LAST, targets.channel_id ASC
	LIMIT $9
`

// FilterUsers returns the subset of candidateUserIDs who are members of
// serverID, can view channelID (through its authority row for linked chats),
// and hold every bit of alsoRequired. alsoRequired == 0 selects viewers.
// Unknown channel types fail closed for owners and administrators as well.
func FilterUsers(
	ctx context.Context,
	q Queryer,
	serverID, channelID string,
	candidateUserIDs []string,
	alsoRequired int64,
) ([]string, error) {
	if len(candidateUserIDs) == 0 {
		return []string{}, nil
	}
	return queryUserIDList(
		ctx,
		q,
		channelViewersQuery,
		"query channel viewers",
		serverID,
		channelID,
		false,
		pq.Array(candidateUserIDs),
		Administrator,
		ViewTextChannels|alsoRequired,
		ViewVoiceChannels|alsoRequired,
	)
}

// ChannelCandidates pairs one channel with the candidate users whose
// visibility in that channel should be checked.
type ChannelCandidates struct {
	ChannelID string
	UserIDs   []string
}

// FilterUsersByChannels returns, for each ChannelCandidates entry, the subset
// of its UserIDs who are members of serverID and can view that ChannelID.
// It delegates to VisibleChannels so the SQL predicate stays single-sourced.
func FilterUsersByChannels(
	ctx context.Context,
	q Queryer,
	serverID string,
	in []ChannelCandidates,
) (map[string][]string, error) {
	result := make(map[string][]string, len(in))
	if len(in) == 0 {
		return result, nil
	}
	channelIDs, userIDs, wanted := collectCandidateSets(in)
	if len(channelIDs) == 0 || len(userIDs) == 0 {
		return result, nil
	}
	visibleByUser, err := VisibleChannels(ctx, q, serverID, userIDs, channelIDs)
	if err != nil {
		return nil, err
	}
	for uid, chs := range visibleByUser {
		for _, chID := range chs {
			if _, ok := wanted[chID][uid]; ok {
				result[chID] = append(result[chID], uid)
			}
		}
	}
	return result, nil
}

func collectCandidateSets(in []ChannelCandidates) (channelIDs, userIDs []string, wanted map[string]map[string]struct{}) {
	userSet := make(map[string]struct{})
	channelSet := make(map[string]struct{}, len(in))
	wanted = make(map[string]map[string]struct{}, len(in))
	for _, entry := range in {
		if entry.ChannelID == "" || len(entry.UserIDs) == 0 {
			continue
		}
		if _, seen := channelSet[entry.ChannelID]; !seen {
			channelSet[entry.ChannelID] = struct{}{}
			channelIDs = append(channelIDs, entry.ChannelID)
		}
		candSet := wanted[entry.ChannelID]
		if candSet == nil {
			candSet = make(map[string]struct{}, len(entry.UserIDs))
			wanted[entry.ChannelID] = candSet
		}
		for _, uid := range entry.UserIDs {
			candSet[uid] = struct{}{}
			userSet[uid] = struct{}{}
		}
	}
	userIDs = make([]string, 0, len(userSet))
	for uid := range userSet {
		userIDs = append(userIDs, uid)
	}
	return channelIDs, userIDs, wanted
}

// AllViewers returns every server member who can currently view channelID.
// Intended for capturing delete-time viewer snapshots inside the deleting
// transaction.
func AllViewers(
	ctx context.Context,
	q Queryer,
	serverID, channelID string,
) ([]string, error) {
	return queryUserIDList(
		ctx,
		q,
		channelViewersQuery,
		"query all channel viewers",
		serverID,
		channelID,
		true,
		pq.Array([]string{}),
		Administrator,
		ViewTextChannels,
		ViewVoiceChannels,
	)
}

// HistoryReaders resolves both the view and history bits against the same
// transaction snapshot, including linked voice authority and overrides.
func HistoryReaders(
	ctx context.Context,
	q Queryer,
	serverID, channelID string,
) ([]string, error) {
	return queryUserIDList(
		ctx,
		q,
		channelViewersQuery,
		"query history readers",
		serverID,
		channelID,
		true,
		pq.Array([]string{}),
		Administrator,
		ViewTextChannels|ReadMessageHistory,
		ViewVoiceChannels|ReadMessageHistory,
	)
}

// VisibleChannels returns, for each userID in userIDs that is a member of
// serverID, the subset of channelIDs that user can view. userIDs are queried in
// chunks of 500 to keep large broadcasts bounded.
func VisibleChannels(
	ctx context.Context,
	q Queryer,
	serverID string,
	userIDs, channelIDs []string,
) (map[string][]string, error) {
	result := make(map[string][]string)
	if len(userIDs) == 0 || len(channelIDs) == 0 {
		return result, nil
	}
	for start := 0; start < len(userIDs); start += visibleChannelsUserChunkSize {
		end := start + visibleChannelsUserChunkSize
		if end > len(userIDs) {
			end = len(userIDs)
		}
		if err := queryVisibleChannelsChunk(ctx, q, serverID, userIDs[start:end], channelIDs, result); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// VisibleChannelPage selects one keyset page from the authorized channel
// stream. Filtering happens before the look-ahead row, so hidden channels do
// not affect its cursor or response shape.
func VisibleChannelPage(
	ctx context.Context,
	q Queryer,
	serverID, userID string,
	after *ChannelPageCursor,
	limit int,
) ([]string, error) {
	if limit < 1 {
		return nil, errors.New("visible channel page limit must be positive")
	}

	var position, created, id any
	if after != nil {
		position, created, id = after.Position, after.Created, after.ID
	}
	return queryUserIDList(
		ctx,
		q,
		visibleChannelPageQuery,
		"query visible channel page",
		serverID,
		pq.Array([]string{userID}),
		position,
		Administrator,
		ViewTextChannels,
		ViewVoiceChannels,
		created,
		id,
		limit,
	)
}

func queryVisibleChannelsChunk(
	ctx context.Context,
	q Queryer,
	serverID string,
	userIDs, channelIDs []string,
	out map[string][]string,
) (returnErr error) {
	rows, err := q.QueryContext(
		ctx,
		visibleChannelsQuery,
		serverID,
		pq.Array(userIDs),
		pq.Array(channelIDs),
		Administrator,
		ViewTextChannels,
		ViewVoiceChannels,
	)
	if err != nil {
		return fmt.Errorf("query visible channels: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close visible channel rows: %w", closeErr))
		}
	}()

	for rows.Next() {
		var userID, channelID string
		if err := rows.Scan(&userID, &channelID); err != nil {
			return fmt.Errorf("scan visible channel row: %w", err)
		}
		out[userID] = append(out[userID], channelID)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate visible channel rows: %w", err)
	}
	return nil
}

func queryUserIDList(
	ctx context.Context,
	q Queryer,
	query, wrapMsg string,
	args ...any,
) (viewerIDs []string, returnErr error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", wrapMsg, err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			viewerIDs = nil
			returnErr = errors.Join(returnErr, fmt.Errorf("close channel viewer rows: %w", closeErr))
		}
	}()

	for rows.Next() {
		var viewerID string
		if err := rows.Scan(&viewerID); err != nil {
			return nil, fmt.Errorf("scan channel viewer row: %w", err)
		}
		viewerIDs = append(viewerIDs, viewerID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate channel viewer rows: %w", err)
	}
	if viewerIDs == nil {
		viewerIDs = []string{}
	}
	return viewerIDs, nil
}
