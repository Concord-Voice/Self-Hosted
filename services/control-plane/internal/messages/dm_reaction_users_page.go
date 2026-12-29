package messages

import "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/purge"

//nolint:gosec // HiddenRangeFilter has a hardcoded alias and placeholder; values remain parameterized.
var dmReactionUsersPageFirstSQL = `
    SELECT mr.user_id, u.username, u.display_name, mr.created_at, mr.id
    FROM dm_message_reactions mr
    INNER JOIN users u ON u.id = mr.user_id
    INNER JOIN dm_messages dm ON dm.id = mr.message_id
    WHERE mr.message_id = $1 AND mr.emoji = $2
      AND erasure_history_can_read('dm', dm.id, $3::uuid)
    ` + purge.HiddenRangeFilter("dm", 3) + `
    ORDER BY mr.created_at ASC, mr.id ASC
    LIMIT $4
`

//nolint:gosec // HiddenRangeFilter has a hardcoded alias and placeholder; values remain parameterized.
var dmReactionUsersPageAfterSQL = `
    SELECT mr.user_id, u.username, u.display_name, mr.created_at, mr.id
    FROM dm_message_reactions mr
    INNER JOIN users u ON u.id = mr.user_id
    INNER JOIN dm_messages dm ON dm.id = mr.message_id
    WHERE mr.message_id = $1 AND mr.emoji = $2
      AND erasure_history_can_read('dm', dm.id, $3::uuid)
    ` + purge.HiddenRangeFilter("dm", 3) + `
      AND (mr.created_at, mr.id) > ($4, $5::uuid)
    ORDER BY mr.created_at ASC, mr.id ASC
    LIMIT $6
`
