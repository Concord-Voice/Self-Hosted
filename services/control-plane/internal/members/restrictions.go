package members

// captureRestrictionsQuery captures a member's live timeout, server mute, and
// server deafen state into server_member_restrictions immediately before the
// membership row is deleted. Expired timeouts are stored as NULL, a row with
// no live restriction writes no tombstone, and server_muted is stored as
// (server_muted OR server_deafened) so the deafen-implies-mute CHECK holds.
const captureRestrictionsQuery = `
INSERT INTO server_member_restrictions (server_id, user_id, timed_out_until, server_muted, server_deafened)
SELECT sm.server_id, sm.user_id,
       CASE WHEN sm.timed_out_until > NOW() THEN sm.timed_out_until END,
       sm.server_muted OR sm.server_deafened, sm.server_deafened
FROM server_members sm
WHERE sm.server_id = $1 AND sm.user_id = $2
  AND (sm.timed_out_until > NOW() OR sm.server_muted OR sm.server_deafened)
ON CONFLICT (server_id, user_id) DO UPDATE
SET timed_out_until = EXCLUDED.timed_out_until,
    server_muted = EXCLUDED.server_muted,
    server_deafened = EXCLUDED.server_deafened
`
