-- Collection storage preflight (operator-run, read-only; PostgreSQL 16).
-- Returns counts only. Run before 000268 and retain the result as evidence.
SELECT 'server_bans.reason_length' AS check_name, count(*)::bigint AS violating_rows
FROM server_bans WHERE reason IS NOT NULL AND char_length(reason) > 512
UNION ALL
SELECT 'channel_groups.position_range' AS check_name, count(*)::bigint AS violating_rows
FROM channel_groups WHERE position < 0 OR position >= 500;
-- Rollout: apply 000268 after this query. It adds each check only at zero.
-- Re-run after application validation, then apply 000269. A non-zero count
-- leaves that check absent/NOT VALID; repair is an explicit data-preserving
-- operator action, never an automatic startup migration.
