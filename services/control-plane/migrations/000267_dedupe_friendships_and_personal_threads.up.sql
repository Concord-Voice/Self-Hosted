-- Deduplicate personal threads and mirrored friendship pairs before adding
-- unique indexes in 000268 and 000269.

-- Keep the oldest personal thread per user; clear is_personal on any extras
-- without deleting conversations or messages.
WITH ranked_personal AS (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY created_by
               ORDER BY created_at ASC, id ASC
           ) AS rn
    FROM dm_conversations
    WHERE is_personal = TRUE
)
UPDATE dm_conversations dc
SET is_personal = FALSE,
    updated_at = NOW()
FROM ranked_personal rp
WHERE dc.id = rp.id
  AND rp.rn > 1;

-- Keep one friendship row per unordered user pair, preferring blocked over
-- accepted over pending (tie-break: oldest created_at, then id). Deleting only
-- losing rows preserves the surviving row and its direction without firing
-- INSERT/UPDATE triggers on blocked rows.
WITH ranked_friendships AS (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY LEAST(requester_id, addressee_id), GREATEST(requester_id, addressee_id)
               ORDER BY
                   CASE status
                       WHEN 'blocked' THEN 1
                       WHEN 'accepted' THEN 2
                       WHEN 'pending' THEN 3
                       ELSE 4
                   END ASC,
                   created_at ASC,
                   id ASC
           ) AS rn
    FROM friendships
)
DELETE FROM friendships f
USING ranked_friendships rf
WHERE f.id = rf.id
  AND rf.rn > 1;
