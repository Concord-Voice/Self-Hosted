-- Normalize redemption_codes limits and servers.name values prior to adding
-- check constraints. Runs with ROW EXCLUSIVE locks only (no ACCESS EXCLUSIVE).
SET LOCAL lock_timeout = '5s';

UPDATE redemption_codes
   SET max_redemptions = 1
 WHERE single_use = TRUE
   AND (max_redemptions IS NULL OR max_redemptions > 1);

UPDATE redemption_codes
   SET max_redemptions = 1,
       revoked_at = COALESCE(revoked_at, NOW())
 WHERE max_redemptions <= 0;

-- Canonical lock order: servers -> server_directory_listings.
WITH updated_servers AS (
    UPDATE servers AS s
       SET name = CASE
           WHEN char_length(c.candidate) < 3 THEN 'Server ' || left(s.id::text, 8)
           ELSE c.candidate
       END
      FROM (
          SELECT id,
                 btrim(left(btrim(regexp_replace(
                     name,
                     E'[\u0001-\u001f\u007f-\u009f\u2028\u2029]+',
                     ' ',
                     'g'
                 )), 100)) AS candidate
            FROM servers
           WHERE name ~ E'[\u0001-\u001f\u007f-\u009f\u2028\u2029]'
              OR name <> btrim(name)
              OR char_length(name) NOT BETWEEN 3 AND 100
      ) AS c
     WHERE s.id = c.id
    RETURNING s.id, s.name
)
UPDATE server_directory_listings AS sdl
   SET search_document = to_tsvector(
           'simple',
           concat_ws(
               ' ',
               u.name,
               sdl.description,
               array_to_string(sdl.tags, ' '),
               array_to_string(sdl.keywords, ' ')
           )
       ),
       updated_at = NOW()
  FROM updated_servers AS u
 WHERE sdl.server_id = u.id;
