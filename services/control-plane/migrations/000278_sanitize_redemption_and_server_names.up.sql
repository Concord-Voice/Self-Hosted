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
                 ), E' \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000'), 100), E' \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000') AS candidate
            FROM servers
           WHERE name ~ E'[\u0001-\u001f\u007f-\u009f\u2028\u2029]'
              OR name <> btrim(name, E' \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000')
              OR char_length(name) NOT BETWEEN 3 AND 100
      ) AS c
     WHERE s.id = c.id
    RETURNING s.id, s.name
)
UPDATE server_directory_listings AS sdl
   SET search_document = to_tsvector(
           'simple',
           regexp_replace(
               lower(
                   regexp_replace(
                       normalize(
                           concat_ws(
                               ' ',
                               u.name,
                               sdl.description,
                               array_to_string(sdl.tags, ' '),
                               array_to_string(sdl.keywords, ' ')
                           ),
                           NFKD
                       ),
                       E'[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]+',
                       '',
                       'g'
                   )
               ),
               E'[[:punct:][:space:]]+',
               ' ',
               'g'
           )
       ),
       updated_at = NOW()
  FROM updated_servers AS u
 WHERE sdl.server_id = u.id;
