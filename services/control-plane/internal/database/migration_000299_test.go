package database_test

import (
	"testing"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

// m299Items makes one item for each combination of the rules: erasure choice,
// authorship, grant, a second admitted erasure, message state, audience limit
// and hold. Without a grant or a listing, another viewer has it.
const m299Items = `CREATE TEMP TABLE m299 AS
	SELECT gen_random_uuid() AS item, gen_random_uuid() AS context, gen_random_uuid() AS audience, *
	FROM unnest(ARRAY['channel','dm','file']) kind,
	     unnest(ARRAY['none','keep_eligible','purge_authored']) action,
	     unnest(ARRAY[true,false]) admitted, unnest(ARRAY[true,false]) authored, unnest(ARRAY[true,false]) granted,
	     unnest(ARRAY['none','granted','other']) second,
	     unnest(ARRAY['live','timed','expired','moved','missing']) message,
	     unnest(ARRAY['none','denied','listed','unlisted']) audience_limit,
	     unnest(ARRAY['none','active','released']) hold`

// Migration 000299 keeps every access decision, the owner and the rights of
// the reader function, and stops the nested call that PostgreSQL plans again
// for each message.
func TestMigration000299_KeepsReaderRules(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := tx.Exec(query, args...)
		require.NoError(t, err)
	}
	const viewer = "00000000-0000-4000-8000-000000000299"
	const other = "00000000-0000-4000-8000-000000000300"
	exec(`SET LOCAL session_replication_role = replica`) // no parent rows
	exec(m299Items)
	exec(`CREATE TEMP TABLE m299_ops AS SELECT gen_random_uuid() AS id, *
		FROM (SELECT * FROM unnest(ARRAY['keep_eligible','purge_authored']) action, unnest(ARRAY[true,false]) admitted
			UNION ALL SELECT 'second', true) o`)
	exec(`INSERT INTO erasure_history_operations (operation_id, nonce, action, review_revision, scope_revision,
			capability_version, disclosure_version, receipt_digest, state, expires_at, receipt_expires_at,
			admitted_at, resolved_at, active_done)
		SELECT id, gen_random_uuid(), CASE action WHEN 'second' THEN 'keep_eligible' ELSE action END, 'r', 's', 'c', 'd', decode(repeat('00', 32), 'hex'),
			CASE WHEN admitted THEN 'completed' ELSE 'expired' END, now() + interval '1 hour', now() + interval '1 hour',
			CASE WHEN admitted THEN now() END, CASE WHEN admitted THEN now() END, admitted FROM m299_ops`)
	exec(`INSERT INTO erasure_history_items (operation_id, kind, item_id, context_id, authored)
		SELECT o.id, kind, item, context, authored FROM m299 JOIN m299_ops o USING (action, admitted)
		UNION ALL SELECT o.id, kind, item, context, authored FROM m299 JOIN m299_ops o ON o.action = 'second' WHERE second <> 'none'`)
	exec(`INSERT INTO erasure_history_reader_grants (operation_id, kind, item_id, viewer_id)
		SELECT o.id, kind, item, CASE WHEN granted THEN $1::uuid ELSE $2 END FROM m299 JOIN m299_ops o USING (action, admitted)
		UNION ALL SELECT o.id, kind, item, CASE second WHEN 'granted' THEN $1::uuid ELSE $2 END
		FROM m299 JOIN m299_ops o ON o.action = 'second' WHERE second <> 'none'`, viewer, other)
	exec(`INSERT INTO messages (id, channel_id, user_id, content, key_version, expires_at)
		SELECT item, CASE message WHEN 'moved' THEN gen_random_uuid() ELSE context END, $1, 'x', 1,
			CASE message WHEN 'expired' THEN now() - interval '1 hour' WHEN 'timed' THEN now() + interval '1 hour' END
		FROM m299 WHERE kind = 'channel' AND message <> 'missing'`, viewer)
	exec(`INSERT INTO dm_messages (id, conversation_id, user_id, content, key_version, expires_at)
		SELECT item, CASE message WHEN 'moved' THEN gen_random_uuid() ELSE context END, $1, 'x', 1,
			CASE message WHEN 'expired' THEN now() - interval '1 hour' WHEN 'timed' THEN now() + interval '1 hour' END
		FROM m299 WHERE kind = 'dm' AND message <> 'missing'`, viewer)
	exec(`INSERT INTO erasure_history_item_audience_limits (audience_id, kind, item_id, context_id, deny_all)
		SELECT audience, kind, item, context, audience_limit = 'denied' FROM m299 WHERE audience_limit <> 'none'`)
	exec(`INSERT INTO erasure_history_item_audience_viewers (audience_id, viewer_id)
		SELECT audience, CASE audience_limit WHEN 'unlisted' THEN $2 ELSE $1::uuid END
		FROM m299 WHERE audience_limit <> 'none'`, viewer, other)
	exec(`INSERT INTO erasure_history_holds (operation_id, kind, item_id, basis, custodian, review_at, released_at)
		SELECT gen_random_uuid(), kind, item, 'case', 'lead', now(), CASE hold WHEN 'released' THEN now() END
		FROM m299 WHERE hold <> 'none'`)

	readable := func() (items []string) {
		t.Helper()
		require.NoError(t, tx.QueryRow(`SELECT COALESCE(array_agg(concat_ws(' ', kind, action, admitted, authored, granted, second,
				message, audience_limit, hold) ORDER BY item), '{}')
			FROM m299 WHERE erasure_history_can_read(kind, item, $1)`, viewer).Scan(pq.Array(&items)))
		return items
	}
	identity := func() (s string) {
		t.Helper()
		require.NoError(t, tx.QueryRow(`SELECT concat_ws('|', oid, proowner, proacl, proconfig, provolatile, proisstrict,
			prosecdef, proparallel) FROM pg_proc WHERE proname = 'erasure_history_can_read'`).Scan(&s))
		return s
	}
	nested := func() (n bool) {
		t.Helper()
		require.NoError(t, tx.QueryRow(`SELECT prosrc LIKE '%erasure_history_reader_eligible(%'
			FROM pg_proc WHERE proname = 'erasure_history_can_read'`).Scan(&n))
		return n
	}
	up := migrationReadFile(t, "../../migrations/000299_erasure_reader_single_plan.up.sql")
	down := migrationReadFile(t, "../../migrations/000299_erasure_reader_single_plan.down.sql")

	require.False(t, nested())
	newRules := readable()
	id := identity()
	exec(down)
	require.True(t, nested())
	oldRules := readable()
	require.Equal(t, id, identity())
	exec(up)
	require.False(t, nested())
	require.Equal(t, id, identity())

	require.Equal(t, oldRules, newRules)
	var total int
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM m299`).Scan(&total))
	t.Logf("%d of %d combinations are readable", len(newRules), total)
	require.NotEmpty(t, newRules)
	require.Less(t, len(newRules), total)
}
