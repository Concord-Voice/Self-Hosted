SET LOCAL lock_timeout = '5s';
LOCK TABLE messages, dm_messages, message_id_quota_capacity, message_id_quota_pools,
 message_id_quota_pool_shards, message_id_quota_author_bindings, message_id_quota_server_bindings IN ACCESS EXCLUSIVE MODE NOWAIT;
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM message_id_quota_capacity WHERE activated)
 OR EXISTS (SELECT 1 FROM message_id_quota_pools)
 OR EXISTS (SELECT 1 FROM message_id_quota_author_bindings)
 OR EXISTS (SELECT 1 FROM message_id_quota_server_bindings) THEN
 RAISE EXCEPTION 'refusing to discard message ID quota configuration'; END IF;
END $$;
CREATE OR REPLACE FUNCTION charge_message_id_reservation_quota() RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    account_limit BIGINT;
    start_shard INTEGER;
    candidate_shard SMALLINT;
BEGIN
    -- The reservation BEFORE INSERT trigger has already claimed NEW.id. An
    -- AFTER ROW trigger runs only for an actual insert, not a same-ID retry
    -- handled by ON CONFLICT. A raised error rolls both writes back.
    SELECT max_per_account INTO account_limit
    FROM message_id_reservation_policy WHERE singleton = TRUE;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = 'check_violation',
            CONSTRAINT = 'message_id_reservation_account_quota',
            MESSAGE = 'message storage capacity exhausted';
    END IF;

    IF account_limit = 0 THEN
        RAISE EXCEPTION USING
            ERRCODE = 'check_violation',
            CONSTRAINT = 'message_id_reservation_account_quota',
            MESSAGE = 'message storage capacity exhausted';
    END IF;

    INSERT INTO message_id_reservation_account_usage (user_id, issued)
    VALUES (NEW.user_id, 1)
    ON CONFLICT (user_id) DO UPDATE
        SET issued = message_id_reservation_account_usage.issued + 1
        WHERE message_id_reservation_account_usage.issued < account_limit;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = 'check_violation',
            CONSTRAINT = 'message_id_reservation_account_quota',
            MESSAGE = 'message storage capacity exhausted';
    END IF;

    -- Spread independent accounts over 64 row locks. The random start is
    -- server-selected, not derived from a client-controlled message ID.
    -- On a full shard, read the remaining candidates before updating them;
    -- an exhausted budget must not run 64 failed UPDATE statements per send.
    start_shard := floor(random() * 64)::INTEGER;
    UPDATE message_id_reservation_quota
    SET issued = issued + 1
    WHERE shard = start_shard AND issued < max_issued;
    IF FOUND THEN
        RETURN NEW;
    END IF;

    FOR candidate_shard IN
        SELECT shard FROM message_id_reservation_quota
        WHERE shard <> start_shard AND issued < max_issued
        ORDER BY ((shard::INTEGER - start_shard + 64) % 64)
    LOOP
        UPDATE message_id_reservation_quota
        SET issued = issued + 1
        WHERE shard = candidate_shard AND issued < max_issued;
        IF FOUND THEN
            RETURN NEW;
        END IF;
    END LOOP;

    RAISE EXCEPTION USING
        ERRCODE = 'check_violation',
        CONSTRAINT = 'message_id_reservation_global_quota',
        MESSAGE = 'message storage capacity exhausted';
END;
$$;


DROP FUNCTION message_id_quota_grant(UUID, BIGINT);
DROP FUNCTION message_id_quota_raise_ceiling(BIGINT);
DROP FUNCTION message_id_quota_activate();
DROP FUNCTION message_id_quota_bind_server(UUID, UUID);
DROP FUNCTION message_id_quota_bind_author(UUID, UUID);
DROP FUNCTION message_id_quota_resize_staged_pool(UUID, BIGINT);
DROP FUNCTION message_id_quota_create_pool(BOOLEAN, BIGINT);
DROP TABLE message_id_quota_server_bindings;
DROP TABLE message_id_quota_author_bindings;
DROP TRIGGER message_id_quota_shard_guard ON message_id_quota_pool_shards;
DROP TRIGGER message_id_quota_shard_no_truncate ON message_id_quota_pool_shards;
DROP FUNCTION message_id_quota_guard_shard();
DROP TABLE message_id_quota_pool_shards;
DROP TABLE message_id_quota_pools;
DROP TRIGGER message_id_quota_capacity_guard ON message_id_quota_capacity;
DROP TRIGGER message_id_quota_capacity_no_truncate ON message_id_quota_capacity;
DROP FUNCTION message_id_quota_guard_capacity();
DROP TABLE message_id_quota_capacity;
