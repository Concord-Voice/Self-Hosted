-- Dormant until an operator stages finite pools and calls message_id_quota_activate().
SET LOCAL lock_timeout = '5s';
CREATE TABLE message_id_quota_capacity (
 singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
 activated BOOLEAN NOT NULL DEFAULT FALSE,
 installation_ceiling BIGINT NOT NULL DEFAULT 0 CHECK (installation_ceiling >= 0),
 legacy_issued BIGINT NOT NULL DEFAULT 0 CHECK (legacy_issued >= 0),
 funded BIGINT NOT NULL DEFAULT 0 CHECK (funded >= 0),
 CHECK (legacy_issued + funded <= installation_ceiling)
);
INSERT INTO message_id_quota_capacity(singleton) VALUES (TRUE);
CREATE TABLE message_id_quota_pools (
 pool_id UUID PRIMARY KEY,
 is_public BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE UNIQUE INDEX message_id_quota_one_public ON message_id_quota_pools (is_public) WHERE is_public;
CREATE TABLE message_id_quota_pool_shards (
 pool_id UUID NOT NULL REFERENCES message_id_quota_pools(pool_id) ON DELETE RESTRICT,
 shard SMALLINT NOT NULL CHECK (shard BETWEEN 0 AND 63),
 issued BIGINT NOT NULL DEFAULT 0,
 max_issued BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY (pool_id, shard), CHECK (issued >= 0 AND max_issued >= issued)
);
CREATE TABLE message_id_quota_author_bindings (
 user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 pool_id UUID NOT NULL REFERENCES message_id_quota_pools(pool_id) ON DELETE RESTRICT
);
CREATE TABLE message_id_quota_server_bindings (
 server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
 pool_id UUID NOT NULL REFERENCES message_id_quota_pools(pool_id) ON DELETE RESTRICT
);

-- Capacity is a one-way escrow. Disposable test databases may reset it in
-- replica mode; ordinary operator statements cannot refund or deactivate it.
CREATE FUNCTION message_id_quota_guard_capacity() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 IF current_setting('session_replication_role') = 'replica' THEN
     IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
     RETURN NEW;
 END IF;
 IF TG_OP = 'UPDATE' AND NEW.singleton = OLD.singleton
    AND NEW.installation_ceiling >= OLD.installation_ceiling
    AND NEW.legacy_issued >= OLD.legacy_issued AND NEW.funded >= OLD.funded
    AND ((OLD.activated AND NEW.activated) OR
         (NOT OLD.activated AND NEW.activated)) THEN
     RETURN NEW;
 END IF;
 RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
     CONSTRAINT = 'message_id_reservation_quota_monotonic', MESSAGE = 'message capacity escrow cannot be reduced or removed';
END $$;
CREATE TRIGGER message_id_quota_capacity_guard BEFORE UPDATE OR DELETE ON message_id_quota_capacity
 FOR EACH ROW EXECUTE FUNCTION message_id_quota_guard_capacity();
CREATE TRIGGER message_id_quota_capacity_no_truncate BEFORE TRUNCATE ON message_id_quota_capacity
 FOR EACH STATEMENT EXECUTE FUNCTION reject_message_id_reservation_quota_truncate();
ALTER TABLE message_id_quota_capacity ENABLE ALWAYS TRIGGER message_id_quota_capacity_guard;
ALTER TABLE message_id_quota_capacity ENABLE ALWAYS TRIGGER message_id_quota_capacity_no_truncate;

-- Funded and spent capacity is never recycled, including after erasure.
CREATE FUNCTION message_id_quota_guard_shard() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE v_active BOOLEAN;
BEGIN
 IF current_setting('session_replication_role') = 'replica' THEN
     IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
     RETURN NEW;
 END IF;
 IF TG_OP = 'UPDATE' AND NEW.pool_id = OLD.pool_id AND NEW.shard = OLD.shard
    AND NEW.issued >= OLD.issued AND NEW.max_issued >= OLD.max_issued THEN RETURN NEW; END IF;
 IF TG_OP = 'UPDATE' AND NEW.pool_id = OLD.pool_id AND NEW.shard = OLD.shard
    AND OLD.issued = 0 AND NEW.issued = 0 AND NEW.max_issued < OLD.max_issued THEN
     SELECT activated INTO v_active FROM message_id_quota_capacity WHERE singleton FOR UPDATE;
     IF NOT v_active THEN RETURN NEW; END IF;
 END IF;
 RAISE EXCEPTION USING ERRCODE = 'integrity_constraint_violation',
     CONSTRAINT = 'message_id_reservation_quota_monotonic', MESSAGE = 'funded message capacity cannot be removed';
END $$;
CREATE TRIGGER message_id_quota_shard_guard BEFORE UPDATE OR DELETE ON message_id_quota_pool_shards
 FOR EACH ROW EXECUTE FUNCTION message_id_quota_guard_shard();
CREATE TRIGGER message_id_quota_shard_no_truncate BEFORE TRUNCATE ON message_id_quota_pool_shards
 FOR EACH STATEMENT EXECUTE FUNCTION reject_message_id_reservation_quota_truncate();
ALTER TABLE message_id_quota_pool_shards ENABLE ALWAYS TRIGGER message_id_quota_shard_guard;
ALTER TABLE message_id_quota_pool_shards ENABLE ALWAYS TRIGGER message_id_quota_shard_no_truncate;

-- Operator API: stage a pool before activation, or create and fund one
-- afterwards. Active creation serializes with grants and ceiling increases.
CREATE FUNCTION message_id_quota_create_pool(p_public BOOLEAN, p_cap BIGINT) RETURNS UUID LANGUAGE plpgsql AS $$
DECLARE c message_id_quota_capacity%ROWTYPE;
        p_pool UUID := gen_random_uuid();
BEGIN
 SELECT * INTO c FROM message_id_quota_capacity WHERE singleton FOR UPDATE;
 IF NOT FOUND OR p_cap IS NULL OR p_cap < 0 THEN RAISE EXCEPTION 'invalid pool'; END IF;
 IF c.activated AND p_cap > c.installation_ceiling - c.legacy_issued - c.funded THEN
     RAISE EXCEPTION 'invalid quota allocation';
 END IF;
 INSERT INTO message_id_quota_pools VALUES (p_pool, p_public);
 INSERT INTO message_id_quota_pool_shards(pool_id, shard, max_issued)
 SELECT p_pool, n, p_cap / 64 + CASE WHEN n < p_cap % 64 THEN 1 ELSE 0 END FROM generate_series(0,63) n;
 IF c.activated THEN
     UPDATE message_id_quota_capacity SET funded = funded + p_cap WHERE singleton;
 END IF;
 RETURN p_pool;
END $$;
-- Operator API: resize an unspent staged pool before activation. The capacity
-- lock serializes this adjustment with activation and other staging operations.
CREATE FUNCTION message_id_quota_resize_staged_pool(p_pool UUID, p_cap BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
BEGIN
 PERFORM 1 FROM message_id_quota_capacity WHERE singleton AND NOT activated FOR UPDATE;
 IF NOT FOUND OR p_cap IS NULL OR p_cap < 0 OR NOT EXISTS (SELECT 1 FROM message_id_quota_pools WHERE pool_id = p_pool) THEN
     RAISE EXCEPTION 'invalid staged pool resize';
 END IF;
 UPDATE message_id_quota_pool_shards
 SET max_issued = p_cap / 64 + CASE WHEN shard < p_cap % 64 THEN 1 ELSE 0 END
 WHERE pool_id = p_pool;
END $$;
-- Operator API: admit live authors and servers only to protected pools.
CREATE FUNCTION message_id_quota_bind_author(p_user UUID, p_pool UUID) RETURNS VOID LANGUAGE plpgsql AS $$
BEGIN
 PERFORM 1 FROM message_id_quota_pools WHERE pool_id = p_pool AND NOT is_public;
 IF NOT FOUND THEN RAISE EXCEPTION 'protected pool required'; END IF;
 INSERT INTO message_id_quota_author_bindings VALUES (p_user,p_pool)
 ON CONFLICT (user_id) DO UPDATE SET pool_id = EXCLUDED.pool_id;
END $$;
CREATE FUNCTION message_id_quota_bind_server(p_server UUID, p_pool UUID) RETURNS VOID LANGUAGE plpgsql AS $$
BEGIN
 PERFORM 1 FROM message_id_quota_pools WHERE pool_id = p_pool AND NOT is_public;
 IF NOT FOUND THEN RAISE EXCEPTION 'protected pool required'; END IF;
 INSERT INTO message_id_quota_server_bindings VALUES (p_server,p_pool)
 ON CONFLICT (server_id) DO UPDATE SET pool_id = EXCLUDED.pool_id;
END $$;
-- Operator API: fence both insert streams, preserve legacy issuance, seal old shards,
-- and publish the new accounting atomically. Stop legacy ceiling adjustments
-- at cutover; the quota table lock also serializes any adjustment in flight.
-- A lock timeout aborts the cutover.
CREATE FUNCTION message_id_quota_activate() RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE v_issued BIGINT; v_ceiling BIGINT; v_funded BIGINT;
BEGIN
 PERFORM set_config('lock_timeout','5s',true);
 LOCK TABLE messages, dm_messages IN SHARE ROW EXCLUSIVE MODE;
 PERFORM 1 FROM message_id_quota_capacity WHERE singleton AND NOT activated FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'quota already activated'; END IF;
 LOCK TABLE message_id_reservation_quota IN SHARE ROW EXCLUSIVE MODE;
 SELECT sum(issued), sum(max_issued) INTO v_issued, v_ceiling FROM message_id_reservation_quota;
 SELECT coalesce(sum(max_issued),0) INTO v_funded FROM message_id_quota_pool_shards;
 IF NOT EXISTS (SELECT 1 FROM message_id_quota_pools p JOIN message_id_quota_pool_shards s USING(pool_id) WHERE p.is_public GROUP BY p.pool_id HAVING sum(s.max_issued) > 0)
    OR v_funded > v_ceiling - v_issued THEN RAISE EXCEPTION 'invalid quota allocation'; END IF;
 UPDATE message_id_reservation_quota SET max_issued = issued;
 UPDATE message_id_quota_capacity SET activated = TRUE, installation_ceiling = v_ceiling, legacy_issued = v_issued, funded = v_funded WHERE singleton;
END $$;
-- Operator API: raise the installation ceiling only after verifying backing storage.
CREATE FUNCTION message_id_quota_raise_ceiling(p_ceiling BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
BEGIN
 UPDATE message_id_quota_capacity SET installation_ceiling = p_ceiling
 WHERE singleton AND activated AND p_ceiling > installation_ceiling;
 IF NOT FOUND THEN RAISE EXCEPTION 'ceiling must increase after activation'; END IF;
END $$;
-- Operator API: add positive capacity after activation, serialized against all grants.
CREATE FUNCTION message_id_quota_grant(p_pool UUID, p_cap BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE c message_id_quota_capacity%ROWTYPE;
BEGIN
 SELECT * INTO c FROM message_id_quota_capacity WHERE singleton FOR UPDATE;
 IF NOT c.activated OR p_cap IS NULL OR p_cap <= 0 OR p_cap > c.installation_ceiling - c.legacy_issued - c.funded
    OR NOT EXISTS (SELECT 1 FROM message_id_quota_pools WHERE pool_id = p_pool) THEN RAISE EXCEPTION 'invalid quota grant'; END IF;
 UPDATE message_id_quota_pool_shards SET max_issued = max_issued + p_cap / 64 + CASE WHEN shard < p_cap % 64 THEN 1 ELSE 0 END WHERE pool_id = p_pool;
 UPDATE message_id_quota_capacity SET funded = funded + p_cap WHERE singleton;
END $$;

CREATE OR REPLACE FUNCTION charge_message_id_reservation_quota() RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    account_limit BIGINT;
    start_shard INTEGER;
    candidate_shard SMALLINT;
    selected_pool UUID;
    pool_active BOOLEAN;
    author_pool UUID;
    server_pool UUID;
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

    SELECT activated INTO pool_active FROM message_id_quota_capacity WHERE singleton;
    IF pool_active THEN
        -- Binding changes wait for a protected debit already in flight.
        SELECT pool_id INTO author_pool FROM message_id_quota_author_bindings
        WHERE user_id = NEW.user_id FOR SHARE;
        IF TG_TABLE_NAME = 'messages' AND author_pool IS NOT NULL THEN
            SELECT sb.pool_id INTO server_pool FROM channels c
            JOIN message_id_quota_server_bindings sb ON sb.server_id = c.server_id
            WHERE c.id = NEW.channel_id FOR SHARE OF sb;
            IF author_pool = server_pool THEN selected_pool := author_pool; END IF;
        ELSIF TG_TABLE_NAME = 'dm_messages' THEN
            selected_pool := author_pool;
        END IF;
        IF selected_pool IS NULL THEN
            SELECT pool_id INTO selected_pool FROM message_id_quota_pools WHERE is_public;
        END IF;
        start_shard := floor(random() * 64)::INTEGER;
        UPDATE message_id_quota_pool_shards SET issued = issued + 1
        WHERE pool_id = selected_pool AND shard = start_shard AND issued < max_issued;
        IF FOUND THEN RETURN NEW; END IF;
        FOR candidate_shard IN
            SELECT shard FROM message_id_quota_pool_shards
            WHERE pool_id = selected_pool AND shard <> start_shard AND issued < max_issued
            ORDER BY ((shard::INTEGER - start_shard + 64) % 64)
        LOOP
            UPDATE message_id_quota_pool_shards SET issued = issued + 1
            WHERE pool_id = selected_pool AND shard = candidate_shard AND issued < max_issued;
            IF FOUND THEN RETURN NEW; END IF;
        END LOOP;
        RAISE EXCEPTION USING ERRCODE = 'check_violation',
            CONSTRAINT = 'message_id_reservation_global_quota', MESSAGE = 'message storage capacity exhausted';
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


-- Administrative entry points are owner-operated; no PUBLIC function grant.
REVOKE ALL ON FUNCTION message_id_quota_create_pool(BOOLEAN, BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION message_id_quota_resize_staged_pool(UUID, BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION message_id_quota_bind_author(UUID, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION message_id_quota_bind_server(UUID, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION message_id_quota_activate() FROM PUBLIC;
REVOKE ALL ON FUNCTION message_id_quota_grant(UUID, BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION message_id_quota_raise_ceiling(BIGINT) FROM PUBLIC;
