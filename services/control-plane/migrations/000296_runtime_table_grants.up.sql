-- 000296: state the runtime group's grants on the tables that 000229 to 000295
-- set one by one, in one place. GRANT and REVOKE lock no table, so writers do
-- not wait.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format($q$REVOKE INSERT, UPDATE, DELETE ON
    account_key_bindings,
    accountguard_state,
    admin_audit_log,
    authority_outbox,
    expiration_held_stamps_evidence,
    expiration_keep_pins_evidence,
    linked_chat_sync_receipts,
    message_id_quota_author_bindings,
    message_id_quota_capacity,
    message_id_quota_pool_shards,
    message_id_quota_pools,
    message_id_quota_server_bindings,
    message_id_reservation_account_usage,
    message_id_reservation_policy,
    message_id_reservation_quota,
    message_id_reservation_rollout,
    permission_override_strip_receipts,
    runtime_role_registry,
    schema_migrations
FROM %I$q$, rt);
    EXECUTE format($q$REVOKE UPDATE, DELETE ON
    authority_realms,
    erasure_history_content_progress,
    erasure_history_mutations,
    server_identity
FROM %I$q$, rt);
    EXECUTE format($q$REVOKE DELETE ON
    erasure_history_holds,
    erasure_history_item_audience_limits,
    erasure_media_generation_registry,
    erasure_media_reclaim_obligations,
    erasure_media_reclaim_states,
    local_recovery_tokens,
    service_invites
FROM %I$q$, rt);
    EXECUTE format('REVOKE UPDATE ON erasure_history_item_audience_viewers FROM %I', rt);

    -- A table-level REVOKE also removes column grants: set the ones of 000258
    -- and 000260 again.
    EXECUTE format('GRANT INSERT (account_id, request_id, endpoint, lane, op, body, intent_digest) '
                   'ON authority_outbox TO %I', rt);
    EXECUTE format('GRANT UPDATE (state, outcome, attempts, next_attempt_at, claimed_until, last_error_class, resolved_at) '
                   'ON authority_outbox TO %I', rt);
    EXECUTE format('GRANT INSERT (user_id, status, registered_at) ON account_key_bindings TO %I', rt);
    EXECUTE format('GRANT UPDATE (status, realm_id, request_id, intent_digest, root_digest, ek_binding_digest, '
                   'key_version, credential_epoch_digest, receipt, blocked_reason, activated_at, '
                   'challenge_digest, challenge_expires_at, updated_at) '
                   'ON account_key_bindings TO %I', rt);
END
$$;
