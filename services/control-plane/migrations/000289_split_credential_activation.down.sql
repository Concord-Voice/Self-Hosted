-- 000289_split_credential_activation.down.sql
-- Refuses while an account or a pending sign-up has a split credential, because
-- the older server that this rollback is for could not sign it in. It changes
-- nothing else.
--
-- Stop the control plane first: a running one could make a split credential
-- after the check. A refused or failed down leaves 288 dirty with this schema:
-- force 289, never 288, which would let an older server start and the next down
-- run. Delete expired pending_registrations rows if only they block it.
--
-- The CHECKs stay validated. That does no harm to an older server.
SET LOCAL lock_timeout = '3s';

-- The same tables in the same order as 000261 down.
LOCK TABLE pending_registrations, users IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE credential_protocol <> 'legacy')
       OR EXISTS (SELECT 1 FROM pending_registrations WHERE credential_descriptor IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot roll back while an account or a pending sign-up has a split credential'
            USING ERRCODE = 'restrict_violation';
    END IF;
END
$$;
