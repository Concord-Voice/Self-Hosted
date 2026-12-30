-- 000264_verified_backup_emails.up.sql
-- Add verified backup addresses and primary email reservations (#108, C5).
-- Legacy unverified users.backup_email is preserved untouched and never used as a
-- verified recovery or MFA target.

SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION user_backup_emails_material_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.material_version := nextval(format('%I.accountguard_material_version_seq', TG_TABLE_SCHEMA)::regclass);
        RETURN NEW;
    END IF;

    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.normalized_email IS DISTINCT FROM OLD.normalized_email THEN
        NEW.material_version := nextval(format('%I.accountguard_material_version_seq', TG_TABLE_SCHEMA)::regclass);
        IF NEW.matures_at IS NOT DISTINCT FROM OLD.matures_at THEN
            NEW.matures_at := accountguard_maturity_stamp();
        END IF;
        IF NEW.enrolled_at IS NOT DISTINCT FROM OLD.enrolled_at THEN
            NEW.enrolled_at := now();
            IF NEW.enrol_class IS NOT DISTINCT FROM OLD.enrol_class THEN
                NEW.enrol_class := NULL;
            END IF;
        END IF;
    ELSE
        NEW.material_version := OLD.material_version;
    END IF;

    RETURN NEW;
END
$$;

CREATE TABLE IF NOT EXISTS user_backup_emails (
    id                    UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email                 VARCHAR(255) NOT NULL,
    normalized_email      VARCHAR(255) NOT NULL,
    mailbox_key           VARCHAR(255) NOT NULL,
    verified_at           TIMESTAMPTZ,
    matures_at            TIMESTAMPTZ  NOT NULL DEFAULT (now() + interval '72 hours'),
    maturity_contested_at TIMESTAMPTZ,
    enrolled_at           TIMESTAMPTZ  NOT NULL DEFAULT now(),
    enrol_class           SMALLINT     DEFAULT 2,
    material_version      BIGINT       NOT NULL DEFAULT 1,
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT user_backup_emails_id_user_id_key UNIQUE (id, user_id),
    CONSTRAINT user_backup_emails_matures_at_finite CHECK (isfinite(matures_at)),
    CONSTRAINT user_backup_emails_enrolled_at_finite CHECK (isfinite(enrolled_at)),
    CONSTRAINT user_backup_emails_enrol_class_range CHECK (enrol_class BETWEEN 1 AND 3)
);

CREATE INDEX IF NOT EXISTS idx_user_backup_emails_user_id
    ON user_backup_emails (user_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_backup_emails_verified_norm_email
    ON user_backup_emails (normalized_email)
    WHERE verified_at IS NOT NULL;

CREATE TRIGGER user_backup_emails_material_trigger
    BEFORE INSERT OR UPDATE OF id, user_id, normalized_email, material_version ON user_backup_emails
    FOR EACH ROW EXECUTE FUNCTION user_backup_emails_material_guard();

ALTER TABLE user_backup_emails
    ENABLE ALWAYS TRIGGER user_backup_emails_material_trigger;

CREATE TABLE IF NOT EXISTS user_email_reservations (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    normalized_email VARCHAR(255) NOT NULL,
    reason           VARCHAR(32)  NOT NULL,
    reserved_until   TIMESTAMPTZ  NOT NULL,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT user_email_reservations_reason_check CHECK (reason IN ('displaced_primary', 'pending_change'))
);

CREATE INDEX IF NOT EXISTS idx_user_email_reservations_norm_email_until
    ON user_email_reservations (normalized_email, reserved_until);

CREATE INDEX IF NOT EXISTS idx_user_email_reservations_user_id
    ON user_email_reservations (user_id);
