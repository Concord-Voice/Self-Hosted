-- 000260_verified_backup_emails.down.sql

SET LOCAL lock_timeout = '3s';

DROP TABLE IF EXISTS user_email_reservations;
DROP TRIGGER IF EXISTS accountguard_material ON user_backup_emails;
DROP TABLE IF EXISTS user_backup_emails;
DROP FUNCTION IF EXISTS accountguard_material_user_backup_emails();
