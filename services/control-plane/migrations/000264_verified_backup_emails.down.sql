-- 000264_verified_backup_emails.down.sql

SET LOCAL lock_timeout = '3s';

DROP TABLE IF EXISTS user_email_reservations;
DROP TRIGGER IF EXISTS user_backup_emails_material_trigger ON user_backup_emails;
DROP TABLE IF EXISTS user_backup_emails;
DROP FUNCTION IF EXISTS user_backup_emails_material_guard();
