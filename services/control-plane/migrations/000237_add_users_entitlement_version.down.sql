-- Migration: add_users_entitlement_version (down)
-- Purpose: Remove entitlement_version column from users.

ALTER TABLE users DROP COLUMN IF EXISTS entitlement_version;
