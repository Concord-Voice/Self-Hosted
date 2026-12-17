-- Migration: add_users_entitlement_version (up)
-- Purpose: Add monotonic entitlement_version sequence column to users for cross-replica fan-out ordering.

ALTER TABLE users
  ADD COLUMN entitlement_version BIGINT NOT NULL DEFAULT 0
  CHECK (entitlement_version >= 0);
