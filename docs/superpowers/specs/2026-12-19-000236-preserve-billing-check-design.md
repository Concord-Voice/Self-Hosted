# Preserve the server-subscription constraint on rollback

Migration 236 brought the original 231 history up to date. The amended 231 already installed the same check. Neither history records who installed the check, so the rollback must preserve it in both cases.

Concord's migration CLI substitutes a no-op only for the known 236 down step. The version still moves to 235 through golang-migrate under its advisory lock. The numbered SQL files are immutable. Operators crossing this boundary must use the updated Concord CLI. The original 231 rollback still owns teardown of the table.
