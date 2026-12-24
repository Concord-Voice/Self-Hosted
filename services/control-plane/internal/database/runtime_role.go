package database

import "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dbroles"

// RuntimeRoleNames returns the control-plane runtime roles that migration
// 000229 creates for the database dbName: the NOLOGIN runtime group and the
// login role. Both end in the first 32 lowercase hex digits of the SHA-256 of
// the database name, the value of PostgreSQL's
// left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), so
// the names are per database and constant for a given name. For the self-host database
// "concord" they are always concord_rt_7a039460d488c46aab1a70265bf960d0 and
// concord_app_7a039460d488c46aab1a70265bf960d0. The deploy tooling builds
// the runtime DSN and the login-role ensure step from login, never from a
// fixed name. The audit role concord_admin_rt_<sha> follows the same rule
// and is derived in SQL by internal/admin. The derivation lives in the leaf
// package dbroles so test helpers can share it without an import cycle.
func RuntimeRoleNames(dbName string) (group, login string) {
	return dbroles.RuntimeRoleNames(dbName)
}
