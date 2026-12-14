package database

import "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dbroles"

// RuntimeRoleNames returns the control-plane runtime roles that migration
// 000229 creates for the database dbName: the NOLOGIN runtime group and the
// login role. Both end in the lowercase hex md5 of the database name, the same
// value as PostgreSQL's md5(current_database()), so the names are per
// database and constant for a given name. For the self-host database
// "concord" they are always concord_rt_5b0ffbd3218541ee7a1587fcc6de565a and
// concord_app_5b0ffbd3218541ee7a1587fcc6de565a. The deploy tooling builds
// the runtime DSN and the login-role ensure step from login, never from a
// fixed name. The audit role concord_admin_rt_<md5> follows the same rule
// and is derived in SQL by internal/admin. The derivation lives in the leaf
// package dbroles so test helpers can share it without an import cycle.
func RuntimeRoleNames(dbName string) (group, login string) {
	return dbroles.RuntimeRoleNames(dbName)
}
