package database

import (
	"crypto/md5" // #nosec G501 -- names a role, as PostgreSQL md5() does; not a security hash
	"encoding/hex"
)

// RuntimeRoleNames returns the control-plane runtime roles that migration
// 000220 creates for the database dbName: the NOLOGIN runtime group and the
// login role. Both end in the lowercase hex md5 of the database name, the same
// value as PostgreSQL's md5(current_database()), so the names are per
// database and constant for a given name. For the self-host database
// "concord" they are always concord_rt_5b0ffbd3218541ee7a1587fcc6de565a and
// concord_app_5b0ffbd3218541ee7a1587fcc6de565a. The deploy tooling builds
// the runtime DSN and the login-role ensure step from login, never from a
// fixed name. The audit role concord_admin_rt_<md5> follows the same rule
// and is derived in SQL by internal/admin.
func RuntimeRoleNames(dbName string) (group, login string) {
	sum := md5.Sum([]byte(dbName)) // #nosec G401 -- role name derivation only
	suffix := hex.EncodeToString(sum[:])
	return "concord_rt_" + suffix, "concord_app_" + suffix
}
