// Package dbroles derives the control-plane runtime role names. It imports
// nothing from the module, so test helpers that internal/database's own tests
// use can call it without an import cycle. internal/database.RuntimeRoleNames
// delegates here; nothing else may derive or hard-code the names.
package dbroles

import (
	"crypto/md5" // #nosec G501 -- names a role, as PostgreSQL md5() does; not a security hash
	"encoding/hex"
)

// RuntimeRoleNames returns the NOLOGIN runtime group and the login role that
// migration 000229 creates for the database dbName. Both end in the lowercase
// hex md5 of the database name, the value of PostgreSQL's
// md5(current_database()).
func RuntimeRoleNames(dbName string) (group, login string) {
	// #nosec G401 -- a role name, as PostgreSQL md5() makes it; not a security hash
	sum := md5.Sum([]byte(dbName)) // NOSONAR -- a role name that must equal PostgreSQL md5(current_database())
	suffix := hex.EncodeToString(sum[:])
	return "concord_rt_" + suffix, "concord_app_" + suffix
}
