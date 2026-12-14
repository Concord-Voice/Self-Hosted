// Package dbroles derives the control-plane runtime role names. It imports
// nothing from the module, so test helpers that internal/database's own tests
// use can call it without an import cycle. internal/database.RuntimeRoleNames
// delegates here; nothing else may derive or hard-code the names.
package dbroles

import (
	"crypto/sha256"
	"encoding/hex"
)

// RuntimeRoleNames returns the NOLOGIN runtime group and the login role that
// migration 000229 creates for the database dbName. Both end in the first 32
// lowercase hex digits of the SHA-256 of the database name, the value of
// PostgreSQL's left(encode(sha256(convert_to(current_database(), 'UTF8')),
// 'hex'), 32). 32 digits keep concord_admin_rt_<suffix> inside the 63-byte
// role-name limit.
func RuntimeRoleNames(dbName string) (group, login string) {
	sum := sha256.Sum256([]byte(dbName))
	suffix := hex.EncodeToString(sum[:16])
	return "concord_rt_" + suffix, "concord_app_" + suffix
}
