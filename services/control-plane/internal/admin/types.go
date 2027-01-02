package admin

import "time"

// The Admin* type prefix below is the plan-mandated naming contract for #1688,
// referenced consistently across the admin package's tasks (AdminRepo, AdminUser,
// AdminCredential, AdminStatus). The slight admin.AdminX stutter that revive's
// `exported` rule flags is accepted to keep those cross-task names stable; each
// type therefore carries a targeted //nolint:revive directive.

// AdminStatus is the lifecycle state of an admin_users row (#1688). An admin is
// created `pending_enrollment` (password set, no hardware key yet), flips to
// `active` once a WebAuthn key is registered, and is `disabled` on revocation.
// The string values mirror the CHECK constraint in migration 000077.
//
//nolint:revive // Admin* prefix is the #1688 cross-task naming contract (see file header).
type AdminStatus string

const (
	// StatusPending is a freshly bootstrapped admin awaiting WebAuthn enrollment.
	StatusPending AdminStatus = "pending_enrollment"
	// StatusActive is a fully enrolled admin (password + ≥1 hardware key).
	StatusActive AdminStatus = "active"
	// StatusDisabled is a deactivated admin; no login is possible.
	StatusDisabled AdminStatus = "disabled"
)

// AdminUser is a platform-admin identity, fully isolated from end-user accounts.
// Username is an operator handle (NOT an email — no PII). PasswordHash is an
// Argon2id encoded hash produced by internal/auth.HashPassword.
//
//nolint:revive // Admin* prefix is the #1688 cross-task naming contract (see file header).
type AdminUser struct {
	ID                   string
	Username             string
	PasswordHash         string
	Status               AdminStatus
	CredentialGeneration int64
	SessionGeneration    int64
	CreatedAt            time.Time
	UpdatedAt            time.Time
	DisabledAt           *time.Time
}

// AdminCredential is a registered WebAuthn/FIDO2 authenticator bound to an admin.
// CredentialID, PublicKey, and AAGUID are raw bytes (the AAGUID is allow-list
// checked at enrollment). An admin may hold ≥1 credential (backup keys are
// encouraged to avoid lockout).
//
//nolint:revive // Admin* prefix is the #1688 cross-task naming contract (see file header).
type AdminCredential struct {
	ID             string
	AdminID        string
	CredentialID   []byte
	PublicKey      []byte
	AAGUID         []byte
	SignCount      int64
	CredentialName string
	Transports     []string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

// Audit event_type constants written to admin_audit_log (#1688). They name the
// security-relevant admin lifecycle events; the audit row also carries a
// success/failure/denied result and a sanitized actor handle (never secrets).
const (
	// EventLoginSuccess marks a completed 2-factor admin login.
	EventLoginSuccess = "login_success"
	// EventLoginFailure marks a rejected password or WebAuthn step.
	EventLoginFailure = "login_failure"
	// EventLogout marks an explicit admin logout (session revoked).
	EventLogout = "logout"
	// EventLockout marks an account/IP entering exponential-backoff lockout. It is
	// reserved: the lock is taken inside the Redis script, which writes no audit
	// row, so nothing emits this event today. A refused guess is recorded as a
	// denied EventLoginFailure or EventEnrollComplete row with reason locked_out.
	EventLockout = "lockout"
	// EventEnrollComplete marks a pending admin flipping to active on WebAuthn enrollment.
	EventEnrollComplete = "enroll_complete"
	// EventCredentialRevoked marks a hardware key being disabled. Not a credential value.
	EventCredentialRevoked = "credential_revoked" // #nosec G101 -- event-type label, not a secret
	// EventBootstrap marks a break-glass adminctl verb (bootstrap,
	// reset-enrollment, unlock) run from the host shell.
	EventBootstrap = "bootstrap"
	// EventAdminCreated marks an admin asking the console to create another
	// admin (VULN-139): a success once the pending admin exists, a denial when
	// the step-up is missing or fails. Successes are what other admins are told
	// about at their next sign-in.
	EventAdminCreated = "admin_created"
	// EventCredentialAdded marks a signed-in admin registering another
	// hardware key for themselves: a success once it is stored, a denial when
	// the step-up, the cap or the attestation refuses it.
	EventCredentialAdded = "credential_added" // #nosec G101 -- event-type label, not a secret
	// EventSignInNoticeAck marks an admin session acknowledging the sign-in
	// notice it displayed; its detail holds the acknowledged cursor.
	EventSignInNoticeAck = "signin_notice_ack"
	// EventServerRead marks an admin reading server status, health or logs
	// through the host agent (#186).
	EventServerRead = "server_read"
	// EventServerWrite marks an admin asking the host agent to run a write
	// action (#188), whether it started, was refused or failed.
	EventServerWrite = "server_write"
	// EventAgeAccountReenabled marks an authorized operator re-enabling an
	// age-disabled user account (#62), or a denied/failed attempt to do so.
	EventAgeAccountReenabled = "age_account_reenabled"
	// EventServiceInvite marks issuing, revoking, or changing service-admission
	// invites or service roles (Self-Hosted#115). Never stores plaintext codes.
	EventServiceInvite = "service_invite"
	// EventDirectoryServerDelisted marks an admin reactively delisting a server
	// from the Airspace public directory for TOS/abuse enforcement.
	EventDirectoryServerDelisted = "directory_server_delisted"
	// EventDirectoryServerReinstated marks an admin lifting a reactive TOS
	// delist on an Airspace server.
	EventDirectoryServerReinstated = "directory_server_reinstated"
	// EventDirectoryAllowlistGranted marks an admin granting a server explicit
	// bypass of Tier-3 brand/authority reserved-term checks.
	EventDirectoryAllowlistGranted = "directory_allowlist_granted"
	// EventDirectoryAllowlistRevoked marks an admin revoking a server's
	// reserved-term allowlist entry (with atomic hard-revoke cleanup).
	EventDirectoryAllowlistRevoked = "directory_allowlist_revoked"
)
