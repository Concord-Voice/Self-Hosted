// Package admin implements platform-admin authentication for the Concord Voice
// Admin/Operations console (#1688): a separate admin identity isolated from
// end-user accounts, password (Argon2id) plus mandatory WebAuthn/FIDO2
// hardware-key authentication, opaque Redis-backed sessions, and an append-only
// audit log. See [internal]specs/2026-06-20-1688-admin-auth-design.md.
package admin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/cvnetoidc"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/hostagent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/managedredis"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// verbBootstrap and verbResetEnrollment name the first-admin and break-glass
// recovery subcommands (extracted to satisfy go:S1192: each recurs as the
// dispatch case, the flag-set name and the audit detail).
const (
	verbBootstrap       = "bootstrap"
	verbResetEnrollment = "reset-enrollment"
)

// verbUnlock is the lockout recovery subcommand name.
const verbUnlock = "unlock"

// verbReenableAgeAccount is the age-verification account re-enablement subcommand name (#62).
const verbReenableAgeAccount = "reenable-age-account"

// adminCtlUsage is the one verb list shown for a missing or unknown verb.
const adminCtlUsage = "bootstrap|reset-enrollment|unlock|lookup-id|export-agent-authorizer|service-invite|service-role|reenable-age-account|issue-user-recovery|oidc-client|oidc-key"

const agentAuthorizerProjectionPath = "/etc/concord-voice/agent-authorizers/authorizers.json"

// adminCtlDeps bundles the injected collaborators an adminctl verb operates on.
// Tests construct this against the isolated PG/Redis stack and an in-memory
// stdin/stdout, so the verbs run with no real TTY and no global state.
type adminCtlDeps struct {
	db           *sql.DB
	instanceType string
	repo         *AdminRepo
	audit        *AuditLog
	enroll       *EnrollmentStore
	// lockout is the sign-in lockout the unlock verb clears.
	lockout *Lockout
	// redis backs user_disabled:<id> denylist cleanup on reenable-age-account.
	redis *redis.Client
	// enrollBaseURL is the console origin the printed enrollment URL points at
	// (e.g. https://admin.example.org). Derived from the admin RP origins.
	enrollBaseURL string
	rpID          string
	rpOrigins     []string
	stdin         io.Reader
	stdout        io.Writer
	stderr        io.Writer
	// Empty outside the Host Agent compose overlay; a reset then uses the legacy path.
	authorizerProjectionPath string
	listAuthorizers          func(string) ([]hostagent.AuthorizerListing, error)
	serviceInvites           *serviceinvites.Service
	oidcStore                *cvnetoidc.Store
}

type discardSecurityEvents struct{}

func (discardSecurityEvents) Emit(context.Context, securityevent.Event) {
	// Intentionally discard telemetry outside production.
}
func (discardSecurityEvents) Close() error { return nil }

type securityEventsOpener func() (securityevent.Emitter, io.Closer, error)

// RunAdminCtl is the entrypoint for the `control-plane admin <verb>` subcommand
// (bootstrap / reset-enrollment / unlock). It is invoked out-of-band via `docker exec` on
// the server for first-admin provisioning and break-glass recovery — never via
// the GitHub deploy pipeline (the trust anchor is host shell access, not CI).
//
// It is a thin wrapper: it parses the verb, loads config, opens the DB + Redis,
// builds adminCtlDeps, and delegates to the testable runAdminCtl. Returns a
// process exit code.
func RunAdminCtl(args []string) int {
	if len(args) == 0 {
		outf(os.Stderr, "usage: control-plane admin <%s> [flags]\n"+
			"       control-plane admin unlock [--] <username>\n", adminCtlUsage)
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		outf(os.Stderr, "admin: load config: %v\n", err)
		return 1
	}

	db, err := database.New(cfg.DatabaseURL)
	if err != nil {
		outf(os.Stderr, "admin: open database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()

	var rdb *redis.Client
	if cfg.RedisCredentialMode == "managed" {
		tlsConfig, tlsErr := database.ManagedRedisTLSConfig(cfg.RedisEndpoint, cfg.RedisTLS, cfg.RedisTLSCAFile)
		if tlsErr != nil {
			outf(os.Stderr, "admin: managed redis TLS invalid\n")
			return 1
		}
		reader, readerErr := managedredis.NewInfisicalReader(cfg.RedisInfisicalURL, cfg.RedisInfisicalClientID, managedredis.ClientSecretFile, nil)
		if readerErr != nil {
			outf(os.Stderr, "admin: managed redis provider invalid\n")
			return 1
		}
		scope := managedredis.SecretScope{Project: cfg.RedisInfisicalProjectID, Environment: cfg.RedisInfisicalEnvironment,
			Path: cfg.RedisInfisicalPath, Name: "REDIS_CONTROL_PLANE_CREDENTIAL"}
		rdb, _, err = database.OpenManagedRedis(cfg.RedisEndpoint, tlsConfig, reader, scope)
	} else {
		rdb, err = database.NewRedisClient(cfg.RedisURL)
	}
	if err != nil {
		outf(os.Stderr, "admin: open redis: %v\n", err)
		return 1
	}
	defer func() { _ = rdb.Close() }()

	openSecurityEvents := func() (securityevent.Emitter, io.Closer, error) {
		if cfg.Environment != "production" {
			return discardSecurityEvents{}, discardSecurityEvents{}, nil
		}
		writer, openErr := securityevent.Open(securityevent.ControlPlanePath, securityevent.ServiceControlPlane, adminCtlSecurityEventLogger(cfg.Environment))
		if openErr != nil {
			return nil, nil, openErr
		}
		return writer, writer, nil
	}
	deps := adminCtlDeps{
		db:            db,
		instanceType:  cfg.InstanceType,
		repo:          NewAdminRepo(db),
		audit:         NewAuditLog(db),
		enroll:        NewEnrollmentStore(rdb),
		lockout:       NewLockout(rdb, nil),
		redis:         rdb,
		enrollBaseURL: enrollBaseURL(cfg),
		rpID:          cfg.AdminWebAuthnRPID,
		rpOrigins:     cfg.AdminWebAuthnRPOrigins,
		stdin:         os.Stdin,
		stdout:        os.Stdout,
		stderr:        os.Stderr,
	}
	var publicServiceID uuid.UUID
	if idErr := db.QueryRowContext(context.Background(), `SELECT public_service_id FROM server_identity LIMIT 1`).Scan(&publicServiceID); idErr == nil && publicServiceID != uuid.Nil {
		deps.serviceInvites = serviceinvites.NewService(db, publicServiceID)
	}
	deps.oidcStore = buildAdminOIDCStore(cfg, db)
	if hostAgentProjectionEnabled(filepath.Dir(agentAuthorizerProjectionPath)) {
		deps.authorizerProjectionPath = agentAuthorizerProjectionPath
	}
	return runAdminCtlWithSecurityEvents(context.Background(), deps, args, openSecurityEvents)
}

// hostAgentProjectionEnabled detects the root-owned mount even when an operator
// overrides the process environment. Any Lstat error other than absence enables
// the guard so the authorizer loader can reject unsafe or unreadable paths.
func hostAgentProjectionEnabled(dir string) bool {
	if os.Getenv("HOST_AGENT_AUTHORIZER_PROJECTION") == "1" {
		return true
	}
	_, err := os.Lstat(dir)
	return !errors.Is(err, os.ErrNotExist)
}

func adminCtlSecurityEventLogger(environment string) *logger.Logger {
	return logger.New(environment)
}

func runAdminCtlWithSecurityEvents(ctx context.Context, deps adminCtlDeps, args []string, open securityEventsOpener) (code int) {
	events, closer, err := open()
	if err != nil {
		outf(deps.stdout, "admin: open security events: %v\n", err)
		return 1
	}
	defer func() {
		if closeErr := closer.Close(); closeErr != nil {
			outf(deps.stdout, "admin: close security events: %v\n", closeErr)
			code = 1
		}
	}()
	deps.audit.SetSecurityEvents(events)
	return runAdminCtl(ctx, deps, args)
}

// enrollBaseURL picks the console origin for the printed enrollment URL: the
// first configured admin RP origin, else a localhost fallback for dev.
func enrollBaseURL(cfg *config.Config) string {
	if len(cfg.AdminWebAuthnRPOrigins) > 0 {
		return strings.TrimRight(cfg.AdminWebAuthnRPOrigins[0], "/")
	}
	return "https://localhost:8443"
}

// runAdminCtl dispatches a parsed verb against injected deps. Split from
// RunAdminCtl so tests drive it with an isolated stack + in-memory stdin/stdout.
func runAdminCtl(ctx context.Context, deps adminCtlDeps, args []string) int {
	verb := args[0]
	rest := args[1:]
	switch verb {
	case verbBootstrap:
		if err := runBootstrap(ctx, deps, rest); err != nil {
			outf(deps.stdout, "admin bootstrap failed: %v\n", err)
			return 1
		}
		return 0
	case verbResetEnrollment:
		if err := runResetEnrollment(ctx, deps, rest); err != nil {
			outf(deps.stdout, "admin reset-enrollment failed: %v\n", err)
			return 1
		}
		return 0
	case verbUnlock:
		if err := runUnlock(ctx, deps, rest); err != nil {
			outf(deps.stdout, "admin unlock failed: %v\n", err)
			return 1
		}
		return 0
	case "lookup-id":
		if err := runLookupAdminID(ctx, deps, rest); err != nil {
			outf(deps.stderr, "admin lookup-id failed: %v\n", err)
			return 1
		}
		return 0
	case "export-agent-authorizer":
		if err := runExportAgentAuthorizer(ctx, deps, rest); err != nil {
			outf(deps.stderr, "admin export-agent-authorizer failed: %v\n", err)
			return 1
		}
		return 0
	case verbReenableAgeAccount:
		if err := runReenableAgeAccount(ctx, deps, rest); err != nil {
			outf(deps.stderr, "admin reenable-age-account failed: %v\n", err)
			return 1
		}
		return 0
	case verbServiceInvite:
		if err := runServiceInviteCLI(ctx, deps, rest); err != nil {
			outf(deps.stderr, "admin service-invite failed: %v\n", err)
			return 1
		}
		return 0
	case verbServiceRole:
		if err := runServiceRoleCLI(ctx, deps, rest); err != nil {
			outf(deps.stderr, "admin service-role failed: %v\n", err)
			return 1
		}
		return 0
	case verbIssueUserRecovery:
		if err := runIssueUserRecoveryCLI(ctx, deps, rest); err != nil {
			outf(deps.stderr, "admin issue-user-recovery failed: %v\n", err)
			return 1
		}
		return 0
	case verbOIDCClient:
		if err := runOIDCClientCLI(ctx, deps, rest); err != nil {
			outf(deps.stderr, "admin oidc-client failed: %v\n", err)
			return 1
		}
		return 0
	case verbOIDCKey:
		if err := runOIDCKeyCLI(ctx, deps, rest); err != nil {
			outf(deps.stderr, "admin oidc-key failed: %v\n", err)
			return 1
		}
		return 0
	default:
		outf(deps.stdout, "admin: unknown verb %q (want %s)\n", verb, adminCtlUsage)
		return 2
	}
}

// runLookupAdminID gives the host-root reset wrapper the UUID to revoke before
// the database reset. It has no mutation and emits only the UUID on success.
func runLookupAdminID(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("lookup-id", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	username := fs.String("username", "", "admin handle (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" || fs.NArg() != 0 {
		return errors.New("--username is required and no positional arguments are allowed")
	}
	adminUser, err := deps.repo.GetByUsername(ctx, *username)
	if err != nil {
		return fmt.Errorf("look up admin: %w", err)
	}
	id, err := uuid.Parse(adminUser.ID)
	if err != nil {
		return errors.New("admin ID is invalid")
	}
	_, err = fmt.Fprintln(deps.stdout, id.String())
	return err
}

func listAgentAuthorizers(path string) ([]hostagent.AuthorizerListing, error) {
	store, err := hostagent.LoadAuthorizers(path)
	if err != nil {
		return nil, err
	}
	return store.List()
}

func ensureAgentAuthorizerRevoked(deps adminCtlDeps, adminID string) error {
	if deps.authorizerProjectionPath == "" {
		return nil
	}
	list := deps.listAuthorizers
	if list == nil {
		list = listAgentAuthorizers
	}
	authorizers, err := list(deps.authorizerProjectionPath)
	if errors.Is(err, os.ErrNotExist) {
		// LoadAuthorizers checked the root-owned directory before opening the file.
		return nil
	}
	if err != nil {
		return fmt.Errorf("host-agent authorizer projection unavailable: %w", err)
	}
	for _, authorizer := range authorizers {
		if authorizer.AdminID == adminID && !authorizer.Revoked {
			return errors.New("host-agent authorizer still trusted; revoke it on the host first")
		}
	}
	return nil
}

// runExportAgentAuthorizer emits a public-key bundle for explicit host-root import.
func runExportAgentAuthorizer(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("export-agent-authorizer", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	username := fs.String("username", "", "active admin handle (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" || fs.NArg() != 0 {
		return errors.New("--username is required and no positional arguments are allowed")
	}
	adminUser, err := deps.repo.GetByUsername(ctx, *username)
	if err != nil {
		return fmt.Errorf("look up admin: %w", err)
	}
	if adminUser.Status != StatusActive {
		return errors.New("admin is not active")
	}
	credentials, err := deps.repo.ListCredentials(ctx, adminUser.ID)
	if err != nil {
		return fmt.Errorf("list credentials: %w", err)
	}
	if len(credentials) == 0 || len(credentials) > 64 {
		return errors.New("admin needs between 1 and 64 active credentials")
	}
	// The digest should be stable even when rows share a creation timestamp.
	sort.Slice(credentials, func(i, j int) bool {
		return bytes.Compare(credentials[i].CredentialID, credentials[j].CredentialID) < 0
	})
	doc := hostagent.AuthorizerImport{Schema: 1, RPID: deps.rpID, Origins: deps.rpOrigins, AdminID: adminUser.ID}
	for _, credential := range credentials {
		if credential.SignCount < 0 || credential.SignCount > int64(^uint32(0)) {
			return errors.New("invalid credential counter")
		}
		doc.Credentials = append(doc.Credentials, hostagent.AuthorizerCredentialImport{
			CredentialID: base64.RawURLEncoding.EncodeToString(credential.CredentialID),
			PublicKey:    base64.RawURLEncoding.EncodeToString(credential.PublicKey),
			SignCount:    uint32(credential.SignCount), //nolint:gosec // range checked above
			Label:        hostagent.NormalizeAuthorizerLabel(credential.CredentialName),
		})
	}
	data, err := json.Marshal(doc)
	if err != nil || len(data) > 1<<20 {
		return errors.New("invalid authorizer export")
	}
	if _, err := deps.stdout.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("write authorizer export: %w", err)
	}
	digest := sha256.Sum256(data)
	outf(deps.stderr, "Authorizer export SHA-256: %s\n", hex.EncodeToString(digest[:]))
	// List each key so host root can see what the import will trust.
	for _, credential := range doc.Credentials {
		outf(deps.stderr, "%s  %s\n", credential.CredentialID, credential.Label)
	}
	outf(deps.stderr, "import trusts every key listed; each one both logs in and authorizes host writes\n")
	return nil
}

// outf writes to an operator-facing stdout, discarding the non-actionable write
// error (a CLI cannot recover from a failed terminal write; the operation has
// already succeeded by the time we print). Centralising the discard keeps the
// errcheck-satisfying `_` out of every print site.
func outf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

// runBootstrap creates a pending admin (password set, no key yet) and mints a
// one-time enrollment token. It reads the password from deps.stdin (a TTY in
// production, an in-memory reader in tests), validates strength, hashes it via
// Argon2id, inserts the row, mints the token, prints the enrollment URL + token
// to STDOUT (never the logger — secrets must not reach any log sink), and audits
// EventBootstrap.
func runBootstrap(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet(verbBootstrap, flag.ContinueOnError)
	fs.SetOutput(deps.stdout)
	username := fs.String("username", "", "operator handle for the new admin (required)")
	passwordStdin := fs.Bool("password-stdin", false, "read the password from stdin without an interactive prompt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" {
		return errors.New("--username is required")
	}
	if err := ValidateAdminUsername(*username); err != nil {
		return fmt.Errorf("%w: it must be 1 to %d lowercase ASCII letters (a-z), digits, '.', '_' or '-', beginning and ending with a letter or a digit", err, MaxAdminUsernameLength)
	}

	password, err := readPassword(deps.stdin, deps.stdout, *passwordStdin)
	if err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	if err := auth.ValidatePasswordStrength(password); err != nil {
		return fmt.Errorf("password too weak: %w", err)
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	// The pending row and its bootstrap audit row commit in one transaction,
	// under the sign-in notice lock held shared (WriteWith), so the admin is
	// counted in every other admin's sign-in notice and no admin exists
	// without its row. The audit row carries the outcome and the new admin's
	// id, NEVER the password or token.
	var adminUser AdminUser
	err = deps.audit.WriteWith(ctx, AuditEvent{
		Actor:     *username,
		EventType: EventBootstrap,
		Result:    AuditSuccess,
		Detail:    map[string]any{"verb": verbBootstrap},
	}, func(tx *sql.Tx, ev *AuditEvent) error {
		created, cerr := deps.repo.CreatePendingTx(ctx, tx, *username, hash)
		if cerr != nil {
			return cerr
		}
		adminUser = created
		ev.AdminID = &adminUser.ID
		ev.Detail = map[string]any{"verb": verbBootstrap, detailCreatedAdminID: adminUser.ID}
		return nil
	})
	switch {
	case err == nil:
	case isAuditStoreError(err):
		return fmt.Errorf("audit bootstrap: %w", err)
	default:
		return fmt.Errorf("create pending admin: %w", err)
	}

	token, err := deps.enroll.MintEnrollmentToken(ctx, adminUser.ID, adminUser.CredentialGeneration)
	if err != nil {
		return fmt.Errorf("mint enrollment token: %w", err)
	}

	printEnrollment(deps.stdout, *username, deps.enrollBaseURL, token)
	return nil
}

// runResetEnrollment is the break-glass recovery verb: it disables an existing
// admin's hardware keys (so a lost/compromised key cannot authenticate),
// advances the enrollment and session generations, and mints a fresh enrollment
// token. It does NOT touch the password. Audits EventCredentialRevoked + EventBootstrap.
func runResetEnrollment(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet(verbResetEnrollment, flag.ContinueOnError)
	fs.SetOutput(deps.stdout)
	username := fs.String("username", "", "operator handle of the admin to reset (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" {
		return errors.New("--username is required")
	}

	adminUser, err := deps.repo.GetByUsername(ctx, *username)
	if err != nil {
		return fmt.Errorf("look up admin: %w", err)
	}
	if err := ensureAgentAuthorizerRevoked(deps, adminUser.ID); err != nil {
		return err
	}

	// One transaction advances both fences before removing credentials. A stale
	// enrollment finish fails closed, and sessions minted before the reset fail
	// their durable generation check after re-enrollment.
	revoked, previousGeneration, newGeneration, err := deps.repo.ResetEnrollment(ctx, adminUser.ID)
	if err != nil {
		return fmt.Errorf("reset enrollment authority: %w", err)
	}
	if revoked > 0 {
		if auditErr := deps.audit.Write(ctx, AuditEvent{
			AdminID:   &adminUser.ID,
			Actor:     *username,
			EventType: EventCredentialRevoked,
			Result:    AuditSuccess,
			Detail:    map[string]any{"verb": verbResetEnrollment, "revoked": revoked},
		}); auditErr != nil {
			return fmt.Errorf("audit credential revoke: %w", auditErr)
		}
	}
	// The revocation is committed and audited before the Redis cleanup, so a
	// cleanup fault cannot leave it unaudited. PostgreSQL's generation check is
	// the fence; the cleanup only rejects stale ceremonies sooner.
	if err := deps.enroll.DeleteEnrollmentChallenges(ctx, adminUser.ID, previousGeneration); err != nil {
		return fmt.Errorf("invalidate enrollment challenges: %w", err)
	}

	token, err := deps.enroll.MintEnrollmentToken(ctx, adminUser.ID, newGeneration)
	if err != nil {
		return fmt.Errorf("mint enrollment token: %w", err)
	}

	if auditErr := deps.audit.Write(ctx, AuditEvent{
		AdminID:   &adminUser.ID,
		Actor:     *username,
		EventType: EventBootstrap,
		Result:    AuditSuccess,
		Detail:    map[string]any{"verb": verbResetEnrollment},
	}); auditErr != nil {
		return fmt.Errorf("audit reset-enrollment: %w", auditErr)
	}

	printEnrollment(deps.stdout, *username, deps.enrollBaseURL, token)
	return nil
}

// runUnlock is the operator's way out of a sign-in lockout: it clears the named
// admin's lock, attempts and escalation level, so the next correct sign-in
// succeeds. Usage: unlock [--] <username>. A "--" ends the options, so a legacy
// username that begins with '-' is unlocked with unlock -- <username>; without
// it, such an argument is refused as a misplaced flag. It does not touch the IP
// axis (an IP lock expires within an hour) and it audits EventBootstrap with
// verb "unlock", as the other break-glass verbs do (EventLockout would emit an
// account-locked event).
func runUnlock(ctx context.Context, deps adminCtlDeps, args []string) error {
	endOfOptions := len(args) > 0 && args[0] == "--"
	if endOfOptions {
		args = args[1:]
	}
	if len(args) != 1 || args[0] == "" || (!endOfOptions && strings.HasPrefix(args[0], "-")) {
		return errors.New("usage: unlock [--] <username>")
	}
	username := args[0]

	adminUser, err := deps.repo.GetByUsername(ctx, username)
	if err != nil {
		return fmt.Errorf("look up admin: %w", err)
	}
	if err := deps.lockout.Unlock(ctx, username); err != nil {
		return err
	}
	if auditErr := deps.audit.Write(ctx, AuditEvent{
		AdminID:   &adminUser.ID,
		Actor:     username,
		EventType: EventBootstrap,
		Result:    AuditSuccess,
		Detail:    map[string]any{"verb": verbUnlock},
	}); auditErr != nil {
		// The lock is already cleared; say so, so the operator does not retry blind.
		return fmt.Errorf("account %s is unlocked but the audit row was not written: %w", username, auditErr)
	}
	outf(deps.stdout, "Unlocked %s: lock, failed attempts and escalation level cleared.\n"+
		"A lock on the sign-in address is not cleared; it expires on its own within 60 minutes.\n", username)
	return nil
}

// readPassword reads a single line as the password. With promptSuppressed
// (--password-stdin) it reads raw from stdin for scripted use; otherwise it
// prints an interactive prompt first. The trailing newline is trimmed. The
// password is NEVER written to any log sink.
func readPassword(stdin io.Reader, stdout io.Writer, promptSuppressed bool) (string, error) {
	if !promptSuppressed {
		outf(stdout, "Enter a strong password for the new admin: ")
	}
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// printEnrollment writes the clean enrollment URL plus the operator handle and
// one-time enrollment token to stdout (the operator's terminal). Credentials
// are never placed in the URL or written to any log sink; the operator enters
// them on the enrollment page.
func printEnrollment(stdout io.Writer, username, baseURL, token string) {
	enrollURL := fmt.Sprintf("%s/admin/enroll", baseURL)
	outf(stdout, "Admin created. Complete enrollment within 1 hour at the URL below.\n")
	outf(stdout, "Copy these values from your terminal — they are NOT written to any log:\n")
	outf(stdout, "  Username:   %s\n", username)
	outf(stdout, "  Enroll URL: %s\n", enrollURL)
	outf(stdout, "  Token:      %s\n", token)
	outf(stdout, "Enter the username, enrollment token, and password on the enrollment page.\n")
	outf(stdout, "Register a BACKUP hardware key immediately to avoid lockout.\n")
}

func runReenableAgeAccount(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet(verbReenableAgeAccount, flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	userIDStr := fs.String("user-id", "", "target user UUID (required)")
	reasonStr := fs.String("reason", "", "reason code: misflagged|aged_in|client_bug|appeal_approved (required)")
	ticketRef := fs.String("ticket-ref", "", "optional opaque ticket reference ([A-Za-z0-9._-]{1,64})")
	actor := fs.String("actor", ageReenableSourceAdminCtl, "operator handle for audit log")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments are allowed")
	}
	userID, err := uuid.Parse(strings.TrimSpace(*userIDStr))
	if err != nil || userID == uuid.Nil {
		return errors.New("--user-id must be a valid non-nil UUID")
	}
	reason := AgeReenableReason(strings.TrimSpace(*reasonStr))
	if !IsValidAgeReenableReason(reason) {
		return errors.New("--reason must be one of misflagged|aged_in|client_bug|appeal_approved")
	}
	res, err := ReenableAgeAccount(ctx, deps.audit, deps.redis, nil, AgeReenableRequest{
		UserID:    userID,
		Reason:    reason,
		TicketRef: *ticketRef,
		Actor:     *actor,
		SourceRef: ageReenableSourceAdminCtl,
	})
	if err != nil {
		return err
	}
	if !res.DenylistCleared {
		return fmt.Errorf("user %s re-enabled in DB, but Redis denylist cleanup failed; re-run to clear stale user_disabled key", userID.String())
	}
	if res.AlreadyEnabled {
		outf(deps.stdout, "Cleared stale denylist entry for %s.\n", userID.String())
		return nil
	}
	outf(deps.stdout, "Re-enabled %s (previous_record_cleared=%t, denylist_cleared=%t).\n",
		userID.String(), res.PreviousRecordCleared, res.DenylistCleared)
	return nil
}
