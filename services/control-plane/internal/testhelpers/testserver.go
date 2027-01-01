package testhelpers

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/activepresence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/api"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmblock"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/busmac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

const (
	// headerContentType is the HTTP Content-Type header name, extracted so the
	// literal is defined once and referenced at every test-helper call site.
	headerContentType = "Content-Type"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// SyncBuffer is a goroutine-safe wrapper around bytes.Buffer. The structured
// logger (*slog.Logger) can be used concurrently from handler goroutines, so
// the writer it points at must serialize writes. Reads are also guarded so
// CaptureLogs callers don't race against an in-flight request log.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write appends p to the buffer. Safe to call concurrently.
func (s *SyncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

// String returns the captured log output. Safe to call concurrently with Write.
func (s *SyncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// Reset discards any captured log output. Useful for scoping a test to only
// the log lines emitted after a particular setup step.
func (s *SyncBuffer) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Reset()
}

// TestServer wraps a fully-wired Gin router with a real DB and Redis for integration testing.
type TestServer struct {
	Router                   *gin.Engine
	Config                   *config.Config
	Hub                      *websocket.Hub
	DB                       *sql.DB
	Redis                    *redis.Client
	PresenceHistory          *presencehistory.Service
	CompleteExpiredTransfers func(context.Context)
	// ActivePlanReconciler drains durable Rich Presence clear obligations.
	// Production ticks it; tests call ReconcilePass to run one pass.
	ActivePlanReconciler *activepresence.Reconciler

	// logBuf captures all structured-log output emitted by handlers during the
	// test. It is written alongside os.Stdout via an io.MultiWriter so human
	// readers of `go test -v` still see log lines. Tests that need to assert
	// on log contents should use CaptureLogs.
	logBuf *SyncBuffer

	// PeerAddr, when non-empty, is the RemoteAddr (host:port) DoRequest gives
	// every request. It defaults to empty, which keeps httptest's TestPeerIP.
	PeerAddr string
}

// SetupTestServer creates a test server backed by a real database and Redis.
func SetupTestServer(t *testing.T) *TestServer {
	t.Helper()
	return SetupTestServerWithRouterDB(t, nil)
}

// SetupTestServerWithRouterDB is SetupTestServer with the router's database
// pool replaced by routerDB when it is non-nil — for example a stmthook pool
// that forces an interleaving inside a real request. Fixtures still write
// through the returned TestServer's DB, the ordinary test pool, so only the
// router's own traffic crosses routerDB.
func SetupTestServerWithRouterDB(t *testing.T, routerDB *sql.DB) *TestServer {
	return setupTestServer(t, routerDB, nil)
}

// SetupTestServerWithPhoneVerificationProvider builds the ordinary real
// PostgreSQL/Redis test server with an enabled, synthetically configured phone
// MFA service. Provider calls remain entirely in-process.
func SetupTestServerWithPhoneVerificationProvider(t *testing.T, provider phoneverify.Provider) *TestServer {
	t.Helper()
	return setupTestServerWithSMTP(t, nil, provider, "", 0, nil, authorityDeps{})
}

// SetupTestServerWithPhoneProviderAndRouterDB uses routerDB for the request and
// keeps the regular fixture pool available for observing committed state.
func SetupTestServerWithPhoneProviderAndRouterDB(t *testing.T, routerDB *sql.DB, provider phoneverify.Provider) *TestServer {
	t.Helper()
	return setupTestServer(t, routerDB, provider)
}

func setupTestServer(t *testing.T, routerDB *sql.DB, phoneProvider phoneverify.Provider) *TestServer {
	return setupTestServerWithSMTP(t, routerDB, phoneProvider, "", 0, nil, authorityDeps{})
}

// authorityDeps are the router's two account-authority dependencies and the
// emitter its security events go to; the zero value is an unset client whose
// events are discarded.
type authorityDeps struct {
	enroller   users.AuthorityEnroller
	configured bool
	events     securityevent.Emitter
}

// SetupTestServerWithSecurityEvents is SetupTestServer with the router's
// security events sent to events, so a test can assert what a route raises.
func SetupTestServerWithSecurityEvents(t *testing.T, events securityevent.Emitter) *TestServer {
	t.Helper()
	return setupTestServerWithSMTP(t, nil, nil, "", 0, nil, authorityDeps{events: events})
}

// SetupTestServerWithAuthority is SetupTestServer with the router's
// account-authority dependencies set: enroller backs the key enrollment
// routes (nil answers 404), and configured makes sign-up write the
// registration marker.
func SetupTestServerWithAuthority(t *testing.T, enroller users.AuthorityEnroller, configured bool) *TestServer {
	t.Helper()
	return setupTestServerWithSMTP(t, nil, nil, "", 0, nil, authorityDeps{enroller: enroller, configured: configured})
}

// SetupTestServerWithPhoneVerificationProviderAndSMTP adds a loopback SMTP
// endpoint before router construction for tests that must consume dispatched
// codes through the delivery channel.
func SetupTestServerWithPhoneVerificationProviderAndSMTP(t *testing.T, provider phoneverify.Provider, host string, port int, roots *x509.CertPool) *TestServer {
	t.Helper()
	return setupTestServerWithSMTP(t, nil, provider, host, port, roots, authorityDeps{})
}

// RouterBus supplies the test broker address and its matching signing keyring.
// A local test without a broker still constructs a fully configured router.
func RouterBus(t *testing.T) (string, *busmac.Keyring) {
	t.Helper()
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" || natsURL == "tls://127.0.0.1:1" {
		natsURL = natstest.Disconnected(t)
	}
	busKeys, keyErr := busmac.ParseKeyring(os.Getenv("BUS_MAC_KEYRING"))
	require.NoError(t, keyErr)
	return natsURL, busKeys
}

func setupTestServerWithSMTP(t *testing.T, routerDB *sql.DB, phoneProvider phoneverify.Provider, smtpHost string, smtpPort int, roots *x509.CertPool, authority authorityDeps) *TestServer {
	t.Helper()

	// Ensure handlers that gate test-only behaviour (e.g. writing the plaintext
	// verification code to Redis) activate correctly in integration tests.
	t.Setenv("CONCORD_ENV", "test")

	db, dbCleanup := SetupTestDB(t)
	redisClient, redisCleanup := SetupTestRedis(t)
	// cmd/server makes the identity at boot, before the router.
	if _, err := database.EnsureServerIdentity(t.Context(), db, ""); err != nil {
		t.Fatalf("testhelpers: server identity: %v", err)
	}

	natsURL, busKeys := RouterBus(t)
	cfg := &config.Config{
		BusMAC:                           busKeys,
		WSEventBudget:                    config.WSEventBudgetConfig{Enabled: false, ScalePercent: 100},
		Environment:                      "test",
		Port:                             "0",
		JWTSecret:                        TestJWTSecret,
		AllowedOrigins:                   []string{"*"},
		InstanceType:                     os.Getenv("INSTANCE_TYPE"),
		EmailPolicy:                      os.Getenv("EMAIL_POLICY"),
		MFAEncryptionKey:                 "0000000000000000000000000000000000000000000000000000000000000000",
		MFAEncryptionKeyVersion:          1,
		WebAuthnRPID:                     "localhost",
		WebAuthnRPOrigins:                []string{"http://localhost:3001"},
		ActivityHistoryClusterEnabled:    true,
		ControlPlaneReplicaCount:         1,
		ControlPlaneReplicaCountExplicit: true,
		NATSUrl:                          natsURL,
		// Empty by default, so the client-version gate is OFF for every suite
		// that does not opt in — which is all of them but the one that exists to
		// exercise it. That default is exactly why the 2026-09-02 outage was
		// invisible to the integration suite: EnforceClientVersion returns true
		// immediately on an empty minimum, so those suites' greenness carried no
		// information about the gate. A test opts in with t.Setenv.
		ClientMinVersion: os.Getenv("TEST_CLIENT_MIN_VERSION"),
		// Off by default, as in production. A test opts in with t.Setenv.
		AccountRecoveryWindow: os.Getenv("TEST_ACCOUNT_RECOVERY_WINDOW") == "true",
		// Empty by default, so the directory admin routes answer 503.
		DirectoryAdminToken: os.Getenv("TEST_DIRECTORY_ADMIN_TOKEN"),
	}
	if phoneProvider != nil {
		values := map[string]string{
			"PHONE_MFA_ENABLED":                "true",
			"TWILIO_VERIFY_API_KEY_SID":        "SK" + strings.Repeat("0", 32),
			"TWILIO_VERIFY_API_KEY_SECRET":     "test-phone-provider-secret",
			"TWILIO_VERIFY_SERVICE_SID":        "VA0123456789abcdef0123456789abcdef",
			"PHONE_MFA_DESTINATION_HMAC_KEY":   strings.Repeat("fixture-", 4),
			"PHONE_MFA_CONSENT_VERSION":        "test-phone-consent-v1",
			"PHONE_MFA_CONSENT_RETENTION_DAYS": "30",
			"PHONE_MFA_TERMS_URL":              "https://example.test/terms",
			"PHONE_MFA_PRIVACY_URL":            "https://example.test/privacy",
			"PHONE_MFA_ROUTES":                 "text,whatsapp",
		}
		var err error
		cfg.PhoneMFA, err = config.LoadPhoneMFAConfig(func(name string) (string, bool) {
			value, ok := values[name]
			return value, ok
		})
		if err != nil {
			t.Fatalf("testhelpers: load synthetic phone MFA config: %v", err)
		}
	}
	if smtpHost != "" {
		cfg.Environment = "production"
		cfg.SMTPHost = smtpHost
		cfg.SMTPPort = smtpPort
		cfg.SMTPFrom = "noreply@example.test"
	}

	// Route logs through a MultiWriter: humans running `go test -v` still see
	// output on stdout, while tests that need to audit log contents can reach
	// the in-memory buffer via CaptureLogs.
	logBuf := &SyncBuffer{}
	log := logger.NewWithWriter(io.MultiWriter(os.Stdout, logBuf))

	if routerDB == nil {
		routerDB = db
	}
	disclosure := presencehistory.BuildDisclosure(presencehistory.DisclosureOptions{InstanceType: "saas"})
	presenceHistoryService := presencehistory.NewService(routerDB, disclosure, true)

	// Register dependency cleanup first so LIFO execution closes Hub, operations
	// metrics, the permission enforcer, and NATS before Redis/DB.
	t.Cleanup(func() {
		redisCleanup()
		dbCleanup()
	})
	router, hub, natsClient, opsRuntime, permissionEnforcer, _, closePresence, _, activePlanReconciler, completeExpiredTransfers, err := api.NewRouter(
		t.Context(),
		routerDB,
		redisClient,
		cfg,
		nil,
		log,
		api.RouterDependencies{
			PhoneVerificationProvider: phoneProvider,
			SMTPRootCAs:               roots,
			PresenceHistory:           presenceHistoryService,
			// A background #452 cleanup pass would clean bit-62 rows that a
			// test seeded on purpose.
			DisableAdministratorOverrideCleanup: true,
			AuthorityEnroller:                   authority.enroller,
			AuthorityConfigured:                 authority.configured,
			SecurityEvents:                      authority.events,
		},
	)
	if err != nil {
		t.Fatalf("testhelpers: initialize router: %v", err)
	}
	if natsClient != nil {
		t.Cleanup(func() { _ = natsClient.Close() })
	}
	t.Cleanup(permissionEnforcer.Close)
	t.Cleanup(func() {
		if err := opsRuntime.Stop(context.Background()); err != nil {
			t.Errorf("stop operations metrics runtime: %v", err)
		}
	})

	// Shut down the hub goroutine before operations metrics, NATS, Redis, and DB.
	// t.Cleanup runs in LIFO order, so registered-last runs first.
	t.Cleanup(func() { hub.Shutdown() })
	// Registered after the hub so it runs BEFORE it: both presence workers
	// disconnect through the hub during their fail-closed drain. Nothing closed
	// them at all before #2738, so every test server leaked two dispatch
	// goroutines for the life of the run.
	t.Cleanup(closePresence)

	return &TestServer{
		Router:                   router,
		Config:                   cfg,
		Hub:                      hub,
		DB:                       db,
		Redis:                    redisClient,
		PresenceHistory:          presenceHistoryService,
		CompleteExpiredTransfers: completeExpiredTransfers,
		ActivePlanReconciler:     activePlanReconciler,
		logBuf:                   logBuf,
	}
}

// CaptureLogs clears the in-memory log buffer and returns a handle tests can
// read from via .String() after driving the code under test. Log output is
// ALSO written to os.Stdout so `go test -v` remains useful for humans.
//
// Typical use:
//
//	logs := ts.CaptureLogs(t)
//	ts.DoRequest(...)
//	require.NotContains(t, logs.String(), "wrapped_key")
//
// Intended for tests that assert sensitive material (wrapped keys, tokens,
// crypto outputs) does NOT reach logs — see [internal]rules/e2ee.md.
func (ts *TestServer) CaptureLogs(t *testing.T) *SyncBuffer {
	t.Helper()
	if ts.logBuf == nil {
		t.Fatal("testhelpers: CaptureLogs called on a TestServer that was not built by SetupTestServer")
	}
	// Reset so only log output from this point forward is captured.
	ts.logBuf.Reset()
	return ts.logBuf
}

// AuthHeaders returns an Authorization header map for the given user.
func AuthHeaders(accessToken string) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+accessToken)
	h.Set(headerContentType, "application/json")
	return h
}

// insertE2EEKeys inserts E2EE key material for a test user.
func (ts *TestServer) insertE2EEKeys(t *testing.T, userID string) {
	t.Helper()
	pubKey, wrappedKey, saltB64 := E2EETestKeys()
	pubKeyBytes, _ := base64.StdEncoding.DecodeString(pubKey)
	wrappedKeyBytes, _ := base64.StdEncoding.DecodeString(wrappedKey)
	saltBytes, _ := base64.StdEncoding.DecodeString(saltB64)

	_, err := ts.DB.Exec(
		`INSERT INTO user_keys (user_id, wrapped_private_key, key_derivation_salt) VALUES ($1, $2, $3)`,
		userID, wrappedKeyBytes, saltBytes,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create user keys: %v", err)
	}

	keyID := uuid.New().String()
	_, err = ts.DB.Exec(
		`INSERT INTO public_keys (id, user_id, public_key, key_version) VALUES ($1, $2, $3, 1)`,
		keyID, userID, pubKeyBytes,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create public key: %v", err)
	}
}

// setPublicKey replaces the fixture public key of a user.
func (ts *TestServer) setPublicKey(t *testing.T, userID string, spki []byte) {
	t.Helper()
	if _, err := ts.DB.Exec(`UPDATE public_keys SET public_key = $1 WHERE user_id = $2`, spki, userID); err != nil {
		t.Fatalf("testhelpers: store public key: %v", err)
	}
}

// createTestUserWithVerification inserts a user and returns a TestUser.
// Shared implementation for CreateTestUser and CreateTestUserUnverified.
func (ts *TestServer) createTestUserWithVerification(t *testing.T, username string, emailVerified bool) TestUser {
	t.Helper()

	userID := uuid.New().String()
	email := username + "@test.concord.chat"
	normalizedUsername := auth.NormalizeUsername(username)

	_, err := ts.DB.Exec(
		`INSERT INTO users (id, email, username, password_hash, age_verified, email_verified, setup_completed_at)
		 VALUES ($1, $2, $3, $4, true, $5, NOW())`,
		userID, email, normalizedUsername, TestAuthHash, emailVerified,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create test user: %v", err)
	}

	ts.insertE2EEKeys(t, userID)

	accessToken := ts.createAccessOnlyFamilyFixture(t, userID, false)
	issuedAccessTokens.Store(userID, accessToken)

	return TestUser{
		ID:          userID,
		Email:       email,
		Username:    normalizedUsername,
		Password:    TestAuthPlaintext,
		AccessToken: accessToken,
	}
}

// CreateTestUser inserts a user directly into the database and returns a TestUser
// with a valid JWT access token. Uses a pre-computed password hash for speed.
func (ts *TestServer) CreateTestUser(t *testing.T, username string) TestUser {
	t.Helper()
	return ts.createTestUserWithVerification(t, username, true)
}

// VerifyUserEmail marks a user's email as verified in the DB and returns a new
// access token with email_verified=true. Use this after API-based registration
// in tests that need to hit verified-only endpoints.
func (ts *TestServer) VerifyUserEmail(t *testing.T, userID string) string {
	t.Helper()

	return ts.createAccessOnlyFamilyFixture(t, userID, true)
}

// createAccessOnlyFamilyFixture creates a fresh family and SID on every call.
// These fixtures intentionally have no refresh row or cookie, preserving tests'
// session counts. Verification never reuses or rewrites an immutable SID expiry.
func (ts *TestServer) createAccessOnlyFamilyFixture(t *testing.T, userID string, verifyEmail bool) string {
	t.Helper()
	return createAccessOnlyFamilyFixtureDB(t, ts.DB, userID, verifyEmail)
}

// RenewedAccessToken mints a verified access token shaped like a refresh
// rotation: no auth_time claim, so it is not a recent primary sign-in.
func (ts *TestServer) RenewedAccessToken(t *testing.T, userID string) string {
	t.Helper()
	return mintAccessOnlyFamilyFixtureDB(t, ts.DB, userID, true, false)
}

func createAccessOnlyFamilyFixtureDB(t testing.TB, db *sql.DB, userID string, verifyEmail bool) string {
	t.Helper()
	return mintAccessOnlyFamilyFixtureDB(t, db, userID, verifyEmail, true)
}

func mintAccessOnlyFamilyFixtureDB(t testing.TB, db *sql.DB, userID string, verifyEmail, primaryAuth bool) string {
	t.Helper()
	ctx := context.Background()
	id, err := uuid.Parse(userID)
	if err != nil {
		t.Fatalf("testhelpers: invalid access-only fixture user: %v", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("testhelpers: begin access-only fixture: %v", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Errorf("testhelpers: rollback access-only fixture: %v", err)
		}
	}()
	barrier, err := loginfamily.AcquireWriterBarrierTx(ctx, tx)
	if err != nil {
		t.Fatalf("testhelpers: access-only fixture writer barrier: %v", err)
	}
	users, err := loginfamily.LockUsersTx(ctx, tx, barrier, []uuid.UUID{id}, loginfamily.UserNoKeyUpdate)
	if err != nil {
		t.Fatalf("testhelpers: lock access-only fixture user: %v", err)
	}
	user, err := users.ForUser(id)
	if err != nil {
		t.Fatalf("testhelpers: access-only fixture user authority: %v", err)
	}
	if verifyEmail {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET email_verified = true WHERE id = $1`, id); err != nil {
			t.Fatalf("testhelpers: verify access-only fixture email: %v", err)
		}
	}
	var epoch string
	var verified bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, ''), email_verified FROM users WHERE id = $1`, id).Scan(&epoch, &verified); err != nil {
		t.Fatalf("testhelpers: read access-only fixture claims: %v", err)
	}
	family, err := loginfamily.CreateFamilyTx(ctx, tx, user, epoch)
	if err != nil {
		t.Fatalf("testhelpers: create access-only fixture family: %v", err)
	}
	sid := uuid.New()
	prepared, err := auth.PrepareAccessToken(auth.AccessTokenInput{UserID: id, SID: sid, CredentialEpoch: epoch, EmailVerified: verified, PrimaryAuth: primaryAuth}, time.Now())
	if err != nil {
		t.Fatalf("testhelpers: prepare access-only fixture token: %v", err)
	}
	if err := loginfamily.BindSIDTx(ctx, tx, family, sid, prepared.ExpiresAt()); err != nil {
		t.Fatalf("testhelpers: bind access-only fixture SID: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("testhelpers: commit access-only fixture: %v", err)
	}
	token, err := prepared.Sign(TestJWTSecret)
	if err != nil {
		t.Fatalf("testhelpers: sign access-only fixture token: %v", err)
	}
	return token
}

// CreateTestServer creates a server owned by the given user and returns its ID.
func (ts *TestServer) CreateTestServer(t *testing.T, ownerID, name string) string {
	t.Helper()

	serverID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO servers (id, name, owner_id) VALUES ($1, $2, $3)`,
		serverID, name, ownerID,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create test server: %v", err)
	}

	_, err = ts.DB.Exec(
		`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner')`,
		serverID, ownerID,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to add owner to server: %v", err)
	}

	// Create @all default role with base permissions (RBAC)
	allRoleID := uuid.New().String()
	_, err = ts.DB.Exec(
		`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		 VALUES ($1, $2, '@all', 0, $3, TRUE, TRUE)`,
		allRoleID, serverID, int64(rbac.BasePermissions),
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create @all role: %v", err)
	}

	// Assign @all role to the owner
	_, err = ts.DB.Exec(
		`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
		serverID, ownerID, allRoleID,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to assign @all role: %v", err)
	}

	return serverID
}

// CreateTestChannel creates a channel in the given server and returns its ID.
// All channels are encrypted under E2EE-everywhere (#201).
func (ts *TestServer) CreateTestChannel(t *testing.T, serverID, name string) string {
	t.Helper()

	channelID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, $3, 'text')`,
		channelID, serverID, name,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create test channel: %v", err)
	}

	return channelID
}

// AddMemberToServer adds a user to a server with the given role.
func (ts *TestServer) AddMemberToServer(t *testing.T, serverID, userID, role string) {
	t.Helper()

	_, err := ts.DB.Exec(
		`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, $3)`,
		serverID, userID, role,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to add member to server: %v", err)
	}

	// Assign all default roles (including @all) to the new member
	_, err = ts.DB.Exec(`
		INSERT INTO member_roles (server_id, user_id, role_id)
		SELECT $1, $2, id FROM roles
		WHERE server_id = $1 AND is_default = TRUE
		ON CONFLICT DO NOTHING
	`, serverID, userID)
	if err != nil {
		t.Fatalf("testhelpers: failed to assign default roles: %v", err)
	}

	// Admins need an RBAC role with AdminPermissions (resolver uses roles table, not legacy role column)
	if role == "admin" {
		adminRoleID, err := ts.getOrCreateAdminRole(serverID)
		if err != nil {
			t.Fatalf("testhelpers: failed to create or reuse canonical admin role: %v", err)
		}
		_, err = ts.DB.Exec(
			`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			serverID, userID, adminRoleID,
		)
		if err != nil {
			t.Fatalf("testhelpers: failed to assign admin role: %v", err)
		}
	}
}

func (ts *TestServer) getOrCreateAdminRole(serverID string) (string, error) {
	var adminRoleID string
	err := ts.DB.QueryRow(
		`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		 VALUES ($1, $2, 'admin', 10, $3, FALSE, TRUE)
		 ON CONFLICT (server_id, name) DO UPDATE SET name = EXCLUDED.name
		 WHERE (roles.position, roles.permissions, roles.is_default, roles.is_managed) =
		       (EXCLUDED.position, EXCLUDED.permissions, EXCLUDED.is_default, EXCLUDED.is_managed)
		 RETURNING id`,
		uuid.New().String(), serverID, int64(rbac.AdminPermissions),
	).Scan(&adminRoleID)
	return adminRoleID, err
}

// DoRequest performs an HTTP request against the test router and returns the response.
func (ts *TestServer) DoRequest(method, path string, body interface{}, headers http.Header) *httptest.ResponseRecorder {
	var bodyReader io.Reader
	if body != nil {
		jsonBytes, _ := json.Marshal(body)
		bodyReader = bytes.NewReader(jsonBytes)
	}

	req := httptest.NewRequest(method, path, bodyReader)
	if headers != nil {
		req.Header = headers
	}
	if body != nil && req.Header.Get(headerContentType) == "" {
		req.Header.Set(headerContentType, "application/json")
	}

	if ts.PeerAddr != "" {
		req.RemoteAddr = ts.PeerAddr
	}

	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, req)
	return w
}

// UseExactTrustedProxy makes every DoRequest arrive from peerIP and replaces
// the router's trusted-proxy allowlist with the single address proxyCIDR, the
// shape production pins (an exact proxy peer, not a broad private range).
func (ts *TestServer) UseExactTrustedProxy(t *testing.T, peerIP, proxyCIDR string) {
	t.Helper()
	require.NoError(t, ts.Router.SetTrustedProxies([]string{proxyCIDR}))
	ts.PeerAddr = peerIP + ":4321"
}

// ParseJSON parses the response body into the given target.
func ParseJSON(t *testing.T, w *httptest.ResponseRecorder, target interface{}) {
	t.Helper()
	if err := json.NewDecoder(w.Body).Decode(target); err != nil {
		t.Fatalf("testhelpers: failed to parse JSON response: %v", err)
	}
}

// CreateTestUserUnverified inserts a user with email_verified=false and returns a
// TestUser with a JWT that has the email_verified=false claim.
func (ts *TestServer) CreateTestUserUnverified(t *testing.T, username string) TestUser {
	t.Helper()
	return ts.createTestUserWithVerification(t, username, false)
}

// CreateFriendship inserts a friendship row between two users with the given status.
func (ts *TestServer) CreateFriendship(t *testing.T, user1ID, user2ID, status string) {
	t.Helper()

	if status != "blocked" {
		_, err := ts.DB.Exec(
			`INSERT INTO friendships (requester_id, addressee_id, status) VALUES ($1, $2, $3)`,
			user1ID, user2ID, status,
		)
		if err != nil {
			t.Fatalf("testhelpers: failed to create friendship: %v", err)
		}
		return
	}

	tx, err := ts.DB.Begin()
	if err != nil {
		t.Fatalf("testhelpers: failed to begin friendship transaction: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(
		`INSERT INTO friendships (requester_id, addressee_id, status) VALUES ($1, $2, $3)`,
		user1ID, user2ID, status,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create friendship: %v", err)
	}
	if err := dmblock.RecordBlockTx(context.Background(), tx, user1ID, user2ID, uuid.NewString()); err != nil {
		t.Fatalf("testhelpers: failed to record blocked friendship: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("testhelpers: failed to commit friendship: %v", err)
	}
}

// CreateDMConversation creates a DM conversation between two users and returns its ID.
// All DMs are encrypted under E2EE-everywhere (#201).
func (ts *TestServer) CreateDMConversation(t *testing.T, user1ID, user2ID string) string {
	t.Helper()

	convID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO dm_conversations (id, is_group, is_personal, created_by)
		 VALUES ($1, false, false, $2)`,
		convID, user1ID,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create DM conversation: %v", err)
	}

	_, err = ts.DB.Exec(
		`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`,
		convID, user1ID, user2ID,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to add DM participants: %v", err)
	}

	return convID
}

// CreateGroupDMConversation creates an is_group=TRUE DM conversation with the
// given members (first = owner/creator) and returns the conversation ID.
// All DMs are encrypted under E2EE-everywhere (#201).
func (ts *TestServer) CreateGroupDMConversation(t *testing.T, memberIDs ...string) string {
	t.Helper()

	if len(memberIDs) == 0 {
		t.Fatalf("testhelpers: CreateGroupDMConversation requires at least one member")
	}

	convID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO dm_conversations (id, is_group, is_personal, created_by)
		 VALUES ($1, true, false, $2)`,
		convID, memberIDs[0],
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create group DM conversation: %v", err)
	}

	for _, m := range memberIDs {
		_, err = ts.DB.Exec(
			`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`,
			convID, m,
		)
		if err != nil {
			t.Fatalf("testhelpers: failed to add group DM participant %s: %v", m, err)
		}
	}

	return convID
}

// SeedDMKey inserts a DM channel key for a user in a conversation at the given version.
func (ts *TestServer) SeedDMKey(t *testing.T, conversationID, userID string, keyVersion int) {
	t.Helper()

	wrappedKey := []byte("test-wrapped-key-" + conversationID)
	_, err := ts.DB.Exec(
		`INSERT INTO dm_channel_keys (conversation_id, user_id, wrapped_key, key_version)
		 VALUES ($1, $2, $3, $4)`,
		conversationID, userID, wrappedKey, keyVersion,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to seed DM key: %v", err)
	}
}

// SeedDMKeyRevocation inserts a dm_key_revocations row for testing the
// REVOKED_EPOCH code path in GetUnifiedKeys. The caller supplies the revoked
// epoch and successor epoch; reason defaults to "test".
func (ts *TestServer) SeedDMKeyRevocation(t *testing.T, conversationID string, revokedEpoch, successorEpoch int) {
	t.Helper()

	_, err := ts.DB.Exec(
		`INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason)
		 VALUES ($1, $2, $3, 'test')`,
		conversationID, revokedEpoch, successorEpoch,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to seed DM key revocation: %v", err)
	}
}

// CreateTestRole creates a custom role in a server and returns the role ID.
func (ts *TestServer) CreateTestRole(t *testing.T, serverID, name string, position int, permissions int64) string {
	t.Helper()

	roleID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		 VALUES ($1, $2, $3, $4, $5, FALSE, FALSE)`,
		roleID, serverID, name, position, permissions,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create test role: %v", err)
	}
	return roleID
}

// AssignRoleToUser assigns an existing role to a user in a server.
func (ts *TestServer) AssignRoleToUser(t *testing.T, serverID, userID, roleID string) {
	t.Helper()

	_, err := ts.DB.Exec(
		`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		serverID, userID, roleID,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to assign role to user: %v", err)
	}
}

// CreateChannelOverride creates an SBAC channel permission override.
func (ts *TestServer) CreateChannelOverride(t *testing.T, channelID, targetType, targetID string, allow, deny int64) {
	t.Helper()

	overrideID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		overrideID, channelID, targetType, targetID, allow, deny,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create channel override: %v", err)
	}
}

// CreateLegacyChannelOverride seeds an override row a pre-000209 binary could
// have written, one carrying bit 62 (administrator), through
// WithNoAdminChecksDropped. Every other caller keeps using
// CreateChannelOverride, which still goes through the constraints.
func (ts *TestServer) CreateLegacyChannelOverride(t *testing.T, channelID, targetType, targetID string, allow, deny int64) {
	t.Helper()

	ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
		if _, err := tx.Exec(
			`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			 VALUES ($1, $2, $3, $4, $5, $6)`,
			uuid.New().String(), channelID, targetType, targetID, allow, deny,
		); err != nil {
			return fmt.Errorf("failed to create legacy channel override: %w", err)
		}
		return nil
	})
}

// WithNoAdminChecksDropped runs insert with migration 000209's two NOT VALID
// *_no_admin CHECKs dropped, then re-adds them NOT VALID exactly as the
// migration defines them, all in one transaction. It is the one copy of that
// DDL for test fixtures: a row carrying bit 62 can only be seeded this way,
// because the CHECKs refuse it on insert and session_replication_role =
// replica does not bypass CHECK constraints. The row survives the re-add
// because a NOT VALID constraint is not checked against existing rows. If a
// later migration changes or VALIDATEs these CHECKs, change this function.
// An error from insert fails the test with the error's own text, so insert
// should say what it was writing.
func (ts *TestServer) WithNoAdminChecksDropped(t *testing.T, insert func(tx *sql.Tx) error) {
	t.Helper()

	tx, err := AdminDB(t).Begin()
	if err != nil {
		t.Fatalf("testhelpers: failed to begin legacy override tx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`ALTER TABLE channel_permission_overrides DROP CONSTRAINT channel_permission_overrides_allow_no_admin`,
		`ALTER TABLE channel_permission_overrides DROP CONSTRAINT channel_permission_overrides_deny_no_admin`,
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatalf("testhelpers: failed to drop no_admin constraint: %v", err)
		}
	}
	// The callback's error names what it wrote; this adds only the prefix.
	if err := insert(tx); err != nil {
		t.Fatalf("testhelpers: %v", err)
	}
	if _, err := tx.Exec(`ALTER TABLE channel_permission_overrides
		ADD CONSTRAINT channel_permission_overrides_allow_no_admin CHECK ((allow & 4611686018427387904::bigint) = 0) NOT VALID,
		ADD CONSTRAINT channel_permission_overrides_deny_no_admin CHECK ((deny & 4611686018427387904::bigint) = 0) NOT VALID`); err != nil {
		t.Fatalf("testhelpers: failed to restore no_admin constraints: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("testhelpers: failed to commit legacy override: %v", err)
	}
}

// CreateTestMessage inserts a message row directly via SQL and returns the message ID.
// Bypasses the SendMessage API (which enforces ciphertext shape under E2EE-everywhere
// #201) so callers can supply arbitrary plaintext content for assertion purposes.
func (ts *TestServer) CreateTestMessage(t *testing.T, channelID string, user TestUser, content string) string {
	t.Helper()

	messageID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO messages (id, channel_id, user_id, content, key_version, embeds_suppressed, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, 1, FALSE, NOW(), NOW())`,
		messageID, channelID, user.ID, content,
	)
	if err != nil {
		t.Fatalf("testhelpers: CreateTestMessage failed to insert message: %v", err)
	}

	return messageID
}

// FetchVerificationCode retrieves the plaintext verification code stored in Redis
// under "test_only:<pendingID>" by the registration handler (only written when
// CONCORD_ENV=test). Fails the test immediately if the key is absent.
func FetchVerificationCode(t *testing.T, ts *TestServer, pendingID string) string {
	t.Helper()
	parsedID, err := uuid.Parse(pendingID)
	if err != nil {
		t.Fatalf("testhelpers: FetchVerificationCode: invalid pending ID: %v", err)
	}
	key := "test_only:" + parsedID.String()
	code, err := ts.Redis.Get(context.Background(), key).Result()
	if err != nil {
		t.Fatalf("testhelpers: FetchVerificationCode: key %s not found in Redis: %v", key, err)
	}
	return code
}

// CreateVoiceChannel creates a voice channel in the given server and returns its ID.
// All channels are encrypted under E2EE-everywhere (#201).
func (ts *TestServer) CreateVoiceChannel(t *testing.T, serverID, name string) string {
	t.Helper()

	channelID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, $3, 'voice')`,
		channelID, serverID, name,
	)
	if err != nil {
		t.Fatalf("testhelpers: failed to create voice channel: %v", err)
	}
	return channelID
}
