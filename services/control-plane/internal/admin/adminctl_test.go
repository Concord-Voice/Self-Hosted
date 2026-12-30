package admin_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

const testEnrollBaseURL = "https://admin.example.org"

func TestAdminCtl_Bootstrap_CreatesPendingAdminAndPrintsToken(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()

	username := uniqueAdminUsername("bootstrap")
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM admin_users WHERE username = $1`, username)
	})

	var stdout bytes.Buffer
	stdin := strings.NewReader("Str0ng-P@ssw0rd-123\n")

	code := admin.RunAdminCtlForTest(ctx, db, rdb, stdin, &stdout, testEnrollBaseURL,
		[]string{"bootstrap", "--username", username, "--password-stdin"})
	require.Equal(t, 0, code, "stdout: %s", stdout.String())

	// A pending admin exists with the given handle.
	repo := admin.NewAdminRepo(db)
	created, err := repo.GetByUsername(ctx, username)
	require.NoError(t, err)
	assert.Equal(t, admin.StatusPending, created.Status)
	assert.NotEmpty(t, created.PasswordHash)
	assert.NotEqual(t, "Str0ng-P@ssw0rd-123", created.PasswordHash, "password must be hashed, not stored plaintext")

	// The enrollment URL, username, and token print separately to STDOUT (the
	// operator's terminal), with no credentials embedded in the URL.
	out := stdout.String()
	enrollURL := extractEnrollmentField(t, out, "Enroll URL:")
	assert.Equal(t, testEnrollBaseURL+"/admin/enroll", enrollURL)
	assert.NotContains(t, enrollURL, "?")
	assert.NotContains(t, enrollURL, "username=")
	assert.NotContains(t, enrollURL, "token=")
	assert.NotContains(t, enrollURL, username)
	assert.Equal(t, username, extractEnrollmentField(t, out, "Username:"))

	// The printed token is consumable exactly once (proving it was minted +
	// hashed in Redis, not just echoed).
	token := extractToken(t, out)
	require.NotEmpty(t, token)
	assert.NotContains(t, enrollURL, token)
	enroll := admin.NewEnrollmentStore(rdb)
	gotAdminID, _, err := enroll.ConsumeEnrollmentToken(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, created.ID, gotAdminID)
}

func TestAdminCtl_Bootstrap_NeverPrintsPasswordToStdout(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()

	username := uniqueAdminUsername("bootstrap-nopw")
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM admin_users WHERE username = $1`, username)
	})

	const password = "Str0ng-P@ssw0rd-XYZ" //nolint:gosec // pragma: allowlist secret -- test fixture asserting it is NOT echoed
	var stdout bytes.Buffer
	stdin := strings.NewReader(password + "\n")

	code := admin.RunAdminCtlForTest(ctx, db, rdb, stdin, &stdout, testEnrollBaseURL,
		[]string{"bootstrap", "--username", username, "--password-stdin"})
	require.Equal(t, 0, code)

	assert.NotContains(t, stdout.String(), password, "the password must never reach stdout")
}

func TestAdminCtl_Bootstrap_RejectsWeakPassword(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()

	username := uniqueAdminUsername("bootstrap-weak")
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM admin_users WHERE username = $1`, username)
	})

	var stdout bytes.Buffer
	stdin := strings.NewReader("short\n") // < 12 chars, fails ValidatePasswordStrength

	code := admin.RunAdminCtlForTest(ctx, db, rdb, stdin, &stdout, testEnrollBaseURL,
		[]string{"bootstrap", "--username", username, "--password-stdin"})
	require.Equal(t, 1, code)

	// No admin row was created.
	repo := admin.NewAdminRepo(db)
	_, err := repo.GetByUsername(ctx, username)
	assert.ErrorIs(t, err, admin.ErrAdminNotFound)
}

func TestAdminCtl_Bootstrap_RequiresUsername(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()

	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader("Str0ng-P@ssw0rd-123\n"), &stdout, testEnrollBaseURL,
		[]string{"bootstrap", "--password-stdin"})
	require.Equal(t, 1, code)
	assert.Contains(t, stdout.String(), "--username is required")
}

func TestAdminCtl_UnknownVerb(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()

	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"frobnicate"})
	require.Equal(t, 2, code)
	assert.Contains(t, stdout.String(), "unknown verb")
	assert.Contains(t, stdout.String(), "unlock", "the verb list shown to the operator must name unlock")
}

func TestAdminCtl_ExportAgentAuthorizerIncludesAllActiveCredentials(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)
	username := uniqueAdminUsername("agent-export")
	created, err := repo.CreatePending(ctx, username, "private-password-hash")
	require.NoError(t, err)
	registerAdminCleanup(t, db, created.ID)
	require.NoError(t, repo.SetStatus(ctx, created.ID, admin.StatusActive))
	for i, raw := range [][]byte{[]byte("first-agent-key"), []byte("second-agent-key")} {
		_, err := repo.AddCredential(ctx, admin.AdminCredential{
			AdminID: created.ID, CredentialID: raw, PublicKey: []byte{byte(i + 1)},
			AAGUID: make([]byte, 16), CredentialName: "key", SignCount: int64(i + 2),
		})
		require.NoError(t, err)
	}
	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"export-agent-authorizer", "--username", username})
	require.Equal(t, 0, code, "stdout: %s", stdout.String())
	var doc struct {
		Schema      int      `json:"schema"`
		RPID        string   `json:"rp_id"`
		Origins     []string `json:"origins"`
		AdminID     string   `json:"admin_id"`
		Credentials []struct {
			CredentialID string `json:"credential_id"`
			SignCount    uint32 `json:"sign_count"`
		} `json:"credentials"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &doc))
	require.Equal(t, 1, doc.Schema)
	require.Equal(t, "admin.example.org", doc.RPID)
	require.Equal(t, []string{testEnrollBaseURL}, doc.Origins)
	require.Equal(t, created.ID, doc.AdminID)
	require.Len(t, doc.Credentials, 2)
	require.Equal(t, base64.RawURLEncoding.EncodeToString([]byte("first-agent-key")), doc.Credentials[0].CredentialID)
	require.Equal(t, uint32(3), doc.Credentials[1].SignCount)
	require.NotContains(t, stdout.String(), "private-password-hash")
	require.NoError(t, repo.SetStatus(ctx, created.ID, admin.StatusDisabled))
	stdout.Reset()
	require.Equal(t, 1, admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"export-agent-authorizer", "--username", username}))
	require.NotContains(t, stdout.String(), "credential_id")
	require.NoError(t, repo.SetStatus(ctx, created.ID, admin.StatusActive))
	require.NoError(t, repo.DeleteCredentials(ctx, created.ID))
	stdout.Reset()
	require.Equal(t, 1, admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"export-agent-authorizer", "--username", username}))
	require.Empty(t, stdout.String(), "deleted credentials must not be exported")
}

func TestAdminCtl_ResetEnrollment_RevokesKeysAndMintsToken(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()

	repo := admin.NewAdminRepo(db)
	username := uniqueAdminUsername("reset")
	created, err := repo.CreatePending(ctx, username, "h")
	require.NoError(t, err)
	registerAdminCleanup(t, db, created.ID)

	// Make the admin active with a credential, simulating a fully enrolled admin.
	require.NoError(t, repo.SetStatus(ctx, created.ID, admin.StatusActive))
	active, err := repo.GetByUsername(ctx, username)
	require.NoError(t, err)
	sessions := admin.NewSessionStore(rdb, time.Now)
	staleSID, err := sessions.Mint(ctx, created.ID, active.SessionGeneration)
	require.NoError(t, err)
	_, err = repo.AddCredential(ctx, admin.AdminCredential{ // #nosec G101 -- test fixture WebAuthn credential, not a secret
		AdminID:      created.ID,
		CredentialID: []byte(uniqueAdminUsername("reset-cred")),
		PublicKey:    []byte{0x01, 0x02},
		AAGUID:       []byte{0xee, 0x88, 0x28, 0x79, 0x72, 0x1c, 0x49, 0x13, 0x97, 0x75, 0x3d, 0xfc, 0xce, 0x97, 0x07, 0x2a},
	})
	require.NoError(t, err)

	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"reset-enrollment", "--username", username})
	require.Equal(t, 0, code, "stdout: %s", stdout.String())

	// Existing credentials were revoked and status returned to pending.
	count, err := repo.CountActiveCredentials(ctx, created.ID)
	require.NoError(t, err)
	assert.Equal(t, 0, count)

	got, err := repo.GetByUsername(ctx, username)
	require.NoError(t, err)
	assert.Equal(t, admin.StatusPending, got.Status)
	assert.Equal(t, active.SessionGeneration+1, got.SessionGeneration)
	assert.Greater(t, got.CredentialGeneration, created.CredentialGeneration)

	// Re-enrollment must not restore authority to a pre-reset session.
	require.NoError(t, repo.SetStatus(ctx, created.ID, admin.StatusActive))
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.GET("/admin/api/v1/protected", admin.AdminAuthRequired(sessions, repo), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/admin/api/v1/protected", nil)
	request.AddCookie(&http.Cookie{Name: "__Host-cv_admin_sid", Value: staleSID, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	assert.Equal(t, http.StatusUnauthorized, response.Code)

	// A fresh enrollment token was minted and is consumable; the URL stays clean
	// while Username and Token print on separate lines.
	out := stdout.String()
	enrollURL := extractEnrollmentField(t, out, "Enroll URL:")
	assert.Equal(t, testEnrollBaseURL+"/admin/enroll", enrollURL)
	assert.NotContains(t, enrollURL, "?")
	assert.Equal(t, username, extractEnrollmentField(t, out, "Username:"))

	token := extractToken(t, out)
	require.NotEmpty(t, token)
	assert.NotContains(t, enrollURL, token)
	enroll := admin.NewEnrollmentStore(rdb)
	gotAdminID, _, err := enroll.ConsumeEnrollmentToken(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, created.ID, gotAdminID)
}

func TestAdminCtl_ResetEnrollment_UnknownAdmin(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()

	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"reset-enrollment", "--username", uniqueAdminUsername("nope")})
	require.Equal(t, 1, code)
}

// extractEnrollmentField pulls the value from a "<Label> <value>" line in stdout.
func extractEnrollmentField(t *testing.T, out, label string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, label) {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, label))
		}
	}
	return ""
}

// extractToken pulls the "Token:      <value>" line value out of stdout.
func extractToken(t *testing.T, out string) string {
	t.Helper()
	return extractEnrollmentField(t, out, "Token:")
}

func TestAdminCtl_Unlock_ClearsLockAttemptsAndLevel(t *testing.T) { // regression for #221
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()
	_, username, _ := enrolledAdmin(t, db, rdb)
	lk := admin.NewLockout(rdb, nil)
	ip := uniqueLockoutIP("2.2.2")
	lockOut(t, lk, username, ip)

	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"unlock", username})
	require.Equal(t, 0, code, "stdout: %s", stdout.String())
	assert.Contains(t, stdout.String(), "Unlocked "+username)
	assert.Contains(t, stdout.String(), "A lock on the sign-in address is not cleared",
		"the operator must be told an IP lock can still refuse the sign-in")

	for _, k := range []string{acctKey(username), acctLockKey(username), acctLevelKey(username)} {
		assert.False(t, keyExists(t, rdb, k), "unlock must clear %s", k)
	}
	var rows int
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT count(*) FROM admin_audit_log WHERE actor = $1 AND event_type = $2 AND detail->>'verb' = 'unlock'`,
		username, admin.EventBootstrap).Scan(&rows))
	assert.Equal(t, 1, rows, "unlock must leave one audit row")
}

// An operator unlock lets the next correct sign-in succeed, where before it the
// same correct password was refused with a 429.
func TestAdminCtl_Unlock_NextCorrectSignInSucceeds(t *testing.T) { // regression for #221
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	_, username, va := enrolledAdmin(t, db, rdb)
	engine := adminAuthEngineWithEnroll(t, db, rdb)
	for i := 0; i < 5; i++ {
		require.Equal(t, http.StatusUnauthorized, loginGuess(engine, fmt.Sprintf("10.6.0.%d", i+1), username))
	}
	code, _ := passwordLogin(engine, username, adminTestPassword)
	require.Equal(t, http.StatusTooManyRequests, code, "the lock must hold before the unlock")

	var stdout bytes.Buffer
	exit := admin.RunAdminCtlForTest(context.Background(), db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"unlock", username})
	require.Equal(t, 0, exit, "stdout: %s", stdout.String())

	signIn(t, engine, "10.6.9.9", username, va)
}

func TestAdminCtl_Unlock_BadUsage(t *testing.T) { // regression for #221
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)

	for name, args := range map[string][]string{
		"no username":    {"unlock"},
		"empty username": {"unlock", ""},
		"flag form":      {"unlock", "--username", "someone"},
		"lone flag":      {"unlock", "--username"}, // one argument, so only the dash-prefix guard refuses it
		"two usernames":  {"unlock", "a", "b"},
		"lone --":        {"unlock", "--"},
		"-- then empty":  {"unlock", "--", ""},
		"-- then two":    {"unlock", "--", "a", "b"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout bytes.Buffer
			code := admin.RunAdminCtlForTest(context.Background(), db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL, args)
			assert.Equal(t, 1, code)
			assert.Contains(t, stdout.String(), "usage: unlock [--] <username>")
		})
	}
}

// A legacy admin whose name begins with '-' is unlocked with "--" ending the
// options. Without it the name is refused as a misplaced flag and nothing is
// cleared. Before, unlock refused such a name even after "--".
func TestAdminCtl_Unlock_DashLeadingLegacyNameAfterDoubleDash(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()
	username := "-" + uniqueAdminUsername("legacy-unlock")
	legacyAdminNamed(t, db, username)
	lockOut(t, admin.NewLockout(rdb, nil), username, uniqueLockoutIP("4.4.4"))

	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"unlock", username})
	require.Equal(t, 1, code, "stdout: %s", stdout.String())
	assert.Contains(t, stdout.String(), "usage: unlock [--] <username>")
	require.True(t, keyExists(t, rdb, acctLockKey(username)), "a refused unlock clears nothing")

	stdout.Reset()
	code = admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"unlock", "--", username})
	require.Equal(t, 0, code, "stdout: %s", stdout.String())
	assert.Contains(t, stdout.String(), "Unlocked "+username)
	for _, k := range []string{acctKey(username), acctLockKey(username), acctLevelKey(username)} {
		assert.False(t, keyExists(t, rdb, k), "unlock must clear %s", k)
	}
}

// A legacy admin whose name begins with '-' is reset through --username,
// whether the name follows as the next argument or after '=', and a "--"
// after the options ends them.
func TestAdminCtl_ResetEnrollment_DashLeadingLegacyName(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ctx := context.Background()
	username := "-" + uniqueAdminUsername("legacy-reset")
	legacyAdminNamed(t, db, username)

	for name, args := range map[string][]string{
		"next argument then --": {"reset-enrollment", "--username", username, "--"},
		"equals form":           {"reset-enrollment", "--username=" + username},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout bytes.Buffer
			code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL, args)
			require.Equal(t, 0, code, "stdout: %s", stdout.String())
			assert.NotEmpty(t, extractToken(t, stdout.String()))
		})
	}
}

// An unknown handle is an operator typo: refuse it and clear nothing.
func TestAdminCtl_Unlock_UnknownAdmin(t *testing.T) { // regression for #221
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rdbCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rdbCleanup)
	ghost := uniqueAdminUsername("ghost")
	lockOut(t, admin.NewLockout(rdb, nil), ghost, uniqueLockoutIP("3.3.3"))

	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(context.Background(), db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"unlock", ghost})

	assert.Equal(t, 1, code)
	assert.True(t, keyExists(t, rdb, acctLockKey(ghost)), "an unknown admin must not be unlocked")
}

// removeAdminNamed removes the admin with this username, if any, so a test's
// admin does not outlive it in the shared test database.
func removeAdminNamed(t *testing.T, db *sql.DB, username string) {
	t.Helper()
	_, err := db.Exec(`DELETE FROM admin_users WHERE username = $1`, username)
	assert.NoError(t, err)
}
