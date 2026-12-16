package users_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// TestErasureJobDisabledAccountCannotLogInOrRefresh holds an erasure job open
// (its final step fails) and proves the account it disabled can neither log in
// nor refresh a session it held before the request.
func TestErasureJobDisabledAccountCannotLogInOrRefresh(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "erase-job-auth")
	login := ts.DoRequest("POST", "/api/v1/auth/login", map[string]interface{}{
		"email": user.Email, "password": testhelpers.TestAuthPlaintext,
	}, nil)
	require.Equal(t, http.StatusOK, login.Code, login.Body.String())
	var loginBody map[string]interface{}
	testhelpers.ParseJSON(t, login, &loginBody)
	refreshToken, _ := loginBody["refresh_token"].(string)
	require.NotEmpty(t, refreshToken)

	_, err := testhelpers.AdminDB(t).Exec(`
		CREATE OR REPLACE FUNCTION fail_erasure_job_auth_test() RETURNS trigger AS $$
		BEGIN RAISE EXCEPTION 'erasure job test failure'; END $$ LANGUAGE plpgsql;
		CREATE TRIGGER fail_erasure_job_auth_test BEFORE INSERT ON account_deletions
			FOR EACH ROW EXECUTE FUNCTION fail_erasure_job_auth_test();`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = testhelpers.AdminDB(t).Exec(`DROP TRIGGER IF EXISTS fail_erasure_job_auth_test ON account_deletions;
			DROP FUNCTION IF EXISTS fail_erasure_job_auth_test()`)
	})

	service := users.NewAccountService(ts.DB, logger.New("test"))
	ctx := testdb.ActorContext(context.Background(), t, ts.DB, user.ID)
	require.ErrorIs(t, service.DeleteAccountForTest(ctx, user.ID), users.ErrErasureQueued)

	var exists bool
	require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)`, uuid.MustParse(user.ID)).Scan(&exists))
	require.True(t, exists, "the job has not finished")

	relogin := ts.DoRequest("POST", "/api/v1/auth/login", map[string]interface{}{
		"email": user.Email, "password": testhelpers.TestAuthPlaintext,
	}, nil)
	require.Equal(t, http.StatusForbidden, relogin.Code, relogin.Body.String())
	var reloginBody map[string]interface{}
	testhelpers.ParseJSON(t, relogin, &reloginBody)
	assert.Equal(t, "account_disabled", reloginBody["error_code"])

	header := http.Header{}
	header.Set("X-Refresh-Token", refreshToken)
	refresh := ts.DoRequest("POST", "/api/v1/auth/refresh", nil, header)
	require.NotEqual(t, http.StatusOK, refresh.Code, refresh.Body.String())
	var refreshBody map[string]interface{}
	testhelpers.ParseJSON(t, refresh, &refreshBody)
	assert.Empty(t, refreshBody["access_token"], "a disabled account mints no access token")
}
