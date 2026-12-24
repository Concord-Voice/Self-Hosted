package feedback

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeGitHubAPI serves both the token endpoint and the issues endpoint. The mint
// and issue hooks answer a call; nil means success.
type fakeGitHubAPI struct {
	mints, issues atomic.Int32
	mint, issue   func(w http.ResponseWriter, r *http.Request)
}

var testAppClock = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func newFakeGitHubApp(t *testing.T, gh *fakeGitHubAPI) (*Client, *rsa.PrivateKey, *time.Time) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := testAppClock

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/installations/77/access_tokens":
			n := gh.mints.Add(1)
			if gh.mint != nil {
				gh.mint(w, r)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":"installation-%d","expires_at":%q}`, n, now.Add(time.Hour).Format(time.RFC3339))
		case "/repos/owner/feedback/issues":
			gh.issues.Add(1)
			if gh.issue != nil {
				gh.issue(w, r)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":1,"html_url":"https://example.invalid/1"}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	client := NewAppClient("Iv-test-client", 77, key, "owner/feedback")
	client.baseURL = srv.URL
	client.app.now = func() time.Time { return now }
	return client, key, &now
}

func fileTestIssue(client *Client) error {
	_, err := client.CreateIssue(context.Background(), IssueRequest{Title: "t", Body: "b"})
	return err
}

func TestAppClient_MintsNarrowTokenAndFilesIssue(t *testing.T) {
	var mintAuth, issueAuth string
	var mintBody map[string]any
	gh := &fakeGitHubAPI{}
	gh.mint = func(w http.ResponseWriter, r *http.Request) {
		mintAuth = r.Header.Get("Authorization")
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&mintBody))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"installation-token","expires_at":"2026-12-24T13:00:00Z"}`))
	}
	gh.issue = func(w http.ResponseWriter, r *http.Request) {
		issueAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"number":1,"html_url":"https://example.invalid/1"}`))
	}
	client, key, _ := newFakeGitHubApp(t, gh)

	require.NoError(t, fileTestIssue(client))

	assert.Equal(t, "Bearer installation-token", issueAuth)
	assert.Equal(t, map[string]any{
		"repositories": []any{"feedback"},
		"permissions":  map[string]any{"issues": "write"},
	}, mintBody, "the token must reach one repository with one permission")

	var claims jwt.RegisteredClaims
	require.Greater(t, len(mintAuth), len("Bearer "))
	_, err := jwt.ParseWithClaims(mintAuth[len("Bearer "):], &claims,
		func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer("Iv-test-client"),
		jwt.WithTimeFunc(func() time.Time { return testAppClock }))
	require.NoError(t, err)
	assert.True(t, claims.IssuedAt.Equal(testAppClock.Add(-time.Minute)))
	assert.True(t, claims.ExpiresAt.Equal(testAppClock.Add(9*time.Minute)))
}

func TestAppClient_ReusesTokenUntilFiveMinutesBeforeExpiry(t *testing.T) {
	gh := &fakeGitHubAPI{}
	client, _, now := newFakeGitHubApp(t, gh)

	require.NoError(t, fileTestIssue(client))
	*now = testAppClock.Add(55*time.Minute - time.Second)
	require.NoError(t, fileTestIssue(client))
	assert.EqualValues(t, 1, gh.mints.Load())

	*now = testAppClock.Add(55 * time.Minute)
	require.NoError(t, fileTestIssue(client))
	assert.EqualValues(t, 2, gh.mints.Load())
}

func TestAppClient_ConcurrentReportsMintOnce(t *testing.T) {
	gh := &fakeGitHubAPI{}
	client, _, _ := newFakeGitHubApp(t, gh)

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { assert.NoError(t, fileTestIssue(client)) })
	}
	wg.Wait()
	assert.EqualValues(t, 1, gh.mints.Load())
	assert.EqualValues(t, 20, gh.issues.Load())
}

func TestAppClient_MintFailureFilesNothingAndBacksOff(t *testing.T) {
	failures := map[string]func(http.ResponseWriter, *http.Request){
		"refused": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
		"outage":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"no token": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		},
	}
	for name, fail := range failures {
		t.Run(name, func(t *testing.T) {
			gh := &fakeGitHubAPI{mint: fail}
			client, _, now := newFakeGitHubApp(t, gh)

			err := fileTestIssue(client)
			require.ErrorContains(t, err, "github: app token")
			assert.True(t, isDefinitiveIssueRejection(err), "no issue request was sent, so screenshots can be released")

			require.Error(t, fileTestIssue(client))
			assert.EqualValues(t, 1, gh.mints.Load(), "a second report inside the delay must not call GitHub")
			assert.Zero(t, gh.issues.Load())

			gh.mint = nil
			*now = testAppClock.Add(appTokenRetryDelay)
			require.NoError(t, fileTestIssue(client))
		})
	}
}

func TestAppClient_DisconnectedReporterDoesNotBlockTheNextReport(t *testing.T) {
	gh := &fakeGitHubAPI{}
	client, _, _ := newFakeGitHubApp(t, gh)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.CreateIssue(ctx, IssueRequest{Title: "t", Body: "b"})
	require.ErrorIs(t, err, context.Canceled)
	require.NoError(t, fileTestIssue(client))
}

func TestAppClient_WaitingReportHonorsItsDeadline(t *testing.T) {
	client, _, _ := newFakeGitHubApp(t, &fakeGitHubAPI{})
	client.app.lock <- struct{}{} // another report is minting

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := client.CreateIssue(ctx, IssueRequest{Title: "t", Body: "b"})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.True(t, isDefinitiveIssueRejection(err))
}

func TestAppClient_RefusedTokenIsReplaced(t *testing.T) {
	gh := &fakeGitHubAPI{issue: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }}
	client, _, _ := newFakeGitHubApp(t, gh)

	require.Error(t, fileTestIssue(client))
	assert.EqualValues(t, 1, gh.issues.Load(), "the refused report is not retried")
	gh.issue = nil
	require.NoError(t, fileTestIssue(client))
	assert.EqualValues(t, 2, gh.mints.Load())
}
