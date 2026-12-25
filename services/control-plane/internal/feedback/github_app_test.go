package feedback

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

// A report whose token was refused must not wait past its own deadline for
// another report's slow mint.
func TestForgetAppToken_HonorsDeadlineBehindSlowMint(t *testing.T) {
	c := NewAppClient("Iv-test-client", 77, nil, "owner/repo")
	c.app.token = "refused"
	c.app.lock <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		c.forgetAppToken(ctx, "refused")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("forgetAppToken ignored its context")
	}
}

// One lost token request costs one report: it ends well inside that report's
// budget and does not hold back the next one.
func TestAppClient_LostMintCostsOneReport(t *testing.T) {
	t.Parallel()
	gh := &fakeGitHubAPI{}
	gh.mint = func(w http.ResponseWriter, r *http.Request) {
		if gh.mints.Load() == 1 {
			_, _ = io.Copy(io.Discard, r.Body) // the server notices a hang-up only after the body
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprintf(w, `{"token":"second","expires_at":%q}`, testAppClock.Add(time.Hour).Format(time.RFC3339))
	}
	client, _, _ := newFakeGitHubApp(t, gh)

	ctx, cancel := context.WithTimeout(context.Background(), 2*appMintTimeout)
	defer cancel()
	_, err := client.CreateIssue(ctx, IssueRequest{Title: "t", Body: "b"})
	require.ErrorIs(t, err, errAppToken)
	require.NoError(t, ctx.Err(), "the mint must end before its report's budget")
	require.NoError(t, fileTestIssue(client))
}

// GitHub answers a request for a renamed repository with a redirect on the same
// origin. Any other redirect would carry the credential away.
func TestSameOriginOnly(t *testing.T) {
	first := httptest.NewRequest(http.MethodPost, "https://api.example.invalid/repos/o/r/issues", nil)
	for target, allowed := range map[string]bool{
		"https://api.example.invalid/repositories/1/issues": true,
		"http://api.example.invalid/repos/o/r/issues":       false,
		"https://api.example.invalid:8443/x":                false,
		"https://sub.api.example.invalid/x":                 false,
	} {
		err := sameOriginOnly(httptest.NewRequest(http.MethodPost, target, nil), []*http.Request{first})
		assert.Equal(t, allowed, err == nil, target)
	}
	require.Error(t, sameOriginOnly(first, make([]*http.Request, 10)))
}

func TestClient_RefusesRedirectToAnotherOrigin(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	t.Cleanup(other.Close)
	gh := &fakeGitHubAPI{issue: func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/?t=installation-1", http.StatusTemporaryRedirect)
	}}
	client, _, _ := newFakeGitHubApp(t, gh)
	err := fileTestIssue(client)
	require.ErrorContains(t, err, "redirect to another origin refused")
	assert.NotContains(t, err.Error(), "installation-", "the refused Location must not reach the log")
	assert.Zero(t, reached.Load())
}

func TestClient_ErrorExcerptNeverHoldsTheCredential(t *testing.T) {
	for _, padding := range []int{0, 185, 199} { // the last ones straddle the 200-byte cut
		gh := &fakeGitHubAPI{issue: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprint(w, strings.Repeat("x", padding), "Bearer installation-1") // the request's own header
		}}
		client, _, _ := newFakeGitHubApp(t, gh)
		err := fileTestIssue(client)
		require.ErrorContains(t, err, "502")
		assert.NotContains(t, err.Error(), "installation-", "padding %d", padding)
	}
}

// net/http, net/textproto and time quote what they cannot parse.
func TestClient_UnparsableResponseNeverPutsTheCredentialInTheError(t *testing.T) {
	raw := func(format string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if !assert.NoError(t, err) {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprintf(conn, format, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		}
	}
	responses := map[string]string{
		"location":   "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://%%zz/%s\r\nContent-Length: 0\r\n\r\n",
		"status":     "HTTP/1.1 %s\r\n\r\n",
		"header":     "HTTP/1.1 201 Created\r\n%s\r\n\r\n",
		"first line": "%s\r\n\r\n",
		"trailer":    "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nTrailer: X\r\n\r\n0\r\n%s\r\n\r\n",
	}
	for name, response := range responses {
		t.Run(name, func(t *testing.T) {
			var assertion string
			answer := raw(response)
			mint := &fakeGitHubAPI{mint: func(w http.ResponseWriter, r *http.Request) {
				assertion = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				answer(w, r)
			}}
			client, _, _ := newFakeGitHubApp(t, mint)
			err := fileTestIssue(client)
			require.ErrorIs(t, err, errAppToken)
			require.NotEmpty(t, assertion)
			assert.NotContains(t, err.Error(), assertion)
			assert.Zero(t, mint.issues.Load())
			assert.Contains(t, err.Error(), "[REDACTED]", "the response no longer produces a quoting error")
			client, _, _ = newFakeGitHubApp(t, &fakeGitHubAPI{issue: answer})
			err = fileTestIssue(client)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "installation-1")
			assert.Contains(t, err.Error(), "[REDACTED]")
			assert.False(t, isDefinitiveIssueRejection(err), "the issue may exist, so its screenshots stay pinned")
		})
	}
}

func TestAppClient_UnparsableExpiryNeverPutsTheNewTokenInTheError(t *testing.T) {
	gh := &fakeGitHubAPI{mint: func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"token":"new-token","expires_at":"new-token"}`)
	}}
	client, _, _ := newFakeGitHubApp(t, gh)
	err := fileTestIssue(client)
	require.ErrorIs(t, err, errAppToken)
	assert.NotContains(t, err.Error(), "new-token")
	assert.Zero(t, gh.issues.Load())
}

// The minted token is not the bearer of the mint request, so only its shape
// identifies it.
func TestAppClient_MalformedMintNeverPutsTheNewTokenInTheError(t *testing.T) {
	const token = "ghs_newToken123" // #nosec G101 -- test value
	body := `{"token":"` + token + `","expires_at":"2026-12-24T13:00:00Z"}`
	for name, response := range map[string]string{
		"error status":   "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n" + body,
		"no status line": body + "\r\n\r\n",
		"no blank line":  "HTTP/1.1 201 Created\r\n" + body + "\r\n\r\n",
		"location":       "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://%zz/" + token + "\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			gh := &fakeGitHubAPI{mint: func(w http.ResponseWriter, _ *http.Request) {
				conn, _, err := http.NewResponseController(w).Hijack()
				if !assert.NoError(t, err) {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, response)
			}}
			client, _, _ := newFakeGitHubApp(t, gh)
			for range 2 { // the second report gets the remembered error
				err := fileTestIssue(client)
				require.ErrorIs(t, err, errAppToken)
				assert.NotContains(t, err.Error(), "newToken")
				assert.Contains(t, err.Error(), "[REDACTED]")
			}
		})
	}
}

func TestRedactCredentialKeepsTheErrorChain(t *testing.T) {
	cause := fmt.Errorf("Bearer secret: %w", context.DeadlineExceeded)
	err := redactCredential(cause, "secret")
	assert.Equal(t, "Bearer [REDACTED]: context deadline exceeded", err.Error())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, redactCredential(nil, "secret"))
	assert.Equal(t, cause, redactCredential(cause, ""))
	for _, token := range []string{"ghs_abc", "ghs_1_eyJhbGci.eyJpc3Mi.a-b_c", "github_pat_11ABC_def", "eyJhbGci.eyJpc3Mi.a-b_c"} {
		assert.Equal(t, `"[REDACTED]"`, redact(`"`+token+`"`, ""))
	}
}
