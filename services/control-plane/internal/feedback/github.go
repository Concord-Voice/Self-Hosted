package feedback

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// githubAPIBase is the canonical REST root. Overridable in tests via the
// Client.baseURL field; production code never sets it.
const githubAPIBase = "https://api.github.com"

// IssueRequest is the minimal POST body we send to the GitHub issues API.
// We deliberately do not include `assignees`, `milestone`, or `projects` —
// the feedback bot lacks permission for those and including them is also
// noisy on the triage flow.
type IssueRequest struct {
	Title  string   `json:"title"`
	Body   string   `json:"body"`
	Labels []string `json:"labels,omitempty"`
}

// IssueResponse is the subset of the GitHub issue response that the client
// needs. The full response is much larger; we only round-trip the fields a
// triager needs to follow up.
type IssueResponse struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
}

// issueAPIStatusError is a received provider response. Selected 4xx statuses
// prove that this issue creation was rejected, unlike a transport timeout.
type issueAPIStatusError struct {
	status int
	body   string
}

func (e *issueAPIStatusError) Error() string {
	return fmt.Sprintf("github: API status %d: %s", e.status, e.body)
}

func isDefinitiveIssueRejection(err error) bool {
	if errors.Is(err, errAppToken) {
		return true // The issue request was never sent.
	}
	var status *issueAPIStatusError
	return errors.As(err, &status) &&
		(status.status == http.StatusBadRequest || status.status == http.StatusUnauthorized ||
			status.status == http.StatusForbidden || status.status == http.StatusNotFound ||
			status.status == http.StatusUnprocessableEntity || status.status == http.StatusTooManyRequests)
}

// Client is a minimal GitHub issues API client scoped to a single repo. The
// caller constructs one at startup with the feedback credential (a PAT, or a
// GitHub App through NewAppClient) and the `owner/repo` slug, then reuses it for
// every submission.
//
// The credential is held in memory only. It is never logged. The String() shape
// on Config redacts it (see config.go).
type Client struct {
	httpClient *http.Client
	token      string          // PAT; empty when app is set
	app        *appCredentials // nil when a PAT is used
	repoSlug   string          // "owner/repo"
	baseURL    string          // overridable for tests
}

// NewClient constructs a Client. `repoSlug` is the `owner/repo` shape (e.g.
// "Concord-Voice/Feedback"). `token` is a fine-scoped PAT with
// `issues:write` on the target repo.
func NewClient(token, repoSlug string) *Client {
	return &Client{
		httpClient: &http.Client{Timeout: 15 * time.Second, CheckRedirect: sameOriginOnly},
		token:      token,
		repoSlug:   repoSlug,
		baseURL:    githubAPIBase,
	}
}

// sameOriginOnly follows GitHub's redirect for a renamed repository but never
// leaves the API origin. net/http keeps the Authorization header on a redirect to
// the same hostname or a subdomain, whatever the scheme or port.
func sameOriginOnly(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if first := via[0].URL; req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
		return errors.New("redirect to another origin refused")
	}
	return nil
}

// CreateIssue POSTs an issue to the feedback repo and returns the response.
//
// Errors fall into three categories:
//  1. Transport errors (network unreachable, DNS fail, TLS error) — returned
//     wrapped with `github: transport: %w`. The caller's handler
//     surfaces HTTP 502 to the client and logs the underlying.
//  2. GitHub non-2xx — returned as `github: API status %d: %s` with the
//     response body (truncated to 200 bytes). The caller surfaces HTTP 502;
//     the client never sees the GitHub error body directly (it could leak
//     repo-internal info on a misconfig).
//  3. No GitHub App token — returned as `github: app token: %w` before any issue
//     request is sent. There is no fallback to another credential.
//
// The text of every error has credentials redacted, because the caller logs it.
func (c *Client) CreateIssue(ctx context.Context, req IssueRequest) (*IssueResponse, error) {
	token, err := c.bearer(ctx)
	if err != nil {
		return nil, err
	}
	var issue IssueResponse
	if err := c.post(ctx, "/repos/"+c.repoSlug+"/issues", token, req, &issue); err != nil {
		var status *issueAPIStatusError
		if errors.As(err, &status) && status.status == http.StatusUnauthorized {
			c.forgetAppToken(ctx, token)
		}
		return nil, err
	}
	return &issue, nil
}

// redactedError is an error whose text held the credential. Unwrap keeps the
// chain for errors.Is and errors.As; log Error(), never the unwrapped cause.
type redactedError struct {
	text string
	err  error
}

func (e *redactedError) Error() string { return e.text }
func (e *redactedError) Unwrap() error { return e.err }

// credentialShape matches GitHub tokens and JWTs. The token that a mint response
// carries is not the bearer of that request, so its value is not known here.
var credentialShape = regexp.MustCompile(`gh[a-z]_[\w.-]+|github_pat_\w+|eyJ[\w.-]+`)

// redact removes the credential, and anything shaped like one, from text.
func redact(text, credential string) string {
	if credential != "" {
		text = strings.ReplaceAll(text, credential, "[REDACTED]")
	}
	return credentialShape.ReplaceAllString(text, "[REDACTED]")
}

// redactCredential applies redact to the text of err. net/http and net/textproto
// quote what they cannot parse, and a response can hold a credential.
func redactCredential(err error, credential string) error {
	if err == nil {
		return nil
	}
	text := redact(err.Error(), credential)
	if text == err.Error() {
		return err
	}
	return &redactedError{text: text, err: err}
}

// post sends one JSON request to the GitHub REST API and decodes the response.
func (c *Client) post(ctx context.Context, path, bearer string, in, out any) (err error) {
	defer func() { err = redactCredential(err, bearer) }()

	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("github: marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("github: build request: %w", err)
	}
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("Authorization", "Bearer "+bearer)
	httpReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "concord-feedback-bot")

	resp, err := c.httpClient.Do(httpReq) // #nosec G704 -- False positive: host is c.baseURL (trusted GitHub API base from config) and the path is operator-configured; user content is in the POST body, not the URL.
	if err != nil {
		// url.Error quotes the raw Location header of a refused redirect, which
		// could echo the credential into the log.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return fmt.Errorf("github: transport: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Keep up to 200 bytes of the error body for diagnostics. We don't
		// surface this to the end-user (handlers.go returns a generic 502);
		// it is logged for the operator, so remove the credential first in case
		// the upstream echoes the request.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		excerpt := redact(string(raw), bearer)
		return &issueAPIStatusError{status: resp.StatusCode, body: excerpt[:min(len(excerpt), 200)]}
	}

	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("github: decode response: %w", err)
	}
	return nil
}
