package feedback

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// appJWTBackdate and appJWTLifetime follow GitHub's guidance: issue the JWT
	// 60 seconds in the past to absorb clock drift, and expire it within the
	// 10-minute ceiling.
	appJWTBackdate = 60 * time.Second
	appJWTLifetime = 9 * time.Minute

	// appTokenRefreshMargin is how long before its expiry a cached installation
	// token stops being used.
	appTokenRefreshMargin = 5 * time.Minute

	// appMintTimeout bounds one mint, so a lost token request cannot spend the
	// whole budget of its report and of the reports waiting behind it.
	appMintTimeout = 5 * time.Second

	// appTokenRetryDelay is how long a refused mint is remembered, so a burst of
	// reports during an outage makes one attempt instead of one per report.
	appTokenRetryDelay = 10 * time.Second
)

// errAppToken marks a failure to get an installation token, so the issue request
// was never sent.
var errAppToken = errors.New("github: app token")

// appCredentials mints and caches GitHub App installation tokens. The private
// key and the tokens are held in memory only and are never logged.
type appCredentials struct {
	clientID       string
	installationID int64
	privateKey     *rsa.PrivateKey
	now            func() time.Time // overridable for tests

	// lock is a one-slot semaphore instead of a mutex, so a report that waits
	// behind a slow mint still honors its own deadline. It guards the fields
	// below and is held across the mint: concurrent reports mint at most once.
	lock    chan struct{}
	token   string
	expires time.Time
	lastErr error
	retryAt time.Time
}

// NewAppClient constructs a Client that files issues as a GitHub App
// installation. Each token is narrowed to `issues:write` on repoSlug, whatever
// else the installation can reach. Nothing is minted until the first report, so
// a GitHub outage cannot block startup.
func NewAppClient(clientID string, installationID int64, privateKey *rsa.PrivateKey, repoSlug string) *Client {
	c := NewClient("", repoSlug)
	c.app = &appCredentials{
		clientID:       clientID,
		installationID: installationID,
		privateKey:     privateKey,
		now:            time.Now,
		lock:           make(chan struct{}, 1),
	}
	return c
}

// bearer returns the credential for the next issue request.
func (c *Client) bearer(ctx context.Context) (string, error) {
	if c.app == nil {
		return c.token, nil
	}
	a := c.app
	select {
	case a.lock <- struct{}{}:
		defer func() { <-a.lock }()
	case <-ctx.Done():
		return "", fmt.Errorf("%w: %w", errAppToken, ctx.Err())
	}

	now := a.now()
	if a.token != "" && now.Before(a.expires.Add(-appTokenRefreshMargin)) {
		return a.token, nil
	}
	if now.Before(a.retryAt) {
		return "", fmt.Errorf("%w: %w", errAppToken, a.lastErr)
	}

	mintCtx, cancel := context.WithTimeout(ctx, appMintTimeout)
	defer cancel()
	token, expires, err := c.mintAppToken(mintCtx, now)
	if err != nil {
		// A mint that ran out of time can be one lost connection, and a reporter
		// who disconnects says nothing about GitHub, so the next report tries again.
		if mintCtx.Err() == nil {
			a.lastErr, a.retryAt = err, a.now().Add(appTokenRetryDelay)
		}
		return "", fmt.Errorf("%w: %w", errAppToken, err)
	}
	a.token, a.expires = token, expires
	return token, nil
}

// forgetAppToken drops a cached token that GitHub refused, unless another
// report has already replaced it. The next report mints a new one. If ctx ends
// first the token stays, and the next refusal drops it.
func (c *Client) forgetAppToken(ctx context.Context, token string) {
	if c.app == nil {
		return
	}
	select {
	case c.app.lock <- struct{}{}:
		defer func() { <-c.app.lock }()
	case <-ctx.Done():
		return
	}
	if c.app.token == token {
		c.app.token = ""
	}
}

func (c *Client) mintAppToken(ctx context.Context, now time.Time) (string, time.Time, error) {
	a := c.app
	assertion, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer:    a.clientID,
		IssuedAt:  jwt.NewNumericDate(now.Add(-appJWTBackdate)),
		ExpiresAt: jwt.NewNumericDate(now.Add(appJWTLifetime)),
	}).SignedString(a.privateKey)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign: %w", err)
	}

	_, repo, _ := strings.Cut(c.repoSlug, "/")
	request := struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}{[]string{repo}, map[string]string{"issues": "write"}}
	var response struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	path := fmt.Sprintf("/app/installations/%d/access_tokens", a.installationID)
	if err := c.post(ctx, path, assertion, request, &response); err != nil {
		return "", time.Time{}, err
	}
	// The parse error is dropped: it quotes the value, which could be the token.
	expires, err := time.Parse(time.RFC3339, response.ExpiresAt)
	if response.Token == "" || err != nil || expires.IsZero() {
		return "", time.Time{}, errors.New("response has no token or valid expiry")
	}
	return response.Token, expires, nil
}
