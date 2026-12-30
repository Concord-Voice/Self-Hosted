package feedbackscreenshots

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"
)

// CopyChecker reports whether the feedback repository holds its own copy of a
// screenshot, so that the hosted original can be deleted.
type CopyChecker func(ctx context.Context, id uuid.UUID) (bool, error)

const (
	copyCheckTimeout = 5 * time.Second
	copyHost         = "https://raw.githubusercontent.com"
	// copyBranch is where the feedback repository's copy workflow commits each
	// screenshot, as <uuid>.png or <uuid>.jpg. Uploads are only PNG or JPEG.
	copyBranch = "screenshots"
)

// RepositoryCopies checks the public feedback repository ("owner/repo"). The
// request carries no credential: the copies are as public as the reports.
func RepositoryCopies(repo string) CopyChecker { return repositoryCopies(copyHost, repo) }

func repositoryCopies(host, repo string) CopyChecker {
	client := &http.Client{
		Timeout:       copyCheckTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, id uuid.UUID) (bool, error) {
		for _, extension := range []string{"png", "jpg"} {
			found, err := headCopy(ctx, client, fmt.Sprintf("%s/%s/%s/%s.%s", host, repo, copyBranch, id, extension))
			if found || err != nil {
				return found, err
			}
		}
		return false, nil
	}
}

func headCopy(ctx context.Context, client *http.Client, address string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, address, nil)
	if err != nil {
		return false, fmt.Errorf("build screenshot copy check: %w", withoutAddress(err))
	}
	resp, err := client.Do(req) // #nosec G704 -- the host is a constant, the repository is operator configuration and the name is a parsed UUID.
	if err != nil {
		return false, fmt.Errorf("check screenshot copy: %w", withoutAddress(err))
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("check screenshot copy: status %d", resp.StatusCode)
	}
}

// withoutAddress drops the request address from err. The address holds the UUID
// that opens the original, so it stays out of the log.
func withoutAddress(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
