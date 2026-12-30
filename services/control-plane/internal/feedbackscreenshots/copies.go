package feedbackscreenshots

import (
	"context"
	"fmt"
	"net/http"
	"strings"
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
			if err != nil {
				return false, redacted{err, id}
			}
			if found {
				return true, nil
			}
		}
		return false, nil
	}
}

func headCopy(ctx context.Context, client *http.Client, address string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, address, nil)
	if err != nil {
		return false, fmt.Errorf("build screenshot copy check: %w", err)
	}
	resp, err := client.Do(req) // #nosec G704 -- the host is a constant, the repository is operator configuration and the name is a parsed UUID.
	if err != nil {
		return false, fmt.Errorf("check screenshot copy: %w", err)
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

// redacted keeps a screenshot's UUID out of an error's text, because the UUID
// opens the original and the text reaches the log.
type redacted struct {
	error
	id uuid.UUID
}

func (r redacted) Error() string { return strings.ReplaceAll(r.error.Error(), r.id.String(), "<id>") }

func (r redacted) Unwrap() error { return r.error }
