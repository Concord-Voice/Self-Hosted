package erasurejournal

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

var errWitness = errors.New("witness unavailable")

type brokenWitness struct {
	*independentHistory
	tipErr, registerErr error
}

func (w *brokenWitness) Tip(ctx context.Context, d, g uuid.UUID) (int64, error) {
	if w.tipErr != nil {
		return 0, w.tipErr
	}
	return w.independentHistory.Tip(ctx, d, g)
}

func (w *brokenWitness) Register(ctx context.Context, e Event) error {
	if w.registerErr != nil {
		return w.registerErr
	}
	return w.independentHistory.Register(ctx, e)
}

func reserveAdmission(t *testing.T, j *Journal) (Event, error) {
	t.Helper()
	return j.Reserve(t.Context(), uuid.New(), "admission", "keep_eligible", 0)
}

// A reservation is reported only once the witness and the private directory
// both hold it.
func TestReserveRefusesUnusableDirectoryOrWitness(t *testing.T) {
	for name, damage := range map[string]func(*testing.T, *Journal, *brokenWitness){
		"relative directory": func(_ *testing.T, j *Journal, _ *brokenWitness) { j.Directory = "journal" },
		"missing directory":  func(t *testing.T, j *Journal, _ *brokenWitness) { require.NoError(t, os.Remove(j.Directory)) },
		"shared directory":   func(t *testing.T, j *Journal, _ *brokenWitness) { require.NoError(t, os.Chmod(j.Directory, 0o750)) }, //nolint:gosec // G302: the loose mode is what this case must reject
		"unknown tip":        func(_ *testing.T, _ *Journal, w *brokenWitness) { w.tipErr = errWitness },
		"negative tip":       func(_ *testing.T, _ *Journal, w *brokenWitness) { w.tip = -1 },
		"unregistered":       func(_ *testing.T, _ *Journal, w *brokenWitness) { w.registerErr = errWitness },
		"slot already on disk": func(t *testing.T, j *Journal, _ *brokenWitness) {
			require.NoError(t, os.WriteFile(j.path(1), []byte("{}"), 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			j, history := fixture(t)
			w := &brokenWitness{independentHistory: history}
			j.Witness = w
			damage(t, j, w)
			_, err := reserveAdmission(t, j)
			require.ErrorIs(t, err, ErrCoverage)
		})
	}
}

// Neither the intent nor the published outcome may be replaced on disk.
func TestResolvedRefusesReplacedFiles(t *testing.T) {
	replaceWith := func(size int) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(path, []byte(strings.Repeat(" ", size)), 0o600))
		}
	}
	directory := func(t *testing.T, path string) {
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.Mkdir(path, 0o700))
	}
	for name, tc := range map[string]struct {
		suffix  string
		replace func(*testing.T, string)
	}{
		"oversized intent":      {"", replaceWith(4096)},
		"intent directory":      {"", directory},
		"outcome directory":     {".outcome", directory},
		"other outcome content": {".outcome", nil},
	} {
		t.Run(name, func(t *testing.T) {
			j, w := fixture(t)
			e, err := reserveAdmission(t, j)
			require.NoError(t, err)
			w.log[1] = e
			require.NoError(t, j.Committed(t.Context(), e))
			path := j.path(1) + tc.suffix
			if tc.replace == nil {
				info, err := os.Stat(path)
				require.NoError(t, err)
				tc.replace = replaceWith(int(info.Size()))
			}
			tc.replace(t, path)
			require.ErrorIs(t, j.Committed(t.Context(), e), ErrCoverage)
			_, err = reserveAdmission(t, j)
			require.ErrorIs(t, err, ErrCoverage, "a damaged predecessor must block the stream")
		})
	}
}

func TestVerifyStopsWhenCancelled(t *testing.T) {
	j, w := fixture(t)
	e, err := reserveAdmission(t, j)
	require.NoError(t, err)
	w.log[1] = e
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	events, err := j.Verify(ctx, 0)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, events)
	altered := e
	altered.Action = "purge_authored"
	require.ErrorIs(t, j.Committed(t.Context(), altered), ErrCoverage)
}
