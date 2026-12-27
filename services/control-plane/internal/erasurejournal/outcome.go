package erasurejournal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
)

// AbortFencer is an optional independent resolution path. The witness must
// serialize with every writer of this slot and prevent any later commit.
// The notification itself is never sufficient evidence for an abort.
type AbortFencer interface {
	FenceAbort(context.Context, Event) error
}

// Rollback releases local locks before requesting a fence. A failed Commit
// leaves the transaction closed, so even a lost reply cannot request an abort.
// If the independent fence fails the unresolved tip continues to block work.
func (j *Journal) Rollback(ctx context.Context, tx *sql.Tx, e Event) {
	if tx.Rollback() != nil || e.ID == uuid.Nil || j == nil {
		return
	}
	if f, ok := j.Witness.(AbortFencer); ok && f.FenceAbort(ctx, e) == nil {
		_, _ = j.resolved(ctx, e.Revision)
	}
}

// recordOutcome persists only exact outcomes read from the independent
// witness. An interrupted publication is retryable. A conflicting decision
// or lost witness always stops progress, even if the local file survives.
func (j *Journal) recordOutcome(e Event) error {
	data, err := json.Marshal(e)
	if err != nil {
		return ErrCoverage
	}
	name := j.path(e.Revision) + ".outcome"
	info, err := os.Lstat(name)
	if os.IsNotExist(err) {
		var tmp *os.File
		tmp, err = os.CreateTemp(j.Directory, ".outcome-")
		if err != nil {
			return ErrCoverage
		}
		defer func() { _ = os.Remove(tmp.Name()) }()
		_, err = tmp.Write(data)
		if err == nil {
			err = tmp.Sync()
		}
		if closeErr := tmp.Close(); err != nil || closeErr != nil {
			return ErrCoverage
		}
		if err = os.Link(tmp.Name(), name); err != nil && !os.IsExist(err) {
			return ErrCoverage
		}
		info, err = os.Lstat(name)
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(data)) {
		return ErrCoverage
	}
	f, err := os.OpenInRoot(j.Directory, filepath.Base(name))
	if err != nil {
		return ErrCoverage
	}
	defer func() { _ = f.Close() }()
	got, err := io.ReadAll(io.LimitReader(f, int64(len(data)+1)))
	if err != nil || !bytes.Equal(data, got) {
		return ErrCoverage
	}
	dir, err := os.Open(j.Directory)
	if err != nil {
		return ErrCoverage
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
