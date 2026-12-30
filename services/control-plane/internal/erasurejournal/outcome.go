package erasurejournal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
)

// fenceTimeout bounds an abort request that outlives its cancelled caller.
const fenceTimeout = 5 * time.Second

// Rollback releases local locks, then asks the witness to fence the reserved
// slot. commitSent reports that Commit was called: its reply can be lost, so
// that slot stays open until the witness has its outcome. Before that call no
// writer can commit it, whatever ended the transaction. tx is nil if it never
// began. If the fence fails, the unresolved tip continues to block work.
func (j *Journal) Rollback(ctx context.Context, tx *sql.Tx, e Event, commitSent bool) {
	if tx != nil {
		_ = tx.Rollback()
	}
	if commitSent || e.ID == uuid.Nil || j == nil || j.Witness == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fenceTimeout)
	defer cancel()
	if j.Witness.FenceAbort(ctx, e) == nil {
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
	return SyncDir(j.Directory)
}
