package erasurerecovery

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// FilePositions is a single-writer checkpoint adapter for a quarantined
// rehearsal. The operator must fence the previous writer and supply a private,
// independently retained directory outside the incoming restore set.
type FilePositions struct {
	Directory string
	mu        sync.Mutex
}

type checkpoint struct {
	Binding  Binding
	Position Position
}

// Load reads a checkpoint only if its restore identity matches the supplied binding.
func (f *FilePositions) Load(ctx context.Context, b Binding) (Position, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.load(ctx, b)
}

func (f *FilePositions) load(ctx context.Context, b Binding) (Position, bool, error) {
	if err := ctx.Err(); err != nil {
		return Position{}, false, err
	}
	dir, err := os.Lstat(f.Directory)
	if !b.valid() || !filepath.IsAbs(f.Directory) || err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return Position{}, false, ErrCoverage
	}
	path := filepath.Join(f.Directory, b.RestoreSet.String()+".checkpoint")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return Position{}, false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2048 || info.Mode().Perm()&0077 != 0 {
		return Position{}, false, ErrCoverage
	}
	in, err := os.OpenInRoot(f.Directory, filepath.Base(path))
	if err != nil {
		return Position{}, false, ErrCoverage
	}
	defer func() { _ = in.Close() }()
	var c checkpoint
	dec := json.NewDecoder(io.LimitReader(in, 2049))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || c.Binding != b || !c.Position.validFor(b.Cutoff) || c.Position.Revision == 0 {
		return Position{}, false, ErrCoverage
	}
	return c.Position, true, nil
}

// Advance publishes the next verified position or repeats its acknowledgement.
func (f *FilePositions) Advance(ctx context.Context, b Binding, p Position) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	prior, found, err := f.load(ctx, b)
	if err != nil {
		return err
	}
	if !p.validFor(b.Cutoff) || p.Revision == 0 {
		return ErrCoverage
	}
	if !found || p != prior {
		if p.Revision != prior.Revision+1 {
			return ErrCoverage
		}
		out, err := os.CreateTemp(f.Directory, ".pending-")
		if err != nil {
			return ErrCoverage
		}
		defer func() { _ = os.Remove(out.Name()) }()
		err = json.NewEncoder(out).Encode(checkpoint{b, p})
		if err == nil {
			err = out.Sync()
		}
		if closeErr := out.Close(); err != nil || closeErr != nil {
			return ErrCoverage
		}
		if os.Rename(out.Name(), filepath.Join(f.Directory, b.RestoreSet.String()+".checkpoint")) != nil {
			return ErrCoverage
		}
	}
	// Repeat the directory sync even after an ambiguous prior acknowledgement.
	dir, err := os.Open(f.Directory)
	if err != nil {
		return ErrCoverage
	}
	err = dir.Sync()
	if closeErr := dir.Close(); err != nil || closeErr != nil {
		return ErrCoverage
	}
	return nil
}
