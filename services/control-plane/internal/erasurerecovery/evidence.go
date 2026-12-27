package erasurerecovery

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

var (
	// ErrPendingDependency prevents retirement while a recoverable copy still depends on this one.
	ErrPendingDependency = errors.New("erasure recovery evidence has a pending dependent copy")
	// ErrHeld blocks disposal while a retention hold remains active.
	ErrHeld = errors.New("erasure recovery evidence is held")
	// ErrOwnerException blocks retirement for an applicable operator exception.
	ErrOwnerException = errors.New("erasure recovery evidence has an active owner exception")
	// ErrNoDisposalWitness means exact disposal has not been independently verified.
	ErrNoDisposalWitness = errors.New("erasure recovery evidence lacks a disposal witness")
)

// Copy is an opaque recoverable evidence copy. OriginalCapturedAt and Deadline
// are immutable lineage facts: copying, moving, or repacking never renews
// either. ParentID is zero only for the original copy.
type Copy struct {
	ID                 uuid.UUID
	ParentID           uuid.UUID
	OwnerID            uuid.UUID
	OriginalCapturedAt time.Time
	Deadline           time.Time
	Retired            bool
}

func (c Copy) valid() bool {
	return c.ID != uuid.Nil && c.OwnerID != uuid.Nil && !c.OriginalCapturedAt.IsZero() && !c.Deadline.IsZero() && !c.Deadline.Before(c.OriginalCapturedAt)
}

// CopyStore stores only opaque copy identifiers and immutable lineage facts.
// Implementations must preserve an existing lineage rather than overwrite it.
type CopyStore interface {
	Get(context.Context, uuid.UUID) (Copy, bool, error)
	Save(context.Context, Copy) error
	Children(context.Context, uuid.UUID) ([]Copy, error)
}

// DependencyStore reports recoverable obligations that still require a copy.
// It must not report a dependency as complete merely because its timer elapsed.
type DependencyStore interface {
	Pending(context.Context, uuid.UUID) (bool, error)
}

// HoldStore applies to the exact copy regardless of who attempts retirement.
type HoldStore interface {
	Held(context.Context, uuid.UUID) (bool, error)
}

// ExceptionStore is deliberately owner-scoped. An exception for one designated
// operator cannot extend retention for another operator's material.
type ExceptionStore interface {
	Active(context.Context, uuid.UUID, uuid.UUID) (bool, error)
}

// DisposalWitness independently proves absence of this exact copy and every
// retained provider version it represents. A delete response alone is not one.
type DisposalWitness interface {
	Disposed(context.Context, Copy) (bool, error)
}

// Lifecycle controls evidence registration and retirement through injected
// stores. It never performs an object deletion itself.
type Lifecycle struct {
	Copies       CopyStore
	Dependencies DependencyStore
	Holds        HoldStore
	Exceptions   ExceptionStore
	Witness      DisposalWitness
}

// Register preserves the source capture date and uses the earlier applicable
// deadline for derived copies. It rejects a child whose supplied lineage tries
// to restart retention.
func (l Lifecycle) Register(ctx context.Context, item Copy) (Copy, error) {
	if l.Copies == nil || !item.valid() || item.Retired {
		return Copy{}, ErrCoverage
	}
	existing, found, err := l.Copies.Get(ctx, item.ID)
	if err != nil || (found && (!existing.valid() || existing.ID != item.ID)) {
		return Copy{}, ErrCoverage
	}
	if found {
		return Copy{}, ErrCoverage
	}
	if item.ParentID != uuid.Nil {
		parent, parentFound, parentErr := l.Copies.Get(ctx, item.ParentID)
		if parentErr != nil || !parentFound || !parent.valid() || parent.ID != item.ParentID || parent.Retired || parent.OwnerID != item.OwnerID {
			return Copy{}, ErrCoverage
		}
		if !item.OriginalCapturedAt.Equal(parent.OriginalCapturedAt) {
			return Copy{}, ErrCoverage
		}
		if parent.Deadline.Before(item.Deadline) {
			item.Deadline = parent.Deadline
		}
	}
	if err = l.Copies.Save(ctx, item); err != nil {
		return Copy{}, fmt.Errorf("save evidence copy lineage: %w", err)
	}
	return item, nil
}

// Retire marks a copy retired only after all dependent copies and obligations
// end, no applicable hold or owner-specific exception remains, and an
// independent witness proves disposal. It is idempotent after a successful
// retirement.
func (l Lifecycle) Retire(ctx context.Context, copyID, ownerID uuid.UUID) error {
	if l.Copies == nil || l.Dependencies == nil || l.Holds == nil || l.Exceptions == nil || l.Witness == nil ||
		copyID == uuid.Nil || ownerID == uuid.Nil {
		return ErrCoverage
	}
	item, found, err := l.Copies.Get(ctx, copyID)
	if err != nil || !found || !item.valid() || item.ID != copyID || item.OwnerID != ownerID {
		return ErrCoverage
	}
	if item.Retired {
		return nil
	}
	children, err := l.Copies.Children(ctx, item.ID)
	if err != nil {
		return fmt.Errorf("load evidence child copies: %w", err)
	}
	for _, child := range children {
		if !child.valid() || child.ParentID != item.ID || child.OwnerID != item.OwnerID {
			return ErrCoverage
		}
		if !child.Retired {
			return ErrPendingDependency
		}
	}
	pending, err := l.Dependencies.Pending(ctx, item.ID)
	if err != nil {
		return fmt.Errorf("load evidence dependencies: %w", err)
	}
	if pending {
		return ErrPendingDependency
	}
	held, err := l.Holds.Held(ctx, item.ID)
	if err != nil {
		return fmt.Errorf("load evidence hold: %w", err)
	}
	if held {
		return ErrHeld
	}
	excepted, err := l.Exceptions.Active(ctx, item.ID, ownerID)
	if err != nil {
		return fmt.Errorf("load owner exception: %w", err)
	}
	if excepted {
		return ErrOwnerException
	}
	disposed, err := l.Witness.Disposed(ctx, item)
	if err != nil {
		return fmt.Errorf("verify evidence disposal: %w", err)
	}
	if !disposed {
		return ErrNoDisposalWitness
	}
	item.Retired = true
	if err = l.Copies.Save(ctx, item); err != nil {
		return fmt.Errorf("retire evidence copy: %w", err)
	}
	return nil
}
