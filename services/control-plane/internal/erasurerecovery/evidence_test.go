package erasurerecovery

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

type memoryCopies struct {
	copies   map[uuid.UUID]Copy
	children map[uuid.UUID][]Copy
}

func (s *memoryCopies) Get(_ context.Context, id uuid.UUID) (Copy, bool, error) {
	item, ok := s.copies[id]
	return item, ok, nil
}
func (s *memoryCopies) Save(_ context.Context, item Copy) error { s.copies[item.ID] = item; return nil }
func (s *memoryCopies) Children(_ context.Context, parent uuid.UUID) ([]Copy, error) {
	if children, ok := s.children[parent]; ok {
		return children, nil
	}
	var children []Copy
	for _, item := range s.copies {
		if item.ParentID == parent {
			children = append(children, item)
		}
	}
	return children, nil
}

type memoryDependencies map[uuid.UUID]bool

func (s memoryDependencies) Pending(_ context.Context, id uuid.UUID) (bool, error) { return s[id], nil }

type memoryHolds map[uuid.UUID]bool

func (s memoryHolds) Held(_ context.Context, id uuid.UUID) (bool, error) { return s[id], nil }

type memoryExceptions map[[2]uuid.UUID]bool

func (s memoryExceptions) Active(_ context.Context, copyID, ownerID uuid.UUID) (bool, error) {
	return s[[2]uuid.UUID{copyID, ownerID}], nil
}

type memoryWitness map[uuid.UUID]bool

func (s memoryWitness) Disposed(_ context.Context, item Copy) (bool, error) { return s[item.ID], nil }

func TestEvidenceLifecyclePreservesLineageAndWaitsForDependentCopy(t *testing.T) {
	origin := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ownerA, ownerB := uuid.New(), uuid.New()
	parent := Copy{ID: uuid.New(), OwnerID: ownerA, OriginalCapturedAt: origin, Deadline: origin.Add(30 * 24 * time.Hour)}
	child := Copy{ID: uuid.New(), ParentID: parent.ID, OwnerID: ownerA, OriginalCapturedAt: origin, Deadline: origin.Add(90 * 24 * time.Hour)}
	copies := &memoryCopies{copies: map[uuid.UUID]Copy{}}
	deps := memoryDependencies{}
	holds := memoryHolds{}
	exceptions := memoryExceptions{}
	witness := memoryWitness{}
	lifecycle := Lifecycle{Copies: copies, Dependencies: deps, Holds: holds, Exceptions: exceptions, Witness: witness}
	ctx := context.Background()

	if _, err := lifecycle.Register(ctx, parent); err != nil {
		t.Fatalf("register parent: %v", err)
	}
	registered, err := lifecycle.Register(ctx, child)
	if err != nil {
		t.Fatalf("register repacked child: %v", err)
	}
	if !registered.Deadline.Equal(parent.Deadline) || !registered.OriginalCapturedAt.Equal(parent.OriginalCapturedAt) {
		t.Fatalf("copy renewed source lineage: %+v", registered)
	}
	if err = lifecycle.Retire(ctx, parent.ID, ownerA); !errors.Is(err, ErrPendingDependency) {
		t.Fatalf("parent retirement with restorable child = %v", err)
	}
	if err = lifecycle.Retire(ctx, child.ID, ownerA); !errors.Is(err, ErrNoDisposalWitness) {
		t.Fatalf("child retirement without exact witness = %v", err)
	}
	witness[child.ID] = true
	if err = lifecycle.Retire(ctx, child.ID, ownerA); err != nil {
		t.Fatalf("retire verified child: %v", err)
	}
	deps[parent.ID] = true
	if err = lifecycle.Retire(ctx, parent.ID, ownerA); !errors.Is(err, ErrPendingDependency) {
		t.Fatalf("parent retirement with dependency = %v", err)
	}
	deps[parent.ID] = false
	holds[parent.ID] = true
	if err = lifecycle.Retire(ctx, parent.ID, ownerA); !errors.Is(err, ErrHeld) {
		t.Fatalf("held parent = %v", err)
	}
	holds[parent.ID] = false
	exceptions[[2]uuid.UUID{parent.ID, ownerA}] = true
	if err = lifecycle.Retire(ctx, parent.ID, ownerA); !errors.Is(err, ErrOwnerException) {
		t.Fatalf("owner exception = %v", err)
	}
	witness[parent.ID] = true
	if err = lifecycle.Retire(ctx, parent.ID, ownerB); !errors.Is(err, ErrCoverage) {
		t.Fatalf("different owner retired another owner's copy: %v", err)
	}
	delete(exceptions, [2]uuid.UUID{parent.ID, ownerA})
	if err = lifecycle.Retire(ctx, parent.ID, ownerA); err != nil {
		t.Fatalf("retire verified parent: %v", err)
	}
	if err = lifecycle.Retire(ctx, parent.ID, ownerA); err != nil {
		t.Fatalf("retirement was not idempotent: %v", err)
	}
}

func TestEvidenceLifecycleRejectsInvalidCopyIdentityAndLineage(t *testing.T) {
	origin := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	owner := uuid.New()
	parent := Copy{ID: uuid.New(), OwnerID: owner, OriginalCapturedAt: origin, Deadline: origin.Add(30 * 24 * time.Hour)}
	copies := &memoryCopies{copies: map[uuid.UUID]Copy{}}
	lifecycle := Lifecycle{Copies: copies}

	if _, err := lifecycle.Register(t.Context(), Copy{ID: uuid.New(), OwnerID: owner, OriginalCapturedAt: origin, Deadline: parent.Deadline, Retired: true}); !errors.Is(err, ErrCoverage) {
		t.Fatalf("pre-retired registration error = %v, want coverage refusal", err)
	}
	if _, err := lifecycle.Register(t.Context(), parent); err != nil {
		t.Fatalf("register parent: %v", err)
	}
	renewed := parent
	renewed.Deadline = renewed.Deadline.Add(time.Hour)
	if _, err := lifecycle.Register(t.Context(), renewed); !errors.Is(err, ErrCoverage) {
		t.Fatalf("renewed duplicate registration error = %v, want coverage refusal", err)
	}
	if got := copies.copies[parent.ID]; !got.Deadline.Equal(parent.Deadline) {
		t.Fatalf("renewed duplicate changed existing evidence: %+v", got)
	}

	wrongID := uuid.New()
	copies.copies[wrongID] = Copy{ID: uuid.New(), OwnerID: owner, OriginalCapturedAt: origin, Deadline: parent.Deadline}
	if _, err := lifecycle.Register(t.Context(), Copy{ID: wrongID, OwnerID: owner, OriginalCapturedAt: origin, Deadline: parent.Deadline}); !errors.Is(err, ErrCoverage) {
		t.Fatalf("wrong stored copy identity error = %v, want coverage refusal", err)
	}

	storedParent := copies.copies[parent.ID]
	storedParent.ID = uuid.New()
	copies.copies[parent.ID] = storedParent
	child := Copy{ID: uuid.New(), ParentID: parent.ID, OwnerID: owner, OriginalCapturedAt: origin, Deadline: parent.Deadline}
	if _, err := lifecycle.Register(t.Context(), child); !errors.Is(err, ErrCoverage) {
		t.Fatalf("wrong parent identity error = %v, want coverage refusal", err)
	}
}

func TestEvidenceLifecycleRejectsInconsistentChildAndOwner(t *testing.T) {
	origin := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	owner := uuid.New()
	parent := Copy{ID: uuid.New(), OwnerID: owner, OriginalCapturedAt: origin, Deadline: origin.Add(30 * 24 * time.Hour)}
	inconsistentChild := Copy{ID: uuid.New(), ParentID: uuid.New(), OwnerID: owner, OriginalCapturedAt: origin, Deadline: parent.Deadline, Retired: true}
	copies := &memoryCopies{copies: map[uuid.UUID]Copy{parent.ID: parent}, children: map[uuid.UUID][]Copy{parent.ID: {inconsistentChild}}}
	lifecycle := Lifecycle{Copies: copies, Dependencies: memoryDependencies{}, Holds: memoryHolds{}, Exceptions: memoryExceptions{}, Witness: memoryWitness{parent.ID: true}}

	if err := lifecycle.Retire(t.Context(), parent.ID, owner); !errors.Is(err, ErrCoverage) {
		t.Fatalf("inconsistent child error = %v, want coverage refusal", err)
	}
	wrongOwnerChild := Copy{ID: uuid.New(), ParentID: parent.ID, OwnerID: uuid.New(), OriginalCapturedAt: origin, Deadline: parent.Deadline}
	if _, err := lifecycle.Register(t.Context(), wrongOwnerChild); !errors.Is(err, ErrCoverage) {
		t.Fatalf("different-owner child registration error = %v, want coverage refusal", err)
	}
}
