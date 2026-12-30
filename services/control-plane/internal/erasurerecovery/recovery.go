// Package erasurerecovery verifies a sealed erasure journal before a restored
// deployment can be opened. It deliberately owns no startup or storage wiring.
package erasurerecovery

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	"github.com/google/uuid"
)

var (
	// ErrCoverage means the restore cannot be shown to cover the requested
	// deployment, stream generation, or sealed cutoff.
	ErrCoverage = errors.New("erasure recovery coverage is incomplete")
	// ErrQuarantined means verification did not complete. Callers must leave
	// the target closed and must not trigger an external effect.
	ErrQuarantined = errors.New("erasure recovery remains quarantined")
	// ErrUnsupportedEvent means a stream entry has no qualified replay
	// consumer. It is intentionally not treated as a no-op.
	ErrUnsupportedEvent = errors.New("erasure recovery event is unsupported")
)

// Journal is the narrow recovery-facing contract. Its implementation must
// independently validate the stream tip and commit witness before returning
// any events; a database-local event list is not a Journal.
type Journal interface {
	Verify(context.Context, int64) ([]erasurejournal.Event, error)
}

// Binding identifies one closed restore rehearsal. WriterGeneration is the
// fresh generation which may open after verification; it is deliberately
// distinct from StreamGeneration, which identifies the recovered journal.
type Binding struct {
	Deployment       uuid.UUID
	StreamGeneration uuid.UUID
	WriterGeneration uuid.UUID
	RestoreSet       uuid.UUID
	Cutoff           int64
}

func (b Binding) valid() bool {
	return b.Deployment != uuid.Nil &&
		b.StreamGeneration != uuid.Nil &&
		b.WriterGeneration != uuid.Nil &&
		b.StreamGeneration != b.WriterGeneration &&
		b.RestoreSet != uuid.Nil &&
		b.Cutoff >= 0
}

// Position is durable only after every qualified consumer has applied Event.
// The event ID prevents a checkpoint from being reused for another event at a
// sequence position.
type Position struct {
	Revision int64
	EventID  uuid.UUID
}

func (p Position) validFor(cutoff int64) bool {
	if p.Revision < 0 || p.Revision > cutoff {
		return false
	}
	return (p.Revision == 0) == (p.EventID == uuid.Nil)
}

// PositionStore must survive the restored application database. Its Advance
// operation is allowed to be retried with the same position but must reject a
// conflicting event at the same revision.
type PositionStore interface {
	Load(context.Context, Binding) (Position, bool, error)
	Advance(context.Context, Binding, Position) error
}

// RecoveryProof is the record a durable startup gate must bind to the exact
// recovered set before it permits listeners, workers, or external effects.
type RecoveryProof struct {
	Binding
	Position Position
}

// StartupGate persists quarantine independently of the incoming restore set.
// Transfer must retain the exclusive old-writer fence while it runs finalCheck,
// and transfer to proof.WriterGeneration only when finalCheck succeeds. Both
// operations must be idempotent for an identical proof and reject a proof bound
// to another restore set or writer generation.
type StartupGate interface {
	Quarantine(context.Context, Binding) error
	Transfer(context.Context, RecoveryProof, func(context.Context) error) error
}

// ReplayInput exposes only the verified stream entry and its sealed boundary.
// The unexported method prevents callers outside this package from inventing
// an input that a qualified consumer might mistake for verified recovery data.
type ReplayInput interface {
	Event() erasurejournal.Event
	Binding() Binding
	Cutoff() int64
	replayInput()
}

type replayInput struct {
	event   erasurejournal.Event
	binding Binding
}

func (i replayInput) Event() erasurejournal.Event { return i.event }
func (i replayInput) Binding() Binding            { return i.binding }
func (i replayInput) Cutoff() int64               { return i.binding.Cutoff }

// replayInput is empty on purpose: it only seals the ReplayInput interface.
func (i replayInput) replayInput() {
	// Nothing to do. The method exists for its unexported name.
}

// Consumer applies one verified event and proves its resulting restrictions
// before the target may be opened. Consumers must be idempotent by Event().ID
// because a crash can occur after Apply and before PositionStore.Advance.
type Consumer interface {
	Apply(context.Context, ReplayInput) error
	Verify(context.Context, Binding) error
}

// Verifier performs the recovery-only sequence. It does not wire production
// startup: production adapters must supply independent implementations of the
// three injected interfaces before this can be used to release a target.
type Verifier struct {
	Journal   Journal
	Positions PositionStore
	Gate      StartupGate
	Consumers []Consumer
}

// VerifyAndRelease first persists quarantine, then verifies and replays the
// exact sealed stream. Any failure leaves quarantine in place. Repeating a
// successful call is safe: consumers receive their own event IDs and the
// durable position prevents already checkpointed entries from being replayed.
func (v Verifier) VerifyAndRelease(ctx context.Context, binding Binding) error {
	if v.Gate == nil {
		return ErrCoverage
	}
	if err := v.Gate.Quarantine(ctx, binding); err != nil {
		return fmt.Errorf("persist recovery quarantine: %w", err)
	}
	if !binding.valid() || v.Journal == nil || v.Positions == nil || len(v.Consumers) == 0 ||
		slices.Contains(v.Consumers, nil) {
		return ErrCoverage
	}

	position, err := v.loadPosition(ctx, binding)
	if err != nil {
		return err
	}
	events, err := v.sealedEvents(ctx, binding)
	if err != nil {
		return err
	}
	if !v.supportsDisposals(events) {
		return ErrCoverage
	}
	if position.Revision > 0 && events[position.Revision-1].ID != position.EventID {
		return ErrCoverage
	}
	if position, err = v.replay(ctx, binding, position, events); err != nil {
		return err
	}

	for _, consumer := range v.Consumers {
		if err = consumer.Verify(ctx, binding); err != nil {
			return fmt.Errorf("verify recovered restrictions: %w", err)
		}
	}
	proof := RecoveryProof{Binding: binding, Position: position}
	if err = v.Gate.Transfer(ctx, proof, func(ctx context.Context) error {
		return v.confirmUnchanged(ctx, binding, events)
	}); err != nil {
		return fmt.Errorf("transfer verified recovery target: %w", err)
	}
	return nil
}

func (v Verifier) loadPosition(ctx context.Context, binding Binding) (Position, error) {
	position, found, err := v.Positions.Load(ctx, binding)
	if err != nil {
		return Position{}, fmt.Errorf("load recovery position: %w", err)
	}
	if !found {
		return Position{}, nil
	}
	if !position.validFor(binding.Cutoff) {
		return Position{}, ErrCoverage
	}
	return position, nil
}

// sealedEvents re-establishes the entire sealed prefix in this prototype. A
// checkpoint cannot attest to the integrity of the stream it was created from.
func (v Verifier) sealedEvents(ctx context.Context, binding Binding) ([]erasurejournal.Event, error) {
	events, err := v.Journal.Verify(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("verify independent journal: %w", err)
	}
	if err = validateEvents(events, binding); err != nil {
		return nil, err
	}
	return events, nil
}

// supportsDisposals checks the entire prefix even if a previous consumer
// already advanced the checkpoint. A restart can load an older binary.
func (v Verifier) supportsDisposals(events []erasurejournal.Event) bool {
	if !slices.ContainsFunc(events, func(e erasurejournal.Event) bool { return e.Kind == "disposal" && !e.Aborted }) {
		return true
	}
	return !slices.ContainsFunc(v.Consumers, func(c Consumer) bool {
		_, ok := c.(DisposalConsumer)
		return !ok
	})
}

// replay applies every event after position and checkpoints each one.
func (v Verifier) replay(ctx context.Context, binding Binding, position Position, events []erasurejournal.Event) (Position, error) {
	for _, event := range events[position.Revision:] {
		if !event.Aborted {
			if err := v.applyEvent(ctx, replayInput{event: event, binding: binding}); err != nil {
				return position, err
			}
		}
		position = Position{Revision: event.Revision, EventID: event.ID}
		if err := v.Positions.Advance(ctx, binding, position); err != nil {
			return position, fmt.Errorf("advance recovery position: %w", err)
		}
	}
	return position, nil
}

func (v Verifier) applyEvent(ctx context.Context, input replayInput) error {
	for _, consumer := range v.Consumers {
		if input.event.Kind != "disposal" {
			if err := consumer.Apply(ctx, input); err != nil {
				return fmt.Errorf("apply recovery event %d: %w", input.event.Revision, err)
			}
			continue
		}
		disposalConsumer, ok := consumer.(DisposalConsumer)
		if !ok {
			return ErrCoverage
		}
		if err := disposalConsumer.ApplyDisposal(ctx, input); err != nil {
			return fmt.Errorf("apply recovery disposal %d: %w", input.event.Revision, err)
		}
	}
	return nil
}

// confirmUnchanged proves that the sealed stream is still the replayed one.
func (v Verifier) confirmUnchanged(ctx context.Context, binding Binding, events []erasurejournal.Event) error {
	finalEvents, err := v.sealedEvents(ctx, binding)
	if err != nil {
		return err
	}
	if !slices.Equal(events, finalEvents) {
		return ErrCoverage
	}
	return nil
}

// DisposalConsumer must explicitly check the generation-specific evidence for
// every disposal transition before it applies that transition during recovery.
type DisposalConsumer interface {
	Consumer
	ApplyDisposal(context.Context, ReplayInput) error
}

func validateEvents(events []erasurejournal.Event, binding Binding) error {
	seen := make(map[uuid.UUID]bool)
	last := make(map[uuid.UUID]erasurejournal.Event)
	disposals := make(map[uuid.UUID]erasurejournal.Event)
	want := int64(1)
	for _, event := range events {
		if !boundTo(event, binding) || event.Revision != want {
			return ErrCoverage
		}
		if !supportedKind(event.Kind) {
			return ErrUnsupportedEvent
		}
		if !validateDisposalFields(event, disposals) {
			return ErrCoverage
		}
		if seen[event.ID] || !follows(event, last[event.OperationID]) {
			return ErrCoverage
		}
		seen[event.ID] = true
		if !event.Aborted {
			last[event.OperationID] = event
		}
		want++
	}
	if want-1 != binding.Cutoff {
		return ErrCoverage
	}
	return nil
}

func boundTo(event erasurejournal.Event, binding Binding) bool {
	return event.Deployment == binding.Deployment && event.Generation == binding.StreamGeneration &&
		event.Revision <= binding.Cutoff && event.ID != uuid.Nil && event.OperationID != uuid.Nil
}

// follows checks an event against the last committed event of its operation.
// Only an admission starts an operation, and its action never changes.
func follows(event, prior erasurejournal.Event) bool {
	if event.Action != "keep_eligible" && event.Action != "purge_authored" {
		return false
	}
	return event.Previous == prior.Revision &&
		(event.Kind == "admission") == (prior.Revision == 0) &&
		(prior.Revision == 0 || prior.Action == event.Action)
}

// validateDisposalFields allows the disposal fields on disposal events only.
func validateDisposalFields(event erasurejournal.Event, disposals map[uuid.UUID]erasurejournal.Event) bool {
	if event.Kind == "disposal" {
		return validateDisposal(event, disposals)
	}
	return event.ObligationID == uuid.Nil && event.LeaseToken == 0 && event.Transition == ""
}

func validateDisposal(event erasurejournal.Event, disposals map[uuid.UUID]erasurejournal.Event) bool {
	if event.ObligationID == uuid.Nil || event.LeaseToken <= 0 {
		return false
	}
	switch event.Transition {
	case "deleting", "retry", "absent":
	default:
		return false
	}
	// A fenced abort consumes only the stream position. It cannot change
	// the last committed attempt or authorize a provider operation.
	if event.Aborted {
		return true
	}
	prior, found := disposals[event.ObligationID]
	if found && (prior.OperationID != event.OperationID || prior.Transition == "absent") {
		return false
	}
	if event.Transition == "deleting" {
		if event.LeaseToken <= prior.LeaseToken {
			return false
		}
	} else if prior.Transition != "deleting" || event.LeaseToken != prior.LeaseToken {
		return false
	}
	disposals[event.ObligationID] = event
	return true
}

func supportedKind(kind string) bool {
	switch kind {
	case "admission", "context", "content", "finalize", "disposal", "restriction", "hold", "expiry", "reference":
		return true
	default:
		return false
	}
}
