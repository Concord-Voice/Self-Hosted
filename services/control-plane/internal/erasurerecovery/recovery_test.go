package erasurerecovery

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	"github.com/google/uuid"
)

type fixtureJournal struct{ events []erasurejournal.Event }

func (j *fixtureJournal) Verify(_ context.Context, from int64) ([]erasurejournal.Event, error) {
	var got []erasurejournal.Event
	for _, event := range j.events {
		if event.Revision > from {
			got = append(got, event)
		}
	}
	return got, nil
}

type fixturePositions struct {
	position Position
	found    bool
	failOnce bool
}

func (s *fixturePositions) Load(context.Context, Binding) (Position, bool, error) {
	return s.position, s.found, nil
}

func (s *fixturePositions) Advance(_ context.Context, _ Binding, position Position) error {
	if s.failOnce {
		s.failOnce = false
		return errors.New("crash before checkpoint")
	}
	s.position, s.found = position, true
	return nil
}

type fixtureGate struct {
	quarantines             int
	transfers               int
	released                bool
	proof                   RecoveryProof
	writerFenced            bool
	finalCheckedWhileFenced bool
	beforeTransfer          func()
}

func (g *fixtureGate) Quarantine(_ context.Context, _ Binding) error {
	g.quarantines++
	g.released = false
	return nil
}

func (g *fixtureGate) Transfer(ctx context.Context, proof RecoveryProof, finalCheck func(context.Context) error) error {
	g.transfers++
	if g.beforeTransfer != nil {
		g.beforeTransfer()
	}
	g.writerFenced = true
	defer func() { g.writerFenced = false }()
	g.finalCheckedWhileFenced = g.writerFenced
	if err := finalCheck(ctx); err != nil {
		return err
	}
	if g.proof.RestoreSet != uuid.Nil && g.proof.Binding != proof.Binding {
		return errors.New("proof belongs to a different restore set")
	}
	g.proof, g.released = proof, true
	return nil
}

// syntheticReader is a real stateful consumer fixture: each event ID selects a
// concrete previously committed state transition, and it refuses to revive a
// removed account on an idempotent replay.
type syntheticReader struct {
	actions map[uuid.UUID]string
	applied map[uuid.UUID]bool

	accountLive bool
	oldReader   bool
	objectLink  bool
	hold        bool
	expired     bool
	aborted     int
}

func (c *syntheticReader) Apply(_ context.Context, input ReplayInput) error {
	event := input.Event()
	if event.Revision > input.Cutoff() || input.Binding().StreamGeneration != event.Generation {
		return errors.New("unbound replay input")
	}
	if c.applied[event.ID] {
		return nil
	}
	c.applied[event.ID] = true
	if event.Aborted {
		c.aborted++
		return nil
	}
	switch c.actions[event.ID] {
	case "admission":
		c.accountLive = false
	case "later-restriction":
		c.oldReader = false
	case "hold":
		c.hold = true
	case "unlink-object":
		c.objectLink = false
	case "expiry":
		c.expired = true
	default:
		return errors.New("missing synthetic transition")
	}
	return nil
}

func (c *syntheticReader) Verify(context.Context, Binding) error {
	if c.accountLive || c.oldReader || c.objectLink || !c.hold || !c.expired {
		return errors.New("recovered reader state is wider than the sealed result")
	}
	return nil
}

func recoveryBinding() Binding {
	return Binding{Deployment: uuid.New(), StreamGeneration: uuid.New(), WriterGeneration: uuid.New(), RestoreSet: uuid.New(), Cutoff: 6}
}

func recoveryEvents(binding Binding) ([]erasurejournal.Event, map[uuid.UUID]string) {
	kinds := []string{"admission", "restriction", "hold", "reference", "expiry", "content"}
	actions := []string{"admission", "later-restriction", "hold", "unlink-object", "expiry", "ignored-abort"}
	events := make([]erasurejournal.Event, 0, len(kinds))
	mapped := make(map[uuid.UUID]string, len(kinds))
	op := uuid.New()
	for i, kind := range kinds {
		event := erasurejournal.Event{Deployment: binding.Deployment, Generation: binding.StreamGeneration,
			Revision: int64(i + 1), ID: uuid.New(), OperationID: op, Kind: kind, Previous: int64(i), Action: "keep_eligible"}
		if i == len(kinds)-1 {
			event.Aborted = true
		}
		events = append(events, event)
		mapped[event.ID] = actions[i]
	}
	return events, mapped
}

func TestVerifyAndReleaseReplaysRestrictedConsumerStateWithoutRevival(t *testing.T) {
	binding := recoveryBinding()
	events, actions := recoveryEvents(binding)
	positions := &fixturePositions{failOnce: true}
	gate := &fixtureGate{}
	consumer := &syntheticReader{actions: actions, applied: make(map[uuid.UUID]bool), accountLive: true, oldReader: true, objectLink: true}
	verifier := Verifier{Journal: &fixtureJournal{events: events}, Positions: positions, Gate: gate, Consumers: []Consumer{consumer}}

	if err := verifier.VerifyAndRelease(context.Background(), binding); err == nil {
		t.Fatal("first replay unexpectedly released after its checkpoint crash")
	}
	if gate.released {
		t.Fatal("checkpoint failure opened the quarantined target")
	}
	if err := verifier.VerifyAndRelease(context.Background(), binding); err != nil {
		t.Fatalf("retry did not finish the sealed replay: %v", err)
	}
	if !gate.released || gate.quarantines != 2 {
		t.Fatalf("quarantine/release not idempotent: %+v", gate)
	}
	if positions.position.Revision != binding.Cutoff || positions.position.EventID != events[len(events)-1].ID {
		t.Fatalf("wrong durable position: %+v", positions.position)
	}
	if consumer.accountLive || consumer.oldReader || consumer.objectLink || !consumer.hold || !consumer.expired || consumer.aborted != 0 {
		t.Fatalf("restricted reader state was not preserved: %+v", consumer)
	}
	if err := verifier.VerifyAndRelease(context.Background(), binding); err != nil {
		t.Fatalf("idempotent start verifier failed: %v", err)
	}
	if consumer.aborted != 0 || consumer.accountLive {
		t.Fatalf("repeat replay revived or reapplied state: %+v", consumer)
	}
}

func TestVerifyAndReleaseRejectsRollbackProofAndCoverageGap(t *testing.T) {
	binding := recoveryBinding()
	events, actions := recoveryEvents(binding)
	positions := &fixturePositions{}
	gate := &fixtureGate{}
	consumer := &syntheticReader{actions: actions, applied: make(map[uuid.UUID]bool), accountLive: true, oldReader: true, objectLink: true}
	verifier := Verifier{Journal: &fixtureJournal{events: events}, Positions: positions, Gate: gate, Consumers: []Consumer{consumer}}
	if err := verifier.VerifyAndRelease(context.Background(), binding); err != nil {
		t.Fatalf("initial recovery failed: %v", err)
	}

	rollback := binding
	rollback.RestoreSet, rollback.WriterGeneration = uuid.New(), uuid.New()
	if err := verifier.VerifyAndRelease(context.Background(), rollback); err == nil {
		t.Fatal("rollback target reused a proof for another restore set")
	}
	if gate.released {
		t.Fatal("rollback mismatch opened the target")
	}

	gap := binding
	gap.Cutoff++
	if err := verifier.VerifyAndRelease(context.Background(), gap); !errors.Is(err, ErrCoverage) {
		t.Fatalf("missing sealed tail error = %v, want coverage refusal", err)
	}
	if gate.released {
		t.Fatal("coverage gap opened the target")
	}
}

func TestVerifyAndReleaseRejectsChangedStreamBeforeWriterTransfer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]erasurejournal.Event) []erasurejournal.Event
	}{
		{
			name: "late sealed tip",
			mutate: func(events []erasurejournal.Event) []erasurejournal.Event {
				last := events[len(events)-1]
				last.Revision++
				last.ID = uuid.New()
				last.Previous = last.Revision - 1
				last.Aborted = false
				return append(events, last)
			},
		},
		{
			name: "conflicting prior event",
			mutate: func(events []erasurejournal.Event) []erasurejournal.Event {
				events[1].ID = uuid.New()
				return events
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := recoveryBinding()
			events, actions := recoveryEvents(binding)
			journal := &fixtureJournal{events: events}
			gate := &fixtureGate{beforeTransfer: func() { journal.events = tc.mutate(journal.events) }}
			consumer := &syntheticReader{actions: actions, applied: make(map[uuid.UUID]bool), accountLive: true, oldReader: true, objectLink: true}
			verifier := Verifier{Journal: journal, Positions: &fixturePositions{}, Gate: gate, Consumers: []Consumer{consumer}}

			err := verifier.VerifyAndRelease(t.Context(), binding)
			if !errors.Is(err, ErrCoverage) {
				t.Fatalf("changed journal error = %v, want coverage refusal", err)
			}
			if gate.released || gate.transfers != 1 || !gate.finalCheckedWhileFenced || gate.writerFenced {
				t.Fatalf("changed journal opened or escaped its transfer fence: %+v", gate)
			}
		})
	}
}

type attempt struct {
	token      int64
	transition string
}

func disposalEvents(binding Binding, transitions []attempt) []erasurejournal.Event {
	operationID, obligationID := uuid.New(), uuid.New()
	events := make([]erasurejournal.Event, 1, 1+len(transitions))
	events[0] = erasurejournal.Event{
		Deployment: binding.Deployment, Generation: binding.StreamGeneration,
		Revision: 1, ID: uuid.New(), OperationID: operationID,
		Kind: "admission", Action: "keep_eligible",
	}
	for _, transition := range transitions {
		prior := events[len(events)-1]
		events = append(events, erasurejournal.Event{
			Deployment: binding.Deployment, Generation: binding.StreamGeneration,
			Revision: prior.Revision + 1, Previous: prior.Revision,
			ID: uuid.New(), OperationID: operationID, Kind: "disposal", Action: "keep_eligible",
			ObligationID: obligationID, LeaseToken: transition.token, Transition: transition.transition,
		})
	}
	return events
}

func TestValidateEventsRejectsInconsistentDisposalTransitions(t *testing.T) {
	for _, tc := range []struct {
		name        string
		transitions []attempt
		wantErr     bool
	}{
		{"retry then new lease", []attempt{{1, "deleting"}, {1, "retry"}, {2, "deleting"}, {2, "absent"}}, false},
		{"lost provider reply", []attempt{{1, "deleting"}, {2, "deleting"}, {2, "absent"}}, false},
		{"retry without deleting", []attempt{{1, "retry"}}, true},
		{"repeat attempt", []attempt{{1, "deleting"}, {1, "deleting"}}, true},
		{"stale retry", []attempt{{2, "deleting"}, {1, "retry"}}, true},
		{"retry without new attempt", []attempt{{1, "deleting"}, {2, "retry"}}, true},
		{"absence after retry", []attempt{{1, "deleting"}, {1, "retry"}, {1, "absent"}}, true},
		{"absence with another lease", []attempt{{1, "deleting"}, {2, "absent"}}, true},
		{"transition after absence", []attempt{{1, "deleting"}, {1, "absent"}, {2, "deleting"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := recoveryBinding()
			binding.Cutoff = int64(len(tc.transitions) + 1)
			err := validateEvents(disposalEvents(binding, tc.transitions), binding)
			if tc.wantErr && !errors.Is(err, ErrCoverage) {
				t.Fatalf("disposal transition error = %v, want coverage refusal", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("valid disposal transition error = %v", err)
			}
		})
	}
}

func TestVerifyAndReleaseRefusesDisposalWithoutQualifiedConsumer(t *testing.T) {
	binding := recoveryBinding()
	binding.Cutoff = 2
	events := disposalEvents(binding, []attempt{{token: 1, transition: "deleting"}})
	consumer := &syntheticReader{actions: map[uuid.UUID]string{events[0].ID: "admission"}, applied: make(map[uuid.UUID]bool)}
	gate := &fixtureGate{}
	verifier := Verifier{Journal: &fixtureJournal{events: events}, Positions: &fixturePositions{}, Gate: gate, Consumers: []Consumer{consumer}}

	if err := verifier.VerifyAndRelease(t.Context(), binding); !errors.Is(err, ErrCoverage) {
		t.Fatalf("unqualified disposal consumer error = %v, want coverage refusal", err)
	}
	if gate.released {
		t.Fatal("unqualified disposal consumer opened the target")
	}
	consumer.hold, consumer.expired = true, true
	verifier.Positions = &fixturePositions{position: Position{Revision: 2, EventID: events[1].ID}, found: true}
	if err := verifier.VerifyAndRelease(t.Context(), binding); !errors.Is(err, ErrCoverage) || gate.released {
		t.Fatalf("resuming with an unqualified disposal consumer must stay closed, got %v", err)
	}
}

func TestVerifyAndReleaseRejectsUnsupportedEvent(t *testing.T) {
	binding := recoveryBinding()
	binding.Cutoff = 1
	event := erasurejournal.Event{Deployment: binding.Deployment, Generation: binding.StreamGeneration, Revision: 1,
		ID: uuid.New(), OperationID: uuid.New(), Kind: "unknown-schema"}
	gate := &fixtureGate{}
	verifier := Verifier{Journal: &fixtureJournal{events: []erasurejournal.Event{event}}, Positions: &fixturePositions{}, Gate: gate,
		Consumers: []Consumer{&syntheticReader{actions: map[uuid.UUID]string{}, applied: map[uuid.UUID]bool{}}}}
	if err := verifier.VerifyAndRelease(context.Background(), binding); !errors.Is(err, ErrUnsupportedEvent) {
		t.Fatalf("unsupported event error = %v", err)
	}
	if gate.released {
		t.Fatal("unsupported schema opened the target")
	}
}

func ExampleReplayInput() {
	fmt.Println("replay input is constructed only by the verifier")
	// Output: replay input is constructed only by the verifier
}

func TestVerifyAndReleaseQuarantinesBeforeRejectingInvalidBinding(t *testing.T) {
	gate := &fixtureGate{}
	verifier := Verifier{Gate: gate}
	if err := verifier.VerifyAndRelease(context.Background(), Binding{}); !errors.Is(err, ErrCoverage) {
		t.Fatalf("invalid binding error = %v", err)
	}
	if gate.quarantines != 1 || gate.released {
		t.Fatalf("invalid recovery bypassed quarantine: %+v", gate)
	}
}

func TestVerifierRejectsChangedChoiceGenerationAndCheckpoint(t *testing.T) {
	for _, failure := range []string{"choice", "revision", "duplicate", "writer", "checkpoint"} {
		t.Run(failure, func(t *testing.T) {
			b := recoveryBinding()
			events, actions := recoveryEvents(b)
			gate := &fixtureGate{}
			pos := &fixturePositions{}
			switch failure {
			case "choice":
				events[2].Action = "purge_authored"
			case "revision":
				events[3].Previous = 1
			case "duplicate":
				events[3].ID = events[1].ID
			case "writer":
				b.WriterGeneration = b.StreamGeneration
			case "checkpoint":
				pos.found = true
				pos.position = Position{Revision: 2, EventID: uuid.New()}
			}
			c := &syntheticReader{actions: actions, applied: make(map[uuid.UUID]bool)}
			v := Verifier{Journal: &fixtureJournal{events: events}, Positions: pos, Gate: gate, Consumers: []Consumer{c}}
			if err := v.VerifyAndRelease(t.Context(), b); !errors.Is(err, ErrCoverage) || gate.released || len(c.applied) != 0 {
				t.Fatalf("expected quarantine before effects, got %v", err)
			}
		})
	}
}

type inventoryReader struct {
	*syntheticReader
	obligation     uuid.UUID
	lastTransition string
}

func (r *inventoryReader) ApplyDisposal(_ context.Context, input ReplayInput) error {
	e := input.Event()
	if e.ObligationID != r.obligation || e.LeaseToken != 3 || e.Aborted {
		return ErrCoverage
	}
	r.lastTransition = e.Transition
	return nil
}

func (r *inventoryReader) Verify(ctx context.Context, b Binding) error {
	if r.lastTransition != "absent" {
		return ErrCoverage
	}
	return r.syntheticReader.Verify(ctx, b)
}

func TestVerifiedDisposalReplaysOnlyCommittedTransitions(t *testing.T) {
	binding := recoveryBinding()
	binding.Cutoff = 4
	events := disposalEvents(binding, []attempt{{3, "deleting"}, {3, "retry"}, {3, "absent"}})
	// An independently fenced abort advances the stream and leaves the
	// previous committed operation revision and provider attempt unchanged.
	events[2].Aborted = true
	events[3].Previous = 2
	reader := &inventoryReader{syntheticReader: &syntheticReader{
		actions: map[uuid.UUID]string{events[0].ID: "admission"}, applied: make(map[uuid.UUID]bool),
		accountLive: true, hold: true, expired: true,
	}, obligation: events[1].ObligationID}
	gate := &fixtureGate{}
	v := Verifier{Journal: &fixtureJournal{events: events}, Positions: &fixturePositions{}, Gate: gate, Consumers: []Consumer{reader}}
	if err := v.VerifyAndRelease(t.Context(), binding); err != nil || !gate.released || !gate.finalCheckedWhileFenced {
		t.Fatalf("release after reconciled disposal failed: %v", err)
	}
}
