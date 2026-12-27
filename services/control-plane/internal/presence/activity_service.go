package presence

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const activityCleanupTimeout = 2 * time.Second

// ActivityMutation applies one watermark-guarded authoritative lifecycle
// mutation. The bool reports whether the event changed current state.
type ActivityMutation func(context.Context) (bool, error)

// SenderCoordinator serializes Rich Presence work for one sender.
type SenderCoordinator interface {
	WithSender(context.Context, uuid.UUID, func() error) error
}

// Delivery applies privacy-critical Rich Presence deltas to local clients.
type Delivery interface {
	DeliverRichPresence(context.Context, DeliveryPlan) error
	DisconnectRichPresenceClients(context.Context, map[uuid.UUID]bool) error
	DisconnectAllRichPresenceClients(context.Context) error
}

// clearThenDisconnectDeliverer preserves a clear on the socket writer before
// the reconnect fallback closes that socket. Delivery implementations without
// this optional capability retain the conservative fallback at each caller.
type clearThenDisconnectDeliverer interface {
	DeliverRichPresenceClearsThenDisconnect(context.Context, []DeliveryPlan, map[uuid.UUID]bool) error
}

// badgeHolderClearer is the hub's record of which connections were given a
// badge. It reaches viewers the database no longer names, and badges whose
// stored row is already gone.
type badgeHolderClearer interface {
	ClearHiddenSenderBadge(uuid.UUID, Category) error
	ClearEndedSenderBadge(uuid.UUID, Category) error
}

// clearBadgeHolders clears a suppressed sender's badge from every local connection
// that still holds it. Call it under the sender gate, after the named clears.
func (s *ActivityService) clearBadgeHolders(senderID uuid.UUID, category Category) error {
	if holders, ok := s.delivery.(badgeHolderClearer); ok {
		return holders.ClearHiddenSenderBadge(senderID, category)
	}
	return nil
}

// clearEndedBadgeHolders is clearBadgeHolders for a visible sender whose activity
// ended or moved.
func (s *ActivityService) clearEndedBadgeHolders(senderID uuid.UUID, category Category) error {
	if holders, ok := s.delivery.(badgeHolderClearer); ok {
		return holders.ClearEndedSenderBadge(senderID, category)
	}
	return nil
}

type activityBuilder interface {
	Build(context.Context, uuid.UUID, Scope) (BuiltActivity, error)
}

type activityStateStore interface {
	CompareAndSetActive(context.Context, uuid.UUID, Category, ActivityState) (bool, error)
	IsActiveGeneration(context.Context, uuid.UUID, Category, uuid.UUID, int64) (bool, error)
	CompareAndDelete(context.Context, uuid.UUID, Category, uuid.UUID, int64) (bool, error)
	Get(context.Context, uuid.UUID, Category) (ActivityState, bool, error)
	Delete(context.Context, uuid.UUID, Category) (bool, error)
}

type activityAuthorizer func(context.Context, PolicyInput) (Decision, error)

type activitySettingsRecipientResolver func(
	context.Context,
	uuid.UUID,
	ActivityPolicySettings,
	ActivityPolicySettings,
) (activitySettingsRecipients, error)

// activitySettingsRecipients keeps each activity category's prior audience
// separate. A clear frame is category-specific; only reconnect recovery may
// use the union.
type activitySettingsRecipients map[Category]map[uuid.UUID]bool

func (recipients activitySettingsRecipients) without(userID uuid.UUID) activitySettingsRecipients {
	out := make(activitySettingsRecipients, len(recipients))
	for category, audience := range recipients {
		filtered := make(map[uuid.UUID]bool, len(audience))
		for recipient, included := range audience {
			if included && recipient != userID {
				filtered[recipient] = true
			}
		}
		out[category] = filtered
	}
	return out
}

func (recipients activitySettingsRecipients) union() map[uuid.UUID]bool {
	out := make(map[uuid.UUID]bool)
	for _, audience := range recipients {
		mergeAudience(out, audience)
	}
	return out
}

func (recipients activitySettingsRecipients) only(category Category) activitySettingsRecipients {
	return activitySettingsRecipients{category: recipients[category]}
}

// ActivityService bridges authoritative media lifecycle state to Redis and
// privacy-critical local delivery.
type ActivityService struct {
	coordinator              SenderCoordinator
	builder                  activityBuilder
	store                    activityStateStore
	authorize                activityAuthorizer
	delivery                 Delivery
	senderPresence           SenderPresenceResolver
	settingsRecipients       activitySettingsRecipientResolver
	hiddenSettingsRecipients activitySettingsRecipientResolver
	// absentRecipients names the connected clients that could hold a sender's
	// activity when no stored generation can name its audience. nil keeps the
	// replica-wide disconnect (unit fixtures).
	absentRecipients absentActivityRecipientResolver
	// absentClears limits that clear to once per voice session. nil clears on
	// every suppressed heartbeat.
	absentClears absentClearMarker
	// absentMarkerFailure reports, by a fixed failure class, a marker read or
	// write that failed after the clear itself was settled. Such a failure
	// costs one extra clear, never a skipped one, so it is reported rather than
	// returned: every caller turns a returned error into a replica-wide
	// disconnect. This package does not log, so the server wires it.
	absentMarkerFailure func(failureClass string)
}

type absentClearMarker interface {
	AbsentClearDelivered(context.Context, uuid.UUID, Category, uuid.UUID) (bool, error)
	MarkAbsentClearDelivered(context.Context, uuid.UUID, Category, uuid.UUID) error
	ForgetAbsentClear(context.Context, uuid.UUID, Category) error
}

type absentActivityRecipientResolver func(
	ctx context.Context, senderID uuid.UUID, input PolicyInput,
) (map[uuid.UUID]bool, error)

// NewActivityService creates the authoritative Rich Presence lifecycle bridge.
func NewActivityService(
	coordinator SenderCoordinator,
	builder *ActivityBuilder,
	store *ActivityStore,
	db DBTX,
	visibility ChannelVisibilityResolver,
	delivery Delivery,
	senderPresence SenderPresenceResolver,
) *ActivityService {
	// Required, not optional: a nil resolver fails closed in
	// AuthorizeAndMinimize, so forgetting to wire it would silently suppress ALL
	// Rich Presence rather than erroring. Making the parameter positional turns
	// that omission into a compile error (#2444).
	presenceGate := senderPresence
	service := newActivityService(
		coordinator,
		builder,
		store,
		func(ctx context.Context, input PolicyInput) (Decision, error) {
			return AuthorizeAndMinimize(ctx, db, visibility, presenceGate, input)
		},
		delivery,
	)
	service.senderPresence = senderPresence
	dependencies := activitySettingsRecipientDependencies{
		db: db, visibility: visibility, builder: builder, store: store,
	}
	service.settingsRecipients = func(
		ctx context.Context,
		userID uuid.UUID,
		before, after ActivityPolicySettings,
	) (activitySettingsRecipients, error) {
		return computeConnectedActivitySettingsRecipients(
			ctx, dependencies, delivery, userID, before, after, false,
		)
	}
	// Hidden-sender cleanup can encounter an absent sibling category while the
	// other category has a stored, published generation. Absence is authoritative
	// for that sibling only. A badge overtaken in its own channel or call is still
	// named; unreadable or otherwise stale stored evidence fails closed.
	service.hiddenSettingsRecipients = func(
		ctx context.Context,
		userID uuid.UUID,
		before, after ActivityPolicySettings,
	) (activitySettingsRecipients, error) {
		return computeConnectedActivitySettingsRecipients(
			ctx, dependencies, delivery, userID, before, after, true,
		)
	}
	service.absentRecipients = func(
		ctx context.Context, userID uuid.UUID, input PolicyInput,
	) (map[uuid.UUID]bool, error) {
		return absentActivityRecipients(ctx, dependencies, delivery, userID, input)
	}
	service.absentClears = store
	return service
}

func newActivityService(
	coordinator SenderCoordinator,
	builder activityBuilder,
	store activityStateStore,
	authorize activityAuthorizer,
	delivery Delivery,
) *ActivityService {
	return &ActivityService{
		coordinator: coordinator,
		builder:     builder,
		store:       store,
		authorize:   authorize,
		delivery:    delivery,
	}
}

// RefreshServerVoice applies an optional guarded mutation, then publishes the
// sender's freshly rebuilt Server Voice state.
func (s *ActivityService) RefreshServerVoice(
	ctx context.Context,
	senderID uuid.UUID,
	scope Scope,
	mutation ActivityMutation,
) error {
	return s.refresh(ctx, senderID, scope, nil, nil, mutation, CategoryServerVoice)
}

// MoveServerVoice atomically applies a server-channel move, then clears viewers
// authorized only for the old channel and updates the freshly authorized new
// audience.
func (s *ActivityService) MoveServerVoice(
	ctx context.Context,
	senderID uuid.UUID,
	oldScope, newScope Scope,
	mutation ActivityMutation,
) error {
	if oldScope.Category != CategoryServerVoice ||
		newScope.Category != CategoryServerVoice {
		return ErrInvalidActivityScope
	}
	return s.refresh(
		ctx, senderID, newScope, &oldScope, nil, mutation, CategoryServerVoice,
	)
}

// ClearServerVoice authorizes the old state before an optional guarded
// mutation, then clears only the matching Server Voice generation.
func (s *ActivityService) ClearServerVoice(
	ctx context.Context,
	senderID uuid.UUID,
	scope Scope,
	mutation ActivityMutation,
) error {
	return s.clear(ctx, senderID, scope, nil, mutation, CategoryServerVoice, true)
}

// RefreshPrivateCall publishes one participant's freshly rebuilt Private Call
// state. Recheck viewers receive an update when still authorized, otherwise a
// clear.
func (s *ActivityService) RefreshPrivateCall(
	ctx context.Context,
	senderID uuid.UUID,
	scope Scope,
	recheckViewers map[uuid.UUID]bool,
	mutation ActivityMutation,
) error {
	return s.refresh(ctx, senderID, scope, nil, recheckViewers, mutation, CategoryPrivateCall)
}

// ClearPrivateCall authorizes the old state before an optional guarded
// mutation, then clears only the matching Private Call generation.
func (s *ActivityService) ClearPrivateCall(
	ctx context.Context,
	senderID uuid.UUID,
	scope Scope,
	additionalClearRecipients map[uuid.UUID]bool,
	mutation ActivityMutation,
) error {
	return s.clear(
		ctx, senderID, scope, additionalClearRecipients, mutation, CategoryPrivateCall, true,
	)
}

// ClearPrivateCallTerminal preserves the event-local authoritative call
// snapshot so one terminal event can clear every participant after its first
// mutation removes the shared live-call state.
func (s *ActivityService) ClearPrivateCallTerminal(
	ctx context.Context,
	senderID uuid.UUID,
	scope Scope,
	additionalClearRecipients map[uuid.UUID]bool,
	mutation ActivityMutation,
) error {
	return s.clear(
		ctx, senderID, scope, additionalClearRecipients, mutation, CategoryPrivateCall, false,
	)
}

func (s *ActivityService) refresh(
	ctx context.Context,
	senderID uuid.UUID,
	scope Scope,
	previousScope *Scope,
	recheckViewers map[uuid.UUID]bool,
	mutation ActivityMutation,
	category Category,
) error {
	if err := validateActivityServiceCall(ctx, s, senderID, scope, category); err != nil {
		return err
	}
	request := refreshActivityRequest{
		senderID: senderID, scope: scope, previousScope: previousScope,
		recheckViewers: recheckViewers, mutation: mutation, category: category,
	}
	return s.coordinator.WithSender(ctx, senderID, func() error {
		return s.refreshAlreadyGated(ctx, request)
	})
}

type refreshActivityRequest struct {
	senderID       uuid.UUID
	scope          Scope
	previousScope  *Scope
	recheckViewers map[uuid.UUID]bool
	mutation       ActivityMutation
	category       Category
	// recheckBenignNotCurrent is set ONLY by RefreshServerVoiceRecheck (#2445).
	// Under it, an ErrActivityNotCurrent fresh build is a benign per-sender
	// terminal instead of the replica-wide failClosedGeneration/disconnectAll
	// path: an RBAC sweep racing one ordinary voice leave must not disconnect
	// every Rich Presence client on the replica (#2444 class). Precedent: the
	// reason-specific suppressHiddenSenderGeneration carve-out.
	recheckBenignNotCurrent bool
}

type previousActivity struct {
	audience map[uuid.UUID]bool
	built    *BuiltActivity
	err      error
}

func (s *ActivityService) refreshAlreadyGated(
	ctx context.Context,
	request refreshActivityRequest,
) error {
	previous := s.loadPreviousActivity(ctx, request)
	applied, err := s.runRefreshMutation(ctx, request, previous)
	if err != nil || !applied {
		return err
	}
	// A mutation may change the exact private-call participant/lifecycle
	// snapshot consumed by the old-state build. Preserve the event budget but
	// force the fresh sender build below to re-read authoritative state.
	if request.mutation != nil {
		InvalidateActivityBuildCache(ctx)
	}
	if previous.err != nil {
		return s.failPreviousActivity(ctx, request, previous)
	}
	built, decision, err := s.buildFreshActivity(ctx, request)
	if err != nil {
		return err
	}
	if len(decision.Payload) == 0 {
		return s.suppressRefreshedActivity(ctx, request, previous, built, decision)
	}
	return s.persistAndDeliverRefreshedActivity(ctx, request, previous, built, decision)
}

func (s *ActivityService) loadPreviousActivity(
	ctx context.Context,
	request refreshActivityRequest,
) previousActivity {
	if request.previousScope == nil {
		return previousActivity{}
	}
	built, err := s.builder.Build(ctx, request.senderID, *request.previousScope)
	if err != nil {
		return previousActivity{err: fmt.Errorf(
			"build old %s rich-presence activity: %w", request.category, err,
		)}
	}
	previous := previousActivity{built: &built}
	decision, err := s.authorize(ctx, built.Input)
	if err != nil {
		previous.err = fmt.Errorf(
			"authorize old %s rich-presence activity: %w", request.category, err,
		)
		return previous
	}
	previous.audience = includedActivityRecipients(decision.Audience)
	return previous
}

func (s *ActivityService) runRefreshMutation(
	ctx context.Context,
	request refreshActivityRequest,
	previous previousActivity,
) (bool, error) {
	applied, err := runActivityMutation(ctx, request.mutation)
	if err == nil {
		return applied, nil
	}
	primary := fmt.Errorf("mutate %s rich-presence activity: %w", request.category, err)
	if errors.Is(err, ErrActivityUserMissing) {
		return false, userMissingMutationError(primary)
	}
	if previous.built == nil {
		return false, errors.Join(primary, s.disconnectAll(ctx))
	}
	return false, s.failClosedGeneration(
		ctx, request.senderID, request.category,
		previous.built.SourceToken, previous.built.SourceVersion, primary,
	)
}

func (s *ActivityService) failPreviousActivity(
	ctx context.Context,
	request refreshActivityRequest,
	previous previousActivity,
) error {
	failureToken := request.previousScope.LifecycleID
	failureVersion := request.previousScope.EventAt.UnixMicro()
	if previous.built != nil {
		failureToken = previous.built.SourceToken
		failureVersion = previous.built.SourceVersion
	}
	return s.failClosedGeneration(
		ctx, request.senderID, request.category,
		failureToken, failureVersion, previous.err,
	)
}

func (s *ActivityService) buildFreshActivity(
	ctx context.Context,
	request refreshActivityRequest,
) (BuiltActivity, Decision, error) {
	built, err := s.builder.Build(ctx, request.senderID, request.scope)
	if err != nil {
		if request.recheckBenignNotCurrent && errors.Is(err, ErrActivityNotCurrent) {
			// Benign per-sender terminal: the caller disconnects only THAT
			// sender's captured viewers. Deliberately not a silent skip — the
			// sender's own leave path computes the post-mutation audience and
			// would never clear the revoked viewer.
			return BuiltActivity{}, Decision{}, fmt.Errorf(
				"%w: %w", ErrRecheckSenderNotCurrent, err,
			)
		}
		failure := fmt.Errorf("build fresh %s rich-presence activity: %w", request.category, err)
		return BuiltActivity{}, Decision{}, s.failClosedGeneration(
			ctx, request.senderID, request.category,
			request.scope.LifecycleID, request.scope.EventAt.UnixMicro(), failure,
		)
	}
	decision, err := s.authorize(ctx, built.Input)
	if err != nil {
		failure := fmt.Errorf("authorize fresh %s rich-presence activity: %w", request.category, err)
		return BuiltActivity{}, Decision{}, s.failClosedGeneration(
			ctx, request.senderID, request.category,
			built.SourceToken, built.SourceVersion, failure,
		)
	}
	return built, decision, nil
}

func (s *ActivityService) suppressRefreshedActivity(
	ctx context.Context,
	request refreshActivityRequest,
	previous previousActivity,
	built BuiltActivity,
	decision Decision,
) error {
	if previous.built != nil {
		// The move branch stays FIRST because only it holds the prior
		// generation's exact token/version, which is what must be deleted. The
		// suppression reason is threaded in rather than reordered: without it a
		// suppressed move takes the reason-blind global-disconnect terminal, and
		// the heartbeat bridge calls MoveServerVoice on every channel change, so
		// an invisible user hopping channels could disconnect the replica at will
		// (#2444).
		return s.suppressMovedGeneration(
			ctx, request.senderID, request.category,
			*previous.built, previous.audience,
			decision.SuppressedBySenderPresence,
		)
	}
	if decision.SuppressedBySenderPresence {
		err := s.suppressHiddenSenderGeneration(
			ctx, request.senderID, request.category, built,
		)
		if request.category != CategoryPrivateCall || len(request.recheckViewers) == 0 {
			return err
		}
		// A participant removed from the call can no longer be named from the
		// database, so the suppression above may have missed them. They were in
		// the call with this sender, so naming the sender tells them nothing new.
		return errors.Join(err, s.deliverHiddenSenderClears(
			ctx, request.senderID,
			activitySettingsRecipients{CategoryPrivateCall: includedActivityRecipients(request.recheckViewers)},
		))
	}
	// A removed participant signals a leave: its mutation may already have
	// deleted the survivor's published generation and lost the old audience.
	if len(request.recheckViewers) == 0 && isUnpublishedOneMemberPrivateCall(built.Input, request.senderID) {
		return s.suppressUnpublishedOneMemberPrivateCall(
			ctx, request.senderID, built.SourceToken, built.SourceVersion,
		)
	}
	return s.suppressGeneration(
		ctx, request.senderID, request.category, built, request.recheckViewers,
	)
}

// isUnpublishedOneMemberPrivateCall recognizes the initial Private Call state
// where the sender is the only authoritative participant. It has no possible
// Rich Presence recipient; an absent activity generation is therefore a benign
// no-op, unlike an ordinary settings suppression with an unknown prior audience.
func isUnpublishedOneMemberPrivateCall(input PolicyInput, senderID uuid.UUID) bool {
	return input.Category == CategoryPrivateCall &&
		input.SenderID == senderID &&
		input.PrivateCall != nil &&
		len(input.PrivateCall.Context.ParticipantIDs) == 1 &&
		input.PrivateCall.Context.ParticipantIDs[0] == senderID
}

// suppressUnpublishedOneMemberPrivateCall preserves the fail-closed behavior
// for any stored or unreadable generation. Only a confirmed absent state is
// benign: the authoritative one-member call had no audience to receive it.
func (s *ActivityService) suppressUnpublishedOneMemberPrivateCall(
	ctx context.Context,
	senderID, sourceToken uuid.UUID,
	sourceVersion int64,
) error {
	deleteCtx, cancelDelete := boundedActivityCleanupContext(ctx)
	deleted, deleteErr := s.store.CompareAndDelete(
		deleteCtx, senderID, CategoryPrivateCall, sourceToken, sourceVersion,
	)
	cancelDelete()
	if deleteErr != nil {
		return errors.Join(
			wrapActivityError("delete suppressed rich-presence activity", deleteErr),
			s.disconnectAll(ctx),
		)
	}
	if deleted {
		return s.disconnectAll(ctx)
	}
	inspectCtx, cancelInspect := boundedActivityCleanupContext(ctx)
	_, found, inspectErr := s.store.Get(inspectCtx, senderID, CategoryPrivateCall)
	cancelInspect()
	if inspectErr != nil {
		return errors.Join(inspectErr, s.disconnectAll(ctx))
	}
	if found {
		return s.disconnectAll(ctx)
	}
	return nil
}

func (s *ActivityService) persistAndDeliverRefreshedActivity(
	ctx context.Context,
	request refreshActivityRequest,
	previous previousActivity,
	built BuiltActivity,
	decision Decision,
) error {
	audience := includedActivityRecipients(decision.Audience)
	clearRecipients := recheckedActivityClears(
		unionActivityRecipients(previous.audience, request.recheckViewers), audience,
	)
	state := ActivityState{
		SourceToken: built.SourceToken, SourceVersion: built.SourceVersion,
		Minimized: decision.Minimized, Payload: decision.Payload,
		UpdatedAt: request.scope.EventAt.Unix(),
	}
	// Forget the absent-clear marker before publishing: once published, this
	// generation can vanish while viewers hold it, and its next absent state
	// must clear them.
	if s.absentClears != nil {
		if err := s.absentClears.ForgetAbsentClear(ctx, request.senderID, request.category); err != nil {
			failure := fmt.Errorf("forget %s rich-presence absent clear: %w", request.category, err)
			return s.failClosedGeneration(
				ctx, request.senderID, request.category,
				built.SourceToken, built.SourceVersion, failure,
			)
		}
	}
	stored, err := s.store.CompareAndSetActive(ctx, request.senderID, request.category, state)
	if err != nil {
		failure := fmt.Errorf("persist %s rich-presence activity: %w", request.category, err)
		return s.failClosedGeneration(
			ctx, request.senderID, request.category,
			built.SourceToken, built.SourceVersion, failure,
		)
	}
	preparedRecipients := unionActivityRecipients(audience, clearRecipients)
	if !stored {
		return s.disconnectAfterGenerationMiss(
			ctx, request.senderID, request.category, built.SourceVersion, preparedRecipients,
		)
	}
	plan := DeliveryPlan{
		SenderID: request.senderID, Category: request.category,
		ClearRecipients: clearRecipients, UpdateRecipients: audience,
		Minimized: state.Minimized, Payload: state.Payload, UpdatedAt: state.UpdatedAt,
	}
	if err := s.delivery.DeliverRichPresence(ctx, plan); err != nil {
		failure := fmt.Errorf("deliver %s rich-presence activity: %w", request.category, err)
		return s.failClosedDelivery(
			ctx, request.senderID, request.category,
			built.SourceToken, built.SourceVersion, preparedRecipients, failure,
		)
	}
	return nil
}

func (s *ActivityService) clear(
	ctx context.Context,
	senderID uuid.UUID,
	scope Scope,
	additionalClearRecipients map[uuid.UUID]bool,
	mutation ActivityMutation,
	category Category,
	invalidateBuildCache bool,
) error {
	if err := validateActivityServiceCall(ctx, s, senderID, scope, category); err != nil {
		return err
	}
	request := clearActivityRequest{
		senderID: senderID, scope: scope, additionalClearRecipients: additionalClearRecipients,
		mutation: mutation, category: category, invalidateBuildCache: invalidateBuildCache,
	}
	return s.coordinator.WithSender(ctx, senderID, func() error {
		return s.clearAlreadyGated(ctx, request)
	})
}

type clearActivityRequest struct {
	senderID                  uuid.UUID
	scope                     Scope
	additionalClearRecipients map[uuid.UUID]bool
	mutation                  ActivityMutation
	category                  Category
	invalidateBuildCache      bool
}

type preparedOldActivity struct {
	built     BuiltActivity
	decision  Decision
	buildErr  error
	policyErr error
}

func (s *ActivityService) clearAlreadyGated(
	ctx context.Context,
	request clearActivityRequest,
) error {
	prepared := s.prepareOldActivity(ctx, request)
	var hiddenRecipients activitySettingsRecipients
	var hiddenRecipientsErr error
	if prepared.decision.SuppressedBySenderPresence {
		// A terminal voice mutation invalidates the lifecycle proof required by
		// the settings resolver. Capture the previously eligible audience while
		// that proof still exists, then delete and deliver only after the
		// authoritative mutation has committed.
		hiddenRecipients, hiddenRecipientsErr = s.hiddenSenderRecipients(ctx, request.senderID)
	}
	applied, err := s.runClearMutation(ctx, request, prepared)
	if err != nil || !applied {
		return err
	}
	// Clear invalidates the same event-local snapshot before callers fan out
	// subsequent participant refreshes on this context.
	if request.mutation != nil && request.invalidateBuildCache {
		InvalidateActivityBuildCache(ctx)
	}
	if err := s.validatePreparedOldActivity(ctx, request, prepared); err != nil {
		return err
	}
	if len(prepared.decision.Payload) == 0 {
		// Mirror suppressRefreshedActivity: the clear path must key on the
		// suppression REASON, not just an empty payload. By the time an
		// invisible sender leaves voice, the level arm has already removed the
		// stored generation, so the reason-blind path below would find nothing
		// to delete, find no successor, and force-disconnect every
		// Rich-Presence client on the replica -- on an ordinary user action
		// (#2444).
		if prepared.decision.SuppressedBySenderPresence {
			return s.suppressHiddenSenderGenerationWithRecipients(
				ctx, request.senderID, request.category, prepared.built,
				hiddenRecipients, hiddenRecipientsErr, true,
			)
		}
		return s.suppressGeneration(ctx, request.senderID, request.category, prepared.built, nil)
	}
	return s.deleteAndDeliverActivityClear(ctx, request, prepared)
}

func (s *ActivityService) prepareOldActivity(
	ctx context.Context,
	request clearActivityRequest,
) preparedOldActivity {
	prepared := preparedOldActivity{}
	prepared.built, prepared.buildErr = s.builder.Build(ctx, request.senderID, request.scope)
	if prepared.buildErr == nil {
		prepared.decision, prepared.policyErr = s.authorize(ctx, prepared.built.Input)
	}
	return prepared
}

func (s *ActivityService) runClearMutation(
	ctx context.Context,
	request clearActivityRequest,
	prepared preparedOldActivity,
) (bool, error) {
	applied, err := runActivityMutation(ctx, request.mutation)
	if err == nil {
		return applied, nil
	}
	primary := fmt.Errorf("mutate clear %s rich-presence activity: %w", request.category, err)
	if errors.Is(err, ErrActivityUserMissing) {
		return false, userMissingMutationError(primary)
	}
	if prepared.buildErr != nil {
		return false, errors.Join(primary, s.disconnectAll(ctx))
	}
	return false, s.failClosedGeneration(
		ctx, request.senderID, request.category,
		prepared.built.SourceToken, prepared.built.SourceVersion, primary,
	)
}

func (s *ActivityService) validatePreparedOldActivity(
	ctx context.Context,
	request clearActivityRequest,
	prepared preparedOldActivity,
) error {
	if prepared.buildErr != nil {
		failure := fmt.Errorf("build old %s rich-presence activity: %w", request.category, prepared.buildErr)
		return s.failClosedGeneration(
			ctx, request.senderID, request.category,
			request.scope.LifecycleID, request.scope.EventAt.UnixMicro(), failure,
		)
	}
	if prepared.policyErr != nil {
		failure := fmt.Errorf("authorize old %s rich-presence activity: %w", request.category, prepared.policyErr)
		return s.failClosedGeneration(
			ctx, request.senderID, request.category,
			prepared.built.SourceToken, prepared.built.SourceVersion, failure,
		)
	}
	return nil
}

func (s *ActivityService) deleteAndDeliverActivityClear(
	ctx context.Context,
	request clearActivityRequest,
	prepared preparedOldActivity,
) (err error) {
	audience := unionActivityRecipients(
		includedActivityRecipients(prepared.decision.Audience), request.additionalClearRecipients,
	)
	delete(audience, request.senderID)
	deleted, err := s.store.CompareAndDelete(
		ctx, request.senderID, request.category,
		prepared.built.SourceToken, prepared.built.SourceVersion,
	)
	if err != nil {
		failure := fmt.Errorf("delete %s rich-presence activity: %w", request.category, err)
		return s.failClosedGeneration(
			ctx, request.senderID, request.category,
			prepared.built.SourceToken, prepared.built.SourceVersion, failure,
		)
	}
	if !deleted {
		inspectCtx, cancelInspect := boundedActivityCleanupContext(ctx)
		_, found, inspectErr := s.store.Get(inspectCtx, request.senderID, request.category)
		cancelInspect()
		if inspectErr != nil {
			return errors.Join(
				fmt.Errorf("inspect current rich-presence activity: %w", inspectErr), s.disconnectAll(ctx),
			)
		}
		if found {
			return s.disconnectAfterGenerationMiss(
				ctx, request.senderID, request.category,
				prepared.built.SourceVersion,
				audience,
			)
		}
		// Nothing is stored, for example because the sender was briefly
		// invisible. The audience above still names who could show the badge.
	}
	// Someone who lost access while the badge was up is not in the audience.
	defer func() { err = errors.Join(err, s.clearEndedBadgeHolders(request.senderID, request.category)) }()
	if len(audience) == 0 {
		return nil
	}
	plan := DeliveryPlan{
		SenderID: request.senderID, Category: request.category, ClearRecipients: audience,
	}
	if delivery, ok := s.delivery.(clearThenDisconnectDeliverer); ok {
		if err := delivery.DeliverRichPresenceClearsThenDisconnect(ctx, []DeliveryPlan{plan}, audience); err != nil {
			return errors.Join(
				fmt.Errorf("deliver %s rich-presence clear and reconnect: %w", request.category, err),
				s.disconnectKnown(ctx, audience),
			)
		}
		return nil
	}
	if err := s.delivery.DeliverRichPresence(ctx, plan); err != nil {
		return errors.Join(
			fmt.Errorf("deliver %s rich-presence clear: %w", request.category, err),
			s.disconnectKnown(ctx, audience),
		)
	}
	return nil
}

// ClearPrivateCallBadge clears a sender's badge from every local connection that
// holds it. Call it before publishing the call the sender moved to: the people
// left behind in the old call are not in the new call's audience. The caller owns
// the sender gate; without it, use ClearPrivateCallBadgeGated.
func (s *ActivityService) ClearPrivateCallBadge(senderID uuid.UUID) error {
	return s.clearEndedBadgeHolders(senderID, CategoryPrivateCall)
}

// ClearPrivateCallBadgeGated is ClearPrivateCallBadge under the sender gate, so a
// viewer whose snapshot of the old call is being published is cleared after it.
func (s *ActivityService) ClearPrivateCallBadgeGated(ctx context.Context, senderID uuid.UUID) error {
	if s == nil || s.coordinator == nil {
		return errors.New("rich-presence activity service unavailable")
	}
	return s.coordinator.WithSender(ctx, senderID, func() error {
		return s.ClearPrivateCallBadge(senderID)
	})
}

// ClearEndedPrivateCall clears the badges of a finished call's participants from
// this replica's clients. The participant rows are already gone, perhaps because
// another replica removed them, so the event's participant list names them. A
// participant whose stored badge belongs to another call keeps it.
func (s *ActivityService) ClearEndedPrivateCall(
	ctx context.Context,
	conversationID, callID uuid.UUID,
	participantIDs []uuid.UUID,
) error {
	return s.deliverEndedPrivateCall(ctx, conversationID, callID, participantIDs, false)
}

// ReplayEndedPrivateCall only delivers missing local clears after another
// replica completed cleanup. It never deletes a stored activity generation.
func (s *ActivityService) ReplayEndedPrivateCall(
	ctx context.Context, conversationID, callID uuid.UUID, participantIDs []uuid.UUID,
) error {
	return s.deliverEndedPrivateCall(ctx, conversationID, callID, participantIDs, true)
}

func (s *ActivityService) deliverEndedPrivateCall(
	ctx context.Context, conversationID, callID uuid.UUID, participantIDs []uuid.UUID, replay bool,
) error {
	if s == nil || s.coordinator == nil || s.store == nil || s.delivery == nil {
		return errors.New("rich-presence activity service unavailable")
	}
	participants := make(map[uuid.UUID]bool, len(participantIDs))
	for _, participantID := range participantIDs {
		participants[participantID] = true
	}
	var errs []error
	for senderID := range participants {
		errs = append(errs, s.coordinator.WithSender(ctx, senderID, func() error {
			return s.clearEndedPrivateCallSender(ctx, senderID, conversationID, callID, participants, replay)
		}))
	}
	return errors.Join(errs...)
}

// clearEndedPrivateCallSender runs under the sender's gate.
func (s *ActivityService) clearEndedPrivateCallSender(
	ctx context.Context,
	senderID, conversationID, callID uuid.UUID,
	participants map[uuid.UUID]bool,
	replay bool,
) error {
	state, found, err := s.store.Get(ctx, senderID, CategoryPrivateCall)
	if err != nil {
		return err
	}
	if found && (replay || state.SourceToken != callID) {
		return nil
	}
	if found {
		deleted, err := s.store.CompareAndDelete(
			ctx, senderID, CategoryPrivateCall, callID, state.SourceVersion,
		)
		if err != nil || !deleted {
			return errors.Join(err, errors.New("ended private call activity not deleted"))
		}
	}
	return s.clearAbsentGeneration(ctx, senderID, CategoryPrivateCall, BuiltActivity{
		Input: PolicyInput{
			SenderID: senderID, Category: CategoryPrivateCall,
			PrivateCall: &PrivateCallPolicyInput{Context: PrivateCallContext{ConversationID: conversationID}},
		},
		SourceToken: callID,
	}, participants)
}

func validateActivityServiceCall(
	ctx context.Context,
	service *ActivityService,
	senderID uuid.UUID,
	scope Scope,
	category Category,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if scope.Category != category {
		return ErrInvalidActivityScope
	}
	if err := validateActivityScope(senderID, scope); err != nil {
		return err
	}
	if service == nil || service.coordinator == nil || service.builder == nil ||
		service.store == nil || service.authorize == nil || service.delivery == nil {
		return errors.New("rich-presence activity service unavailable")
	}
	return nil
}

func userMissingMutationError(primary error) error {
	return &PolicyError{class: FailureUserMissing, cause: primary}
}

func runActivityMutation(ctx context.Context, mutation ActivityMutation) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if mutation == nil {
		return true, nil
	}
	return mutation(ctx)
}

func (s *ActivityService) suppressGeneration(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	built BuiltActivity,
	recheckViewers map[uuid.UUID]bool,
) error {
	deleteCtx, cancelDelete := boundedActivityCleanupContext(ctx)
	deleted, deleteErr := s.store.CompareAndDelete(
		deleteCtx, senderID, category, built.SourceToken, built.SourceVersion,
	)
	cancelDelete()
	var disconnectErr error
	if deleteErr == nil && !deleted {
		successor, inspectErr := s.hasGenerationSuccessor(
			ctx, senderID, category, built.SourceVersion,
		)
		switch {
		case inspectErr != nil:
			disconnectErr = s.disconnectAll(ctx)
		case !successor:
			disconnectErr = s.clearAbsentGeneration(
				ctx, senderID, category, built, recheckViewers,
			)
		}
		return errors.Join(inspectErr, disconnectErr)
	}
	if deleted && category == CategoryPrivateCall {
		// The call goes on without anyone who may see the sender.
		return s.clearAbsentGeneration(ctx, senderID, category, built, recheckViewers)
	}
	disconnectErr = s.disconnectAll(ctx)
	return errors.Join(
		wrapActivityError("delete suppressed rich-presence activity", deleteErr),
		disconnectErr,
	)
}

// clearAbsentGeneration handles a suppression that finds nothing stored and no
// successor. That is the steady state for a voice sender nobody may see (two
// members who are not friends, under the default friends-only tier): every
// heartbeat lands here. It is also what a published generation looks like after
// its row expired or was evicted, and the desktop never expires a badge itself,
// so the two cannot be told apart and a clear is still owed.
//
// Clear the possible audience once per voice channel or call instead of
// disconnecting the whole replica on every heartbeat. A clear for a client that never held the
// badge is a client-side no-op. Publication forgets the marker, so a generation
// published and then lost is cleared again. An unnameable audience still fails
// closed.
//
// The sender here is always visible: a hidden one is suppressed elsewhere, so a
// stale badge is left alone.
func (s *ActivityService) clearAbsentGeneration(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	built BuiltActivity,
	recheckViewers map[uuid.UUID]bool,
) error {
	if s.absentRecipients == nil {
		return s.disconnectAll(ctx)
	}
	// Captured pre-mutation viewers (an RBAC recheck) are owed a clear that the
	// fresh audience below can no longer name: they lost visibility. The marker
	// cannot vouch for them either, so it never skips this clear.
	owed := includedActivityRecipients(recheckViewers)
	var markerErr error
	if s.absentClears != nil && len(owed) == 0 {
		delivered, err := s.absentClears.AbsentClearDelivered(
			ctx, senderID, category, built.SourceToken,
		)
		if err == nil && delivered {
			return nil
		}
		// An unreadable marker is treated as absent: clear again, and keep the
		// cause so a later failure on the same request still reports it.
		if err != nil {
			markerErr = fmt.Errorf("read %s rich-presence absent clear marker: %w", category, err)
		}
	}
	recipients, err := s.absentRecipients(ctx, senderID, built.Input)
	if err != nil {
		return errors.Join(
			markerErr,
			wrapActivityError("resolve absent rich-presence activity recipients", err),
			s.disconnectAll(ctx),
		)
	}
	recipients = unionActivityRecipients(recipients, owed)
	if err := errors.Join(
		s.deliverHiddenSenderClears(ctx, senderID, activitySettingsRecipients{category: recipients}),
		s.clearEndedBadgeHolders(senderID, category),
	); err != nil {
		return errors.Join(markerErr, err)
	}
	if markerErr != nil {
		s.warnAbsentMarker("read")
	}
	if s.absentClears != nil {
		// The clear is delivered. Record it on a cleanup budget of its own, so a
		// delivery that used up the request's budget does not also lose the
		// marker and repeat the clear on every heartbeat.
		markCtx, cancelMark := boundedActivityCleanupContext(ctx)
		err := s.absentClears.MarkAbsentClearDelivered(
			markCtx, senderID, category, built.SourceToken,
		)
		cancelMark()
		if err != nil {
			s.warnAbsentMarker("write")
		}
	}
	return nil
}

// SetAbsentMarkerFailureReporter wires the report for an absent-clear marker
// failure. The class is one of absent_marker_read or absent_marker_write and
// carries no identifier.
func (s *ActivityService) SetAbsentMarkerFailureReporter(report func(failureClass string)) {
	s.absentMarkerFailure = report
}

func (s *ActivityService) warnAbsentMarker(operation string) {
	if s.absentMarkerFailure != nil {
		s.absentMarkerFailure("absent_marker_" + operation)
	}
}

// suppressHiddenSenderGeneration removes an active generation for a sender whose
// base presence forbids emission. It differs from suppressGeneration in exactly
// one classification: a delete that finds nothing stored is a BENIGN terminal
// here, not a conservative global disconnect.
//
// Why that is safe: this path runs on every heartbeat for as long as the sender
// stays invisible, so treating "nothing to delete" as an anomaly would force a
// full-replica disconnect every heartbeat, indefinitely (#2444). And it cannot
// leave a stale badge, because the edge arm already cleared any audience that
// existed at the transition, or failed loudly and disconnected. This function's
// job is preventing RE-publication, not cleanup. The exception is an older badge
// that this event overtook before the edge arm ran: it is deleted and cleared here.
//
// Every other outcome keeps the conservative posture unchanged.
func (s *ActivityService) suppressHiddenSenderGeneration(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	built BuiltActivity,
) error {
	recipients, resolveErr := s.hiddenSenderRecipients(ctx, senderID)
	return s.suppressHiddenSenderGenerationWithRecipients(
		ctx, senderID, category, built, recipients, resolveErr, false,
	)
}

func (s *ActivityService) hiddenSenderRecipients(
	ctx context.Context,
	senderID uuid.UUID,
) (activitySettingsRecipients, error) {
	resolver := s.hiddenSettingsRecipients
	if resolver == nil {
		// Unit fixtures that predate the hidden-sender-specific resolver retain
		// their explicit generic resolver.
		resolver = s.settingsRecipients
	}
	if resolver == nil {
		return nil, nil
	}
	return resolver(
		ctx, senderID, hiddenSenderWidestPriorSettings, hiddenSenderSuppressedSettings,
	)
}

func (s *ActivityService) suppressHiddenSenderGenerationWithRecipients(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	built BuiltActivity,
	recipients activitySettingsRecipients,
	resolveErr error,
	writerOrdered bool,
) (err error) {
	defer func() { err = errors.Join(err, s.clearBadgeHolders(senderID, category)) }()
	// Resolve the audience BEFORE deleting, mirroring the edge arm's ordering.
	//
	// The resolver reconstructs each category's scope from the STORED generation
	// (currentServerSettingsRecipients -> store.Get), and a widest-prior policy
	// makes priorEligible true -- so resolving after a successful delete finds no
	// row, returns "settings evidence unavailable for prior-eligible policy", and
	// escalates to a full-replica disconnect on the FIRST suppressed heartbeat of
	// every sender who goes invisible while in voice. That is precisely the storm
	// this function exists to prevent (#2444).
	//
	// Resolving unconditionally costs one wasted resolver call per heartbeat in the
	// steady state (nothing stored), where its error is discarded and the benign
	// terminal below is taken. That is the cheaper mistake: the alternative is an
	// extra existence read for the same information.
	deleteCtx, cancelDelete := boundedActivityCleanupContext(ctx)
	deleted, deleteErr := s.store.CompareAndDelete(
		deleteCtx, senderID, category, built.SourceToken, built.SourceVersion,
	)
	cancelDelete()

	if deleteErr != nil {
		return errors.Join(
			wrapActivityError("delete hidden-sender rich-presence activity", deleteErr),
			s.disconnectAll(ctx),
		)
	}

	if !deleted {
		// Not stored under this generation. Distinguish "already gone" (benign)
		// from an older badge this event overtook, and from a newer generation
		// that we must not silently ignore.
		successor, inspectErr := s.hasGenerationSuccessor(ctx, senderID, category, built.SourceVersion)
		if errors.Is(inspectErr, errActivityNotSuccessor) {
			// A sender who rejoins while hidden reaches here before the queued
			// edge suppression has run. The audience was resolved from this
			// stored badge, so it can be cleared exactly.
			inspectErr = s.deleteSupersededGeneration(ctx, senderID, category, built.SourceVersion)
		} else if inspectErr == nil && !successor {
			return nil // benign terminal — the steady state for an invisible sender
		}
		if inspectErr != nil || successor {
			return errors.Join(inspectErr, s.disconnectAll(ctx))
		}
	}

	// We removed a live generation, so a prior audience may hold a badge.
	// Clear it precisely rather than disconnecting (#2444 spec 3.2.1). An
	// unusable audience is the one case that must still fail closed.
	if s.settingsRecipients == nil {
		return s.disconnectAll(ctx)
	}
	if resolveErr != nil {
		return errors.Join(
			wrapActivityError("resolve hidden-sender activity recipients", resolveErr),
			s.disconnectAllWithinBudget(ctx),
		)
	}
	if _, named := recipients[category]; !named {
		// Stored after the audience was read, so nobody has been named yet.
		return s.disconnectAll(ctx)
	}
	recipients = recipients.only(category)
	if writerOrdered {
		return s.deliverHiddenSenderTerminalClears(ctx, senderID, recipients)
	}
	return s.deliverHiddenSenderClears(ctx, senderID, recipients)
}

// deleteSupersededGeneration removes the badge a hidden sender published before
// the current event. Any change under it is an error, so the caller fails closed.
func (s *ActivityService) deleteSupersededGeneration(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	currentVersion int64,
) error {
	deleteCtx, cancelDelete := boundedActivityCleanupContext(ctx)
	defer cancelDelete()
	state, found, err := s.store.Get(deleteCtx, senderID, category)
	if err != nil {
		return fmt.Errorf("inspect superseded rich-presence activity: %w", err)
	}
	if !found || state.SourceVersion > currentVersion {
		return errors.New("superseded rich-presence activity changed")
	}
	deleted, err := s.store.CompareAndDelete(
		deleteCtx, senderID, category, state.SourceToken, state.SourceVersion,
	)
	if err == nil && !deleted {
		err = errors.New("superseded rich-presence activity changed")
	}
	return wrapActivityError("delete superseded rich-presence activity", err)
}

func (s *ActivityService) deliverHiddenSenderTerminalClears(
	ctx context.Context,
	userID uuid.UUID,
	recipients activitySettingsRecipients,
) error {
	delivery, ok := s.delivery.(clearThenDisconnectDeliverer)
	if !ok {
		return s.deliverHiddenSenderClears(ctx, userID, recipients)
	}
	recipients = recipients.without(userID)
	audience := recipients.union()
	if len(audience) == 0 {
		return nil
	}
	plans := hiddenSenderClearPlans(userID, recipients)
	if err := delivery.DeliverRichPresenceClearsThenDisconnect(ctx, plans, audience); err != nil {
		return errors.Join(
			wrapActivityError("deliver hidden-sender activity clear and reconnect", err),
			s.disconnectKnown(ctx, audience),
		)
	}
	return nil
}

func (s *ActivityService) suppressMovedGeneration(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	prior BuiltActivity,
	priorAudience map[uuid.UUID]bool,
	hiddenSender bool,
) (err error) {
	if hiddenSender {
		defer func() { err = errors.Join(err, s.clearBadgeHolders(senderID, category)) }()
	}
	priorSourceToken, priorSourceVersion := prior.SourceToken, prior.SourceVersion
	deleteCtx, cancelDelete := boundedActivityCleanupContext(ctx)
	deleted, deleteErr := s.store.CompareAndDelete(
		deleteCtx,
		senderID,
		category,
		priorSourceToken,
		priorSourceVersion,
	)
	cancelDelete()
	if deleteErr != nil {
		return errors.Join(
			wrapActivityError("delete prior suppressed rich-presence activity", deleteErr),
			s.disconnectAll(ctx),
		)
	}
	if !deleted {
		if hiddenSender {
			// Same benign terminal as suppressHiddenSenderGeneration, and for the
			// same reason: for a hidden sender "nothing stored" is the STEADY
			// STATE, because the edge arm already removed the row. Treating it as
			// an anomaly here would force a full-replica disconnect on every
			// channel hop, indefinitely. Every other outcome keeps the
			// conservative posture unchanged.
			return nil
		}
		// Same steady state as suppressGeneration's absent arm: an
		// empty-audience sender never stored the prior generation, so every
		// channel hop lands here. Clear the prior channel's possible viewers
		// instead of disconnecting the replica.
		successor, inspectErr := s.hasGenerationSuccessor(
			ctx, senderID, category, priorSourceVersion,
		)
		switch {
		case inspectErr != nil:
			return errors.Join(inspectErr, s.disconnectAll(ctx))
		case successor:
			return s.disconnectKnown(ctx, priorAudience)
		default:
			return s.clearAbsentGeneration(ctx, senderID, category, prior, priorAudience)
		}
	}
	if len(priorAudience) == 0 {
		return nil
	}
	if err := s.delivery.DeliverRichPresence(ctx, DeliveryPlan{
		SenderID: senderID, Category: category, ClearRecipients: priorAudience,
	}); err != nil {
		return errors.Join(
			fmt.Errorf("deliver prior suppressed %s rich-presence clear: %w", category, err),
			s.disconnectKnown(ctx, priorAudience),
		)
	}
	return nil
}

func (s *ActivityService) failClosedGeneration(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	sourceToken uuid.UUID,
	sourceVersion int64,
	primary error,
) error {
	deleteCtx, cancelDelete := boundedActivityCleanupContext(ctx)
	_, deleteErr := s.store.CompareAndDelete(
		deleteCtx,
		senderID,
		category,
		sourceToken,
		sourceVersion,
	)
	cancelDelete()
	disconnectErr := s.disconnectAll(ctx)
	return errors.Join(
		primary,
		wrapActivityError("clean failed rich-presence generation", deleteErr),
		disconnectErr,
	)
}

func (s *ActivityService) failClosedDelivery(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	sourceToken uuid.UUID,
	sourceVersion int64,
	preparedRecipients map[uuid.UUID]bool,
	primary error,
) error {
	deleteCtx, cancelDelete := boundedActivityCleanupContext(ctx)
	deleted, deleteErr := s.store.CompareAndDelete(
		deleteCtx,
		senderID,
		category,
		sourceToken,
		sourceVersion,
	)
	cancelDelete()
	var disconnectErr error
	if deleteErr != nil {
		disconnectErr = s.disconnectAll(ctx)
	} else if !deleted {
		disconnectErr = s.disconnectAfterGenerationMiss(
			ctx, senderID, category, sourceVersion, preparedRecipients,
		)
	} else {
		disconnectErr = s.disconnectKnown(ctx, preparedRecipients)
	}
	return errors.Join(
		primary,
		wrapActivityError("clean undelivered rich-presence generation", deleteErr),
		disconnectErr,
	)
}

func (s *ActivityService) disconnectAfterGenerationMiss(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	sourceVersion int64,
	knownRecipients map[uuid.UUID]bool,
) error {
	successor, inspectErr := s.hasGenerationSuccessor(
		ctx, senderID, category, sourceVersion,
	)
	if inspectErr != nil || !successor {
		return errors.Join(inspectErr, s.disconnectAll(ctx))
	}
	return s.disconnectKnown(ctx, knownRecipients)
}

// errActivityNotSuccessor reports a stored generation no newer than the one the
// caller tried to delete.
var errActivityNotSuccessor = errors.New("inspect current rich-presence activity: state is not a successor")

func (s *ActivityService) hasGenerationSuccessor(
	ctx context.Context,
	senderID uuid.UUID,
	category Category,
	sourceVersion int64,
) (bool, error) {
	inspectCtx, cancelInspect := boundedActivityCleanupContext(ctx)
	defer cancelInspect()
	state, found, err := s.store.Get(inspectCtx, senderID, category)
	if err != nil {
		return false, fmt.Errorf("inspect current rich-presence activity: %w", err)
	}
	if !found {
		return false, nil
	}
	if state.SourceVersion <= sourceVersion {
		return false, errActivityNotSuccessor
	}
	active, err := s.store.IsActiveGeneration(
		inspectCtx, senderID, category, state.SourceToken, state.SourceVersion,
	)
	if err != nil {
		return false, fmt.Errorf("verify current rich-presence activity successor: %w", err)
	}
	return active, nil
}

func (s *ActivityService) disconnectKnown(
	ctx context.Context,
	recipients map[uuid.UUID]bool,
) error {
	if len(recipients) == 0 {
		return nil
	}
	disconnectCtx, cancelDisconnect := boundedActivityCleanupContext(ctx)
	defer cancelDisconnect()
	return wrapActivityError(
		"disconnect affected rich-presence clients",
		s.delivery.DisconnectRichPresenceClients(disconnectCtx, recipients),
	)
}

func (s *ActivityService) disconnectAll(ctx context.Context) error {
	disconnectCtx, cancelDisconnect := boundedActivityCleanupContext(ctx)
	defer cancelDisconnect()
	return s.disconnectAllWithinBudget(disconnectCtx)
}

func (s *ActivityService) disconnectAllWithinBudget(ctx context.Context) error {
	return wrapActivityError(
		"disconnect all rich-presence clients",
		s.delivery.DisconnectAllRichPresenceClients(ctx),
	)
}

func boundedActivityCleanupContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), activityCleanupTimeout)
}

func includedActivityRecipients(in map[uuid.UUID]bool) map[uuid.UUID]bool {
	out := make(map[uuid.UUID]bool, len(in))
	for userID, included := range in {
		if included {
			out[userID] = true
		}
	}
	return out
}

func recheckedActivityClears(
	recheckViewers, audience map[uuid.UUID]bool,
) map[uuid.UUID]bool {
	out := make(map[uuid.UUID]bool)
	for userID, included := range recheckViewers {
		if included && !audience[userID] {
			out[userID] = true
		}
	}
	return out
}

func unionActivityRecipients(groups ...map[uuid.UUID]bool) map[uuid.UUID]bool {
	out := make(map[uuid.UUID]bool)
	for _, group := range groups {
		for userID, included := range group {
			if included {
				out[userID] = true
			}
		}
	}
	return out
}

func wrapActivityError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}
