package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

var (
	// ErrNotMember is returned when a user is not a member of the server
	ErrNotMember = errors.New("user is not a member of this server")

	// ErrHierarchyViolation is returned when attempting to modify a user with equal/higher role
	ErrHierarchyViolation = errors.New("cannot modify member with equal or higher role position")

	// ErrChannelNotInServer is returned when a channel-scoped resolve names a
	// channel that does not belong to the server it was asked about, or a linked
	// chat whose voice channel is not a voice channel of that server (#467, D15).
	// It wraps ErrNotMember, so every caller that already denies a non-member
	// denies this too (#2869). resolveChannelAuthority decides it.
	ErrChannelNotInServer = fmt.Errorf("%w: channel is not in this server", ErrNotMember)
)

const (
	// errMsgHierarchyCheckFailed is the format string for errors wrapping DB failures in CheckHierarchy.
	errMsgHierarchyCheckFailed = "hierarchy check failed: %w"
)

// Resolver computes effective permissions for users by combining RBAC and SBAC layers
type Resolver struct {
	db    *sql.DB
	cache *PermissionCache
	log   *logger.Logger

	// links tells the cached entry points which channels are linked chats
	// without a SQL read (#467, D4). A nil memo finds nothing.
	links *channelLinkMemo

	// afterCompute, when set, runs immediately after a cache-publishing
	// compute returns, before anything else reads Redis or calls cache.Set. It
	// is a test seam for the in-flight race (#3453 I-3), set only through
	// export_test.go, and nil in production.
	afterCompute func()
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// rowsQuerier is a rowQuerier that can also return a row set. *sql.DB and
// *sql.Tx both satisfy it, so one read runs on the pool or in the caller's
// transaction (the channel-visibility queries included).
type rowsQuerier interface {
	rowQuerier
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func canonicalPermissionIDs(serverID, userID, channelID string) (string, string, string, error) {
	serverID, err := requestid.Canonical(serverID)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid server ID: %w", err)
	}
	userID, err = requestid.Canonical(userID)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid user ID: %w", err)
	}
	if channelID != "" {
		channelID, err = requestid.Canonical(channelID)
		if err != nil {
			return "", "", "", fmt.Errorf("invalid channel ID: %w", err)
		}
	}
	return serverID, userID, channelID, nil
}

// NewResolver creates a new RBAC resolver
func NewResolver(db *sql.DB, cache *PermissionCache, log *logger.Logger) *Resolver {
	return &Resolver{
		db:    db,
		cache: cache,
		log:   log,
		links: newChannelLinkMemo(channelLinkMemoMax),
	}
}

// lookupChannelAuthority is the remap for the cached entry points: the memo,
// or on a miss the remap statement on the pool, whose accepted rows it stores.
// accepted is false when the statement refused channelID; the caller then
// computes without the cache, and the compute refuses it. Any other error is
// returned, so a failed lookup denies.
func (r *Resolver) lookupChannelAuthority(ctx context.Context, serverID, channelID string) (authority channelAuthority, accepted bool, err error) {
	if parentID, ok := r.links.get(channelID, serverID); ok {
		if parentID == "" {
			return channelAuthority{authorityID: channelID}, true, nil
		}
		return channelAuthority{authorityID: parentID, linked: true}, true, nil
	}
	authorities, err := resolveChannelAuthority(ctx, r.db, serverID, []string{channelID})
	if errors.Is(err, ErrChannelNotInServer) {
		return channelAuthority{}, false, nil
	}
	if err != nil {
		return channelAuthority{}, false, err
	}
	for id, a := range authorities {
		parentID := ""
		if a.linked {
			parentID = a.authorityID
		}
		r.links.put(id, serverID, parentID)
	}
	authority, accepted = authorities[channelID]
	return authority, accepted, nil
}

// exitPermissions turns the authority's masked value into the requested
// channel's: T for a linked chat (after the mask, once), unchanged otherwise.
func (a channelAuthority) exitPermissions(authorityPerms Permission) Permission {
	if a.linked {
		return LinkedChatPermissions(authorityPerms)
	}
	return authorityPerms
}

// cacheSet publishes a computed value tagged with the generations read BEFORE
// that compute began (see PermissionCache). A failed write costs only a
// recompute on the next read, so it is logged rather than returned.
func (r *Resolver) cacheSet(ctx context.Context, serverID, userID, channelID string, perm Permission, tags GenTags) {
	if err := r.cache.Set(ctx, serverID, userID, channelID, perm, tags); err != nil && r.log != nil {
		r.log.Warn("Failed to cache permissions", "error", err)
	}
}

// HasPermission checks if a user has a specific permission in a server/channel context
// - serverID: required (all permissions are server-scoped)
// - userID: required
// - channelID: optional (empty string for server-level permissions only)
// - perm: the permission to check
//
// Returns (true, nil) if user has permission
// Returns (false, nil) if user lacks permission
// Returns (false, err) on database/system errors
func (r *Resolver) HasPermission(ctx context.Context, serverID, userID, channelID string, perm Permission) (bool, error) {
	effectivePerm, err := r.GetEffectivePermissions(ctx, serverID, userID, channelID)
	if err != nil {
		if errors.Is(err, ErrNotMember) {
			return false, nil // Not a member = no permissions (not an error condition)
		}
		return false, err
	}
	return effectivePerm.Has(perm), nil
}

// GetEffectivePermissions returns the computed permission bitfield for a user
// Useful for frontend to determine which UI elements to show
//
// It is cache-first. On a miss it computes and publishes with the generations
// Get read, which were current before the compute began.
//
// A linked chat reads and writes its voice channel's entry, which holds the
// voice channel's masked value, and returns T of it (#467, D3).
func (r *Resolver) GetEffectivePermissions(ctx context.Context, serverID, userID, channelID string) (Permission, error) {
	serverID, userID, channelID, err := canonicalPermissionIDs(serverID, userID, channelID)
	if err != nil {
		return 0, err
	}
	authority := channelAuthority{authorityID: channelID}
	if channelID != "" {
		var accepted bool
		if authority, accepted, err = r.lookupChannelAuthority(ctx, serverID, channelID); err != nil {
			return 0, err
		}
		if !accepted {
			return r.computeUncachedRefusal(ctx, serverID, userID, channelID)
		}
	}
	cached, ok, tags := r.cache.Get(ctx, serverID, userID, authority.authorityID)
	if ok {
		return authority.exitPermissions(cached), nil
	}

	effectivePerm, computed, err := r.computeEffectivePermissions(ctx, serverID, userID, channelID)
	if err != nil {
		return 0, err
	}
	r.runAfterCompute()

	r.cacheSet(ctx, serverID, userID, computed.authorityID, effectivePerm, tags)
	return computed.exitPermissions(effectivePerm), nil
}

// computeUncachedRefusal handles a channel the remap statement refused: it is
// not remapped, its cache entry is neither read nor written, and the compute,
// which runs the same statement, refuses it.
func (r *Resolver) computeUncachedRefusal(ctx context.Context, serverID, userID, channelID string) (Permission, error) {
	perms, computed, err := r.computeEffectivePermissions(ctx, serverID, userID, channelID)
	if err != nil {
		return 0, err
	}
	return computed.exitPermissions(perms), nil
}

// ResolveEffectivePermissionsFresh recomputes effective permissions directly
// from the database, bypassing the cache READ (it still refreshes the cache
// with the fresh value). Used by the voice PermissionEnforcer (CV-CAN-007 P1):
// an enforcement push must reflect committed DB state, never a cache entry
// that a concurrently in-flight pre-mutation compute may have repopulated
// after the mutation's invalidation.
//
// It reads no cached VALUE, but it must still read the generations BEFORE the
// compute: publishing with generations read afterwards would tag a value
// computed before a concurrent change with the generation that change bumped
// to, and the next cached read would serve it.
func (r *Resolver) ResolveEffectivePermissionsFresh(ctx context.Context, serverID, userID, channelID string) (Permission, error) {
	serverID, userID, channelID, err := canonicalPermissionIDs(serverID, userID, channelID)
	if err != nil {
		return 0, err
	}
	var tags GenTags
	if r.cache != nil {
		tags = r.cache.Generations(ctx, serverID, userID)
	}
	if channelID != "" {
		_, accepted, err := r.lookupChannelAuthority(ctx, serverID, channelID)
		if err != nil {
			return 0, err
		}
		if !accepted {
			return r.computeUncachedRefusal(ctx, serverID, userID, channelID)
		}
	}
	perms, computed, err := r.computeEffectivePermissions(ctx, serverID, userID, channelID)
	if err != nil {
		return 0, err
	}
	r.runAfterCompute()
	// A linked chat publishes its voice channel's value under the voice key.
	if r.cache != nil {
		r.cacheSet(ctx, serverID, userID, computed.authorityID, perms, tags)
	}
	return computed.exitPermissions(perms), nil
}

func (r *Resolver) runAfterCompute() {
	if r.afterCompute != nil {
		r.afterCompute()
	}
}

// ResolveEffectivePermissionsUncached recomputes permissions from the database
// without reading or publishing a cache entry. Destructive preflight paths use
// it so an in-flight result cannot restore permissions after invalidation.
//
// The channel arm returns ResolveEffectivePermissionsForChannelsFresh's value,
// which that entry point has already masked; only the server arm masks here.
func (r *Resolver) ResolveEffectivePermissionsUncached(ctx context.Context, serverID, userID, channelID string) (Permission, error) {
	serverID, userID, channelID, err := canonicalPermissionIDs(serverID, userID, channelID)
	if err != nil {
		return 0, err
	}
	if channelID != "" {
		permsByChannel, err := r.ResolveEffectivePermissionsForChannelsFresh(ctx, serverID, userID, []string{channelID})
		if err != nil {
			return 0, err
		}
		return permsByChannel[channelID], nil
	}

	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return 0, fmt.Errorf("failed to begin permission snapshot: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && rollbackErr != sql.ErrTxDone {
			r.log.Warn("failed to rollback permission snapshot", "error", rollbackErr)
		}
	}()

	raw, _, mask, err := r.resolveServerPermissions(ctx, tx, serverID, userID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit permission snapshot: %w", err)
	}
	return mask.Apply(raw), nil
}

// ResolveServerPermissionsTx resolves a member's SERVER-scope effective
// permissions on a caller-supplied transaction, reading and publishing NO cache
// entry. The RBAC role-mutation guards (#2721) use it so the actor's permission
// set is resolved inside the same transaction as the write it authorizes.
//
// It deliberately mirrors ResolveEffectivePermissionsUncached, NOT ...Fresh.
// Fresh calls cache.Set; publishing from a transaction that then rolls back
// would seed Redis with a state that never committed. It also does not open its
// own REPEATABLE READ snapshot the way ...Uncached does — the caller's
// transaction IS the snapshot, which is the entire point of taking a rowQuerier.
//
// Channel scope is intentionally unsupported: every caller authorizes a
// server-level roles.permissions bitfield. For channel scope use
// ResolveEffectivePermissionsForChannelsFresh instead.
func (r *Resolver) ResolveServerPermissionsTx(
	ctx context.Context, q rowQuerier, serverID, userID string,
) (Permission, error) {
	serverID, userID, _, err := canonicalPermissionIDs(serverID, userID, "")
	if err != nil {
		return 0, err
	}
	raw, _, mask, err := r.resolveServerPermissions(ctx, q, serverID, userID)
	if err != nil {
		return 0, err
	}
	return mask.Apply(raw), nil
}

// ResolveChannelPermissionsTx resolves one channel's effective permissions in
// the caller's transaction. It deliberately avoids the cache and a nested
// transaction because callers use it to authorize a concurrent mutation.
func (r *Resolver) ResolveChannelPermissionsTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, channelID string,
) (Permission, error) {
	serverID, userID, channelID, err := canonicalPermissionIDs(serverID, userID, channelID)
	if err != nil {
		return 0, err
	}
	basePerms, isOwner, mask, err := r.resolveServerPermissions(ctx, tx, serverID, userID)
	if err != nil {
		return 0, err
	}
	authorities, err := resolveChannelAuthority(ctx, tx, serverID, []string{channelID})
	if err != nil {
		return 0, err
	}
	authority, ok := authorities[channelID]
	if !ok {
		return 0, ErrChannelNotInServer
	}
	// The bypass reads the RAW base: an unenrolled Administrator still ignores
	// channel overrides, and is masked only at the exit below. A linked chat
	// reads its voice channel's overrides and takes T at the exit.
	raw := basePerms
	if !isOwner && !basePerms.Has(PermAdministrator) {
		permsByChannel := map[string]Permission{authority.authorityID: basePerms}
		if err := r.applyBatchedChannelOverrides(ctx, tx, []string{authority.authorityID}, serverID, userID, basePerms, permsByChannel); err != nil {
			return 0, err
		}
		raw = permsByChannel[authority.authorityID]
	}
	return authority.exitPermissions(mask.Apply(raw)), nil
}

// ConferrableChannelPermissionsTx returns, for each of channelIDs (channels of
// serverID), the permissions userID holds there for a conferral check: may the
// member hand out a role whose channel override allows a bit (AssignRole)? It
// resolves in the caller's transaction, cache-free, with one base resolve and
// one batched override read for every channel. Result keys are canonical
// channel ids. Callers compare the result BITWISE, never with Has.
//
// Each value is ResolveChannelPermissionsTx's for that channel, MFA mask
// included, with one difference: a bit 62 that only a channel override supplies
// is dropped before the mask. Such a row is legacy (#452), and the mask would
// otherwise EXPAND it into every non-dangerous concrete bit for an unenrolled
// member of an enforcing server, so that it covered bits the member does not
// hold. A bit 62 from the member's roles (a base Administrator) keeps its
// resolver meaning: the bypass returns the raw base and the mask treats it as
// ResolveServerPermissionsTx does for the server-level subset check. The owner
// gets OwnerPermissions under the mask.
func (r *Resolver) ConferrableChannelPermissionsTx(
	ctx context.Context, tx *sql.Tx, serverID, userID string, channelIDs []string,
) (map[string]Permission, error) {
	held, _, err := r.conferrableChannelPermissions(ctx, tx, serverID, userID, channelIDs)
	return held, err
}

// conferrableChannelPermissions is ConferrableChannelPermissionsTx on any q.
// The transaction passes its tx; AssignRole's pooled, refuse-only pre-check
// passes the pool, so both read one definition of held and cannot drift. On
// the pool each statement takes its own snapshot, which is why that caller only
// ever refuses on the result.
func (r *Resolver) conferrableChannelPermissions(
	ctx context.Context, q rowsQuerier, serverID, userID string, channelIDs []string,
) (map[string]Permission, bool, error) {
	serverID, userID, _, err := canonicalPermissionIDs(serverID, userID, "")
	if err != nil {
		return nil, false, err
	}
	canonicalChannelIDs := make([]string, 0, len(channelIDs))
	for _, channelID := range channelIDs {
		canonical, err := requestid.Canonical(channelID)
		if err != nil {
			return nil, false, fmt.Errorf("invalid channel ID: %w", err)
		}
		canonicalChannelIDs = append(canonicalChannelIDs, canonical)
	}
	permsByChannel := make(map[string]Permission, len(canonicalChannelIDs))
	if len(canonicalChannelIDs) == 0 {
		return permsByChannel, false, nil
	}
	basePerms, isOwner, mask, err := r.resolveServerPermissions(ctx, q, serverID, userID)
	if err != nil {
		return nil, false, err
	}
	// A linked chat resolves through its voice channel and takes T at the exit
	// (#467), as in ResolveChannelPermissionsTx.
	authorities, err := resolveChannelAuthority(ctx, q, serverID, canonicalChannelIDs)
	if err != nil {
		return nil, false, err
	}
	rawByAuthority := make(map[string]Permission, len(authorities))
	authorityIDs := make([]string, 0, len(authorities))
	for _, channelID := range canonicalChannelIDs {
		authority, ok := authorities[channelID]
		if !ok {
			return nil, false, ErrChannelNotInServer
		}
		if _, seen := rawByAuthority[authority.authorityID]; !seen {
			rawByAuthority[authority.authorityID] = basePerms
			authorityIDs = append(authorityIDs, authority.authorityID)
		}
	}
	// The bypass reads the RAW base, as in ResolveChannelPermissionsTx.
	if !isOwner && !basePerms.Has(PermAdministrator) {
		if err := r.applyBatchedChannelOverrides(ctx, q, authorityIDs, serverID, userID, basePerms, rawByAuthority); err != nil {
			return nil, false, err
		}
		// The base carries no bit 62 here, so any bit 62 came from an override.
		for authorityID, raw := range rawByAuthority {
			rawByAuthority[authorityID] = raw &^ PermAdministrator
		}
	}
	for _, channelID := range canonicalChannelIDs {
		authority := authorities[channelID]
		permsByChannel[channelID] = authority.exitPermissions(mask.Apply(rawByAuthority[authority.authorityID]))
	}
	// Delegated assigners must hold even inactive any-rank grants they hand on.
	includeInactive := !isOwner && !mask.Apply(basePerms).Has(PermAdministrator)
	return permsByChannel, includeInactive, nil
}

// ChannelPermissionsWithCandidate simulates one override write against the
// actor's own permissions on channelID (#452 §7.2, D-M7 no-self-gain). It reads
// the actor's base and the stored override rows that apply to them on q, then
// applies the SBAC layer twice: as stored (beforeRaw), and with candidate in
// place of the stored row for its target (afterRaw). afterMasked is afterRaw
// with the MFA mask applied once, at the exit. The no-self-gain check compares
// the raw values (D-P16).
//
// It issues no writes and does not touch the cache. On the pool q is h.db, for
// the advisory pre-check; in the write transaction q is tx, against the locked
// state and before the DML. A nil candidate proposes nothing, so after equals
// before. The owner and an Administrator bypass the SBAC layer on the raw base,
// exactly as ResolveChannelPermissionsTx does, so no override, stored or
// proposed, moves their result.
func (r *Resolver) ChannelPermissionsWithCandidate(
	ctx context.Context, q rowsQuerier, serverID, actorID, channelID string, candidate *candidateOverride,
) (beforeRaw, afterRaw, afterMasked Permission, err error) {
	in, err := readChannelResolveInputs(ctx, q, serverID, actorID, channelID, MaskFor)
	if err != nil {
		return 0, 0, 0, err
	}
	// A linked chat has no overrides of its own (#467, D8), so there is no
	// row to propose on it. The routes refuse a chat before they simulate, so
	// this is a backstop with its own error, not the route's 400.
	if candidate != nil && in.authority.linked {
		return 0, 0, 0, errSimulateOnLinkedChat
	}
	exit := in.authority.exitPermissions
	if in.bypass {
		return exit(in.base), exit(in.base), exit(in.mask.Apply(in.base)), nil
	}
	proposed, err := withCandidateOverride(ctx, q, in.channelID, in.userID, in.stored, candidate)
	if err != nil {
		return 0, 0, 0, err
	}
	beforeRaw = foldChannelOverrideRows(in.stored).apply(in.base)
	afterRaw = foldChannelOverrideRows(proposed).apply(in.base)
	// T follows the mask, as at every resolver exit.
	return exit(beforeRaw), exit(afterRaw), exit(in.mask.Apply(afterRaw)), nil
}

// errSimulateOnLinkedChat is ChannelPermissionsWithCandidate's refusal to
// propose an override on a linked chat (#467, D8).
var errSimulateOnLinkedChat = errors.New("rbac: no override simulation on a linked chat")

// RawChannelPermissions is the member's RAW permissions on channelID on q:
// ChannelPermissionsWithCandidate's beforeRaw for a nil candidate, through the
// same reads, minus the MFA mask and the enrollment read behind it. It issues
// the same statements whether or not the server enforces MFA, as a masked
// resolve does since MaskFor reads enrollment on every server.
//
// It is for refuse-only probes that run after a masked check has already
// denied, to choose which refusal to give: a mask only removes bits, so a bit
// missing from the raw value is missing from the masked one too. It must never
// authorize anything; the masked check stays the authority. A non-member, or a
// channel of another server, is ErrNotMember (ErrChannelNotInServer wraps it).
func (r *Resolver) RawChannelPermissions(ctx context.Context, q rowsQuerier, serverID, userID, channelID string) (Permission, error) {
	in, err := readChannelResolveInputs(ctx, q, serverID, userID, channelID, skipMFAMask)
	if err != nil {
		return 0, err
	}
	if in.bypass {
		return in.authority.exitPermissions(in.base), nil
	}
	return in.authority.exitPermissions(foldChannelOverrideRows(in.stored).apply(in.base)), nil
}

// channelResolveInputs is what ChannelPermissionsWithCandidate and
// RawChannelPermissions read before they fold: the canonical ids, the raw
// base, whether the owner or Administrator bypass applies, the mask, and the
// stored override rows that apply to the member (none under the bypass). A
// linked chat's rows are its voice channel's, named by authority (#467).
type channelResolveInputs struct {
	userID, channelID string
	authority         channelAuthority
	base              Permission
	bypass            bool
	mask              MFAMask
	stored            []channelOverrideRow
}

// readChannelResolveInputs is the one read path of the two resolvers above,
// on q. readMask is MaskFor for the masked resolver and skipMFAMask for the raw
// one; nothing else differs between them.
func readChannelResolveInputs(
	ctx context.Context, q rowsQuerier, serverID, userID, channelID string, readMask maskReader,
) (channelResolveInputs, error) {
	var in channelResolveInputs
	serverID, userID, channelID, err := canonicalPermissionIDs(serverID, userID, channelID)
	if err != nil {
		return in, err
	}
	in.userID, in.channelID = userID, channelID
	var isOwner bool
	in.base, isOwner, in.mask, err = resolveServerPermissionsWith(ctx, q, serverID, userID, readMask)
	if err != nil {
		return in, err
	}
	authorities, err := resolveChannelAuthority(ctx, q, serverID, []string{channelID})
	if err != nil {
		return in, err
	}
	var ok bool
	if in.authority, ok = authorities[channelID]; !ok {
		return in, ErrChannelNotInServer
	}
	// The bypass reads the RAW base, as in ResolveChannelPermissionsTx.
	in.bypass = isOwner || in.base.Has(PermAdministrator)
	if in.bypass {
		return in, nil
	}
	if in.stored, err = readActorChannelOverrideRows(ctx, q, in.authority.authorityID, userID); err != nil {
		return in, fmt.Errorf("failed to apply channel overrides: %w", err)
	}
	return in, nil
}

// ResolveEffectivePermissionsForChannelsFresh resolves a member's effective
// permissions for channels from one server in one fresh database pass. It keeps
// per-channel SBAC allow/deny semantics while avoiding an N+1 preflight loop.
// Result keys are canonical UUID strings, even when input spellings differ.
func (r *Resolver) ResolveEffectivePermissionsForChannelsFresh(ctx context.Context, serverID, userID string, channelIDs []string) (map[string]Permission, error) {
	var err error
	serverID, userID, _, err = canonicalPermissionIDs(serverID, userID, "")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(channelIDs))
	canonicalChannelIDs := make([]string, 0, len(channelIDs))
	for _, channelID := range channelIDs {
		channelID, err = requestid.Canonical(channelID)
		if err != nil {
			return nil, fmt.Errorf("invalid channel ID: %w", err)
		}
		if _, duplicate := seen[channelID]; !duplicate {
			seen[channelID] = struct{}{}
			canonicalChannelIDs = append(canonicalChannelIDs, channelID)
		}
	}
	channelIDs = canonicalChannelIDs
	permsByChannel := make(map[string]Permission, len(channelIDs))
	if len(channelIDs) == 0 {
		return permsByChannel, nil
	}

	// One repeatable-read transaction prevents a concurrent membership or role
	// mutation from mixing base RBAC with a later SBAC override snapshot.
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("failed to begin permission snapshot: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && rollbackErr != sql.ErrTxDone {
			r.log.Warn("failed to rollback permission snapshot", "error", rollbackErr)
		}
	}()

	basePerms, isOwner, mask, err := r.resolveServerPermissions(ctx, tx, serverID, userID)
	if err != nil {
		return nil, err
	}
	authorities, err := resolveChannelAuthority(ctx, tx, serverID, channelIDs)
	if err != nil {
		return nil, err
	}
	// Each authority is computed once: a linked chat and its voice channel share
	// one row of overrides.
	rawByAuthority := make(map[string]Permission, len(authorities))
	authorityIDs := make([]string, 0, len(authorities))
	for _, channelID := range channelIDs {
		authority, ok := authorities[channelID]
		if !ok {
			return nil, ErrChannelNotInServer
		}
		if _, seen := rawByAuthority[authority.authorityID]; !seen {
			rawByAuthority[authority.authorityID] = basePerms
			authorityIDs = append(authorityIDs, authority.authorityID)
		}
	}
	// The bypass reads the RAW base; each channel is masked once, at the exit.
	if !isOwner && !basePerms.Has(PermAdministrator) {
		if err := r.applyBatchedChannelOverrides(ctx, tx, authorityIDs, serverID, userID, basePerms, rawByAuthority); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit permission snapshot: %w", err)
	}
	// Fan out under the requested IDs; a linked chat takes T of its voice
	// channel's masked value.
	for _, channelID := range channelIDs {
		authority := authorities[channelID]
		permsByChannel[channelID] = authority.exitPermissions(mask.Apply(rawByAuthority[authority.authorityID]))
	}
	return permsByChannel, nil
}

func (r *Resolver) applyBatchedChannelOverrides(
	ctx context.Context, q rowsQuerier, channelIDs []string, serverID, userID string,
	basePerms Permission, permsByChannel map[string]Permission,
) error {
	rows, err := q.QueryContext(ctx, batchChannelOverrideQuery, pq.Array(channelIDs), serverID, userID)
	if err != nil {
		return fmt.Errorf("failed to resolve channel overrides: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			r.log.Warn("failed to close permission override rows", "error", closeErr)
		}
	}()

	for rows.Next() {
		var channelID string
		var o channelOverrides
		if err := rows.Scan(&channelID, &o.roleAllow, &o.roleDeny, &o.userAllow, &o.userDeny); err != nil {
			return fmt.Errorf("scan channel override row: %w", err)
		}
		permsByChannel[channelID] = o.apply(basePerms)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate channel override rows: %w", err)
	}
	return nil
}

// channelOverrides is one member's SBAC aggregate for one channel: the four
// columns sbacChannelOverrideColumns selects.
type channelOverrides struct {
	roleAllow, roleDeny, userAllow, userDeny Permission
}

// apply is the SBAC layer over a RAW base: role allow, role deny, user allow,
// user deny, in that order, so a user deny is final. It knows nothing of the
// Administrator or owner bypasses; the caller decides those first.
func (o channelOverrides) apply(base Permission) Permission {
	perms := base | o.roleAllow
	perms &^= expandAnyRankDeny(o.roleDeny)
	perms |= o.userAllow
	return perms &^ expandAnyRankDeny(o.userDeny)
}

// readChannelOverrides reads one channel's overrides for userID on q through
// batchChannelOverrideQuery itself, so a single-row caller shares the batched
// resolver's predicate (#2869's server qualification included) instead of
// copying it. The query groups by channel, so a channel with no matching
// override returns no row, which is no override.
func readChannelOverrides(ctx context.Context, q rowQuerier, serverID, userID, channelID string) (channelOverrides, error) {
	var o channelOverrides
	var groupedChannelID string
	err := q.QueryRowContext(ctx, batchChannelOverrideQuery, pq.Array([]string{channelID}), serverID, userID).
		Scan(&groupedChannelID, &o.roleAllow, &o.roleDeny, &o.userAllow, &o.userDeny)
	if errors.Is(err, sql.ErrNoRows) {
		return channelOverrides{}, nil
	}
	if err != nil {
		return channelOverrides{}, fmt.Errorf("failed to resolve channel overrides: %w", err)
	}
	return o, nil
}

// readCategoryOverrides reads one category's overrides for userID on q, the
// category counterpart of readChannelOverrides. The query
// has no GROUP BY, so it always returns exactly one row, all zero when no
// override matches.
func readCategoryOverrides(ctx context.Context, q rowQuerier, serverID, userID, categoryID string) (channelOverrides, error) {
	var o channelOverrides
	err := q.QueryRowContext(ctx, categoryOverrideAggregateQuery, categoryID, serverID, userID).
		Scan(&o.roleAllow, &o.roleDeny, &o.userAllow, &o.userDeny)
	if err != nil {
		return channelOverrides{}, fmt.Errorf("failed to resolve category overrides: %w", err)
	}
	return o, nil
}

// computeEffectivePermissions implements the two-layer permission resolution model:
// 1. RBAC: OR together permissions from all user's roles
// 2. SBAC: Apply channel-specific overrides (deny > allow)
//
// and then the MFA mask, once, at its single exit (#3453). Every branch above
// the exit — the owner short-circuit and applyChannelOverrides' Administrator
// bypass — reads the raw value.
//
// For a channel it computes the channel's authority (the voice channel of a
// linked chat) and returns that authority's masked value with the authority,
// applying no T: the entry point that received the channel ID applies it.
func (r *Resolver) computeEffectivePermissions(ctx context.Context, serverID, userID, channelID string) (Permission, channelAuthority, error) {
	basePerms, isOwner, mask, err := r.resolveServerPermissionsFresh(ctx, serverID, userID)
	if err != nil {
		return 0, channelAuthority{}, err
	}

	raw := basePerms
	authority := channelAuthority{authorityID: channelID}
	if channelID != "" {
		// Before the owner short-circuit, which would otherwise return the
		// owner's full set for a channel of any server.
		authorities, err := resolveChannelAuthority(ctx, r.db, serverID, []string{channelID})
		if err != nil {
			return 0, channelAuthority{}, err
		}
		var ok bool
		if authority, ok = authorities[channelID]; !ok {
			return 0, channelAuthority{}, ErrChannelNotInServer
		}
		// The owner bypasses the SBAC layer; everyone else gets overrides.
		if !isOwner {
			raw, err = r.applyChannelOverrides(ctx, authority.authorityID, userID, basePerms)
			if err != nil {
				return 0, channelAuthority{}, fmt.Errorf("failed to apply channel overrides: %w", err)
			}
		}
	}
	return mask.Apply(raw), authority, nil
}

// resolveServerPermissionsFresh checks current membership and resolves the
// server-level RBAC bitfield without consulting the cache.
func (r *Resolver) resolveServerPermissionsFresh(ctx context.Context, serverID, userID string) (Permission, bool, MFAMask, error) {
	return r.resolveServerPermissions(ctx, r.db, serverID, userID)
}

// serverOwnerQuery reads the server's owner and its MFA-enforcement flag. The
// flag rides this read so a server that does not enforce costs no extra
// statement (#3453); EnrollmentDenial reuses it for the same pair.
const serverOwnerQuery = `SELECT owner_id, enforce_mfa_dangerous_actions FROM servers WHERE id = $1`

// resolveServerPermissions returns the member's RAW server-scope permissions,
// whether they own the server, and the MFA mask their entry point applies at
// its exit. It never masks: the caller's bypass decisions read the raw value.
//
// The enforcement flag rides the owner query; MaskFor then runs on the SAME
// querier, which is the caller's transaction or snapshot, and reads enrollment
// whether or not the server enforces, so the statements are the same either way.
func (r *Resolver) resolveServerPermissions(ctx context.Context, db rowQuerier, serverID, userID string) (Permission, bool, MFAMask, error) {
	return resolveServerPermissionsWith(ctx, db, serverID, userID, MaskFor)
}

// maskReader reads the MFA mask a resolve applies at its exit. MaskFor is the
// reader every masked entry point uses; skipMFAMask is RawChannelPermissions'.
type maskReader func(ctx context.Context, q rowQuerier, userID string, enforcing bool) (MFAMask, error)

// skipMFAMask reads nothing and returns the zero mask, which masks nothing. It
// is for a raw-only resolve, whose statements must not depend on whether the
// server enforces MFA.
func skipMFAMask(context.Context, rowQuerier, string, bool) (MFAMask, error) {
	return MFAMask{}, nil
}

// resolveServerPermissionsWith is resolveServerPermissions with the mask read
// by readMask, at the same point in the same statement order.
func resolveServerPermissionsWith(
	ctx context.Context, db rowQuerier, serverID, userID string, readMask maskReader,
) (Permission, bool, MFAMask, error) {
	// Verify server membership.
	var isMember bool
	memberQuery := `SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`
	if err := db.QueryRowContext(ctx, memberQuery, serverID, userID).Scan(&isMember); err != nil {
		return 0, false, MFAMask{}, fmt.Errorf("failed to check membership: %w", err)
	}
	if !isMember {
		return 0, false, MFAMask{}, ErrNotMember
	}

	// Server owner bypasses RBAC and SBAC.
	var ownerID string
	var enforcing bool
	if err := db.QueryRowContext(ctx, serverOwnerQuery, serverID).Scan(&ownerID, &enforcing); err != nil {
		return 0, false, MFAMask{}, ownerReadError(err)
	}
	mask, err := readMask(ctx, db, userID, enforcing)
	if err != nil {
		return 0, false, MFAMask{}, err
	}
	if ownerID == userID {
		// Owner gets all permissions — immune to channel overrides
		// Owner bypasses SBAC layer entirely (cannot be restricted per-channel)
		return OwnerPermissions, true, mask, nil
	}

	// Compute base permissions from roles (OR all role permissions together).
	basePerms, err := RawRolePermissions(ctx, db, serverID, userID)
	if err != nil {
		return 0, false, MFAMask{}, fmt.Errorf("failed to compute role permissions: %w", err)
	}
	return basePerms, false, mask, nil
}

// ownerReadError classifies a failed read of the servers row that follows a
// membership read which found the caller a member.
//
// server_members cascades from servers, so within one snapshot a membership row
// implies its server row. Outside a caller-supplied snapshot the two reads are
// separate READ COMMITTED statements, and a server deleted between them — by
// DeleteServer, or by the owner's erasure through servers.owner_id's ON DELETE
// CASCADE — leaves the owner read with no row. The caller is not a member of a
// server that no longer exists, so that is ErrNotMember: the denial every
// caller already maps, never the 500 a database fault earns.
//
// ONLY sql.ErrNoRows is reclassified. Every other error is a real fault and
// stays one, so this cannot turn an outage into a quiet denial, and it can only
// ever narrow what counts as membership — never widen it.
func ownerReadError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotMember
	}
	return fmt.Errorf("failed to fetch server owner: %w", err)
}

// IsServerFKViolation reports whether err is a foreign-key violation (23503)
// on exactly the named constraint, which must be the FK from the inserted row
// to servers(id). An INSERT that fails it lost its server to a concurrent
// delete — DeleteServer, or the owner's erasure through servers.owner_id's
// ON DELETE CASCADE — after the request was admitted, because nothing the
// caller held kept the servers row. The caller answers that the way it answers
// a non-member (see ownerReadError).
//
// The constraint NAME is checked, not just the code: a 23503 on any other
// foreign key, and every other error, is a real fault and stays one.
func IsServerFKViolation(err error, serverFKConstraint string) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23503" && pqErr.Constraint == serverFKConstraint
}

// computeRolePermissions is RawRolePermissions; see that function's comment.
func (r *Resolver) computeRolePermissions(ctx context.Context, db rowQuerier, serverID, userID string) (Permission, error) {
	return RawRolePermissions(ctx, db, serverID, userID)
}

// RawRolePermissions is the server-qualified BIT_OR of userID's role
// permissions in serverID: RAW, with no owner short-circuit and no MFA mask.
// It is the one copy of that aggregate for callers outside this package that
// need raw bit 62 — Administrator identity is raw, never masked (#3453 I5).
//
// NOTE: this server-scope derivation is MIRRORED in raw SQL by
// servers.ListServers (internal/servers/handlers.go), which inlines the same
// owner short-circuit and BIT_OR to avoid N round-trips on a login-path query.
// The two are byte-equivalent today and nothing enforces that. If you add a
// term here — a member-timeout gate, a server-level SBAC tier, an epoch fence —
// add it there too, or the API will report permissions the enforcer does not
// grant. That copy fails in the PERMISSIVE direction for the UI.
//
// #2869 is the first change to test that warning, and it held: the server
// predicate below was added to BOTH copies in the same commit. Do not treat the
// mirror as documentation — it is a second enforcement surface.
//
// #3453 adds a term the mirror must also carry, and it does not live in this
// function: the MFA mask, which every resolver entry point applies to its
// result (MFAMask.Apply). ListServers must select
// servers.enforce_mfa_dangerous_actions and, when any row enforces, apply
// MaskFor's mask to each row in Go, failing closed to the unenrolled mask when
// enrollment cannot be read. Never mirror the mask's arithmetic in SQL: a
// second copy of EXPAND is a second place for it to drift.
//
// Every member_roles read in this file that turns a role_id into authority joins
// roles with `AND r.server_id = mr.server_id` (#2869) -- including the user_roles
// lists matched against override target_id, which need no column from roles and
// join it for the predicate alone, because mr.server_id names the membership's
// server, not the role's. Do NOT delete one as redundant now that migration
// 000144's composite FK makes a cross-server row unrepresentable: the predicate is
// what keeps a read correct for a row that reaches the table by a route the FK
// does not cover -- a replica running ahead of the migration, a restore from a
// pre-000144 dump, or direct database access. It costs one comparison on a row
// the join already fetched. cross_server_row_test.go plants such a row and asks
// every entry point. This aggregate feeds authorizeRoleMutationTx's actorPerms, so
// a foreign role's bits landing here open the escalation guard rather than merely
// widening a read.
func RawRolePermissions(ctx context.Context, db rowQuerier, serverID, userID string) (Permission, error) {
	query := `
		SELECT COALESCE(BIT_OR(r.permissions), 0) AS total_permissions
		FROM member_roles mr
		INNER JOIN roles r ON mr.role_id = r.id AND r.server_id = mr.server_id
		WHERE mr.server_id = $1 AND mr.user_id = $2
	`

	var totalPerms int64
	if err := db.QueryRowContext(ctx, query, serverID, userID).Scan(&totalPerms); err != nil {
		// COALESCE(BIT_OR(...), 0) always returns a row, so ErrNoRows is unreachable.
		// Any error here is a genuine database failure.
		return 0, err
	}

	return Permission(totalPerms), nil
}

// applyChannelOverrides applies channel-specific permission overrides (SBAC layer)
// to the RAW base; its Administrator bypass is therefore driven by raw bit 62.
// Applied in order (each step modifies the result of the previous):
// 1. Base permissions (from roles)
// 2. Role-specific allow (grant additional permissions)
// 3. Role-specific deny (revoke permissions)
// 4. User-specific allow (grant additional permissions, overrides role deny)
// 5. User-specific deny (highest priority, final authority)
func (r *Resolver) applyChannelOverrides(ctx context.Context, channelID, userID string, basePerms Permission) (Permission, error) {
	// Administrator bypass: channel overrides cannot restrict administrators
	if basePerms.Has(PermAdministrator) {
		return basePerms, nil
	}

	// Fetch all applicable overrides (user + user's roles)
	rows, err := readActorChannelOverrideRows(ctx, r.db, channelID, userID)
	if err != nil {
		return 0, err
	}

	// Apply overrides in order: base → role allow → role deny → user allow → user deny
	return foldChannelOverrideRows(rows).apply(basePerms), nil
}

// actorOverrideTargetPredicate is true for an override target that applies to
// member $2 on channel $1: the member themself, or a role they hold on the
// channel's server. The stored-row read and the candidate check share it
// verbatim, so a proposed row applies to the actor exactly when a stored one
// would. It is a compile-time constant concatenated into each query, like
// sbacChannelOverrideColumns, so it adds no dynamic-SQL surface.
const actorOverrideTargetPredicate = `(
		      (target_type = 'user' AND target_id = $2)
		      OR (target_type = 'role' AND target_id IN (
		          SELECT mr.role_id FROM member_roles mr
		          INNER JOIN channels c ON c.server_id = mr.server_id
		          INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
		          WHERE mr.user_id = $2 AND c.id = $1
		      ))
		  )`

// actorChannelOverrideRowsQuery reads every override row on channel $1 that
// applies to member $2.
const actorChannelOverrideRowsQuery = `
		SELECT target_type, target_id, allow, deny
		FROM channel_permission_overrides
		WHERE channel_id = $1
		  AND ` + actorOverrideTargetPredicate + `
		ORDER BY target_type DESC -- 'user' before 'role' (user overrides have priority)
	`

// candidateAppliesToActorQuery is true when the target ($3, $4) of a proposed
// row on channel $1 applies to member $2.
const candidateAppliesToActorQuery = `
		SELECT EXISTS (
			SELECT 1 FROM (VALUES ($3::varchar, $4::uuid)) AS candidate(target_type, target_id)
			WHERE ` + actorOverrideTargetPredicate + `
		)`

// overrideBits is one override row's allow and deny.
type overrideBits struct {
	allow, deny Permission
}

// channelOverrideRow is one stored channel override row that applies to a
// member. channel_permission_overrides is unique on (channel_id, target_type,
// target_id), so a target names at most one row on a channel.
type channelOverrideRow struct {
	targetType, targetID string
	bits                 overrideBits
}

// candidateOverride is the one channel override row a write proposes (#452
// §7.2): the row for targetType and targetID becomes *next, or is deleted when
// next is nil.
type candidateOverride struct {
	targetType string // "user" or "role"
	targetID   string
	next       *overrideBits
}

// readActorChannelOverrideRows reads the override rows on channelID that apply
// to userID, on q.
func readActorChannelOverrideRows(ctx context.Context, q rowsQuerier, channelID, userID string) ([]channelOverrideRow, error) {
	rows, err := q.QueryContext(ctx, actorChannelOverrideRowsQuery, channelID, userID)
	if err != nil {
		return nil, fmt.Errorf("read channel override rows: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	var out []channelOverrideRow
	for rows.Next() {
		var row channelOverrideRow
		if err := rows.Scan(&row.targetType, &row.targetID, &row.bits.allow, &row.bits.deny); err != nil {
			return nil, fmt.Errorf("scan channel override row: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate channel override rows: %w", err)
	}
	return out, nil
}

// foldChannelOverrideRows aggregates rows into the SBAC layer's four
// bitfields, as sbacChannelOverrideColumns does in SQL.
func foldChannelOverrideRows(rows []channelOverrideRow) channelOverrides {
	var o channelOverrides
	for _, row := range rows {
		if row.targetType == "user" {
			o.userAllow |= row.bits.allow
			o.userDeny |= row.bits.deny
		} else {
			o.roleAllow |= row.bits.allow
			o.roleDeny |= row.bits.deny
		}
	}
	return o
}

// withCandidateOverride returns stored with candidate in place of the row for
// its target: replaced by *candidate.next, or removed when next is nil. A
// target that does not apply to actorID leaves the set unchanged, because the
// write cannot move the actor's permissions. stored is not modified.
//
// Every stored row applies to the actor by construction, so a stored match
// settles applicability without a statement. Only a target with no stored row
// is asked through candidateAppliesToActorQuery, on the same q. Postgres prints
// a uuid in canonical lowercase form, which is what requestid.Canonical returns,
// so the stored match compares like for like.
func withCandidateOverride(
	ctx context.Context, q rowQuerier, channelID, actorID string, stored []channelOverrideRow, candidate *candidateOverride,
) ([]channelOverrideRow, error) {
	if candidate == nil {
		return stored, nil
	}
	if candidate.targetType != "user" && candidate.targetType != "role" {
		return nil, errors.New("invalid candidate override target type")
	}
	targetID, err := requestid.Canonical(candidate.targetID)
	if err != nil {
		return nil, fmt.Errorf("invalid candidate override target ID: %w", err)
	}

	proposed := make([]channelOverrideRow, 0, len(stored)+1)
	applies := false
	for _, row := range stored {
		if row.targetType == candidate.targetType && row.targetID == targetID {
			applies = true
			continue
		}
		proposed = append(proposed, row)
	}
	if !applies {
		if err := q.QueryRowContext(ctx, candidateAppliesToActorQuery, channelID, actorID, candidate.targetType, targetID).
			Scan(&applies); err != nil {
			return nil, fmt.Errorf("failed to check candidate override target: %w", err)
		}
	}
	if applies && candidate.next != nil {
		proposed = append(proposed, channelOverrideRow{targetType: candidate.targetType, targetID: targetID, bits: *candidate.next})
	}
	return proposed, nil
}

// InvalidateChannel clears cached permission entries for every user in a channel.
// It is a thin public passthrough to the cache's InvalidateChannel (cache.go), used by
// the voice package after a temporary-SBAC grant/revoke so that the next permission
// resolution reflects the changed override (#487).
func (r *Resolver) InvalidateChannel(ctx context.Context, serverID, channelID string) error {
	return r.cache.InvalidateChannel(ctx, serverID, channelID)
}

// InvalidateUser clears cached server and channel permissions for one user.
func (r *Resolver) InvalidateUser(ctx context.Context, serverID, userID string) error {
	return r.cache.Invalidate(ctx, serverID, userID)
}

// BumpUserPermissionGeneration makes every cached permission of userID, on
// every server, miss on its next read. Call it AFTER the commit that changed
// one of the user's permission inputs (an MFA factor, #3453): bumping before
// the commit lets a compute that reads the pre-commit state publish under the
// new generation.
//
// It retries the bump once, then falls back to deleting the user's generation
// and entries (DropUserGeneration). It returns an error only when all three
// fail; the caller logs it. The fallback must delete the generation, not only
// the entries: a step-up grace is stamped with the generation, so leaving it
// would let a grace taken before the change keep matching (Codex review of
// #3454). With the generation gone, a compute already in flight cannot publish
// a value anything will serve either, which narrows #3453's RS2 to a bump and
// fallback that both fail, or a Redis crash that loses the write.
func (r *Resolver) BumpUserPermissionGeneration(ctx context.Context, userID string) error {
	if r.cache == nil {
		return nil // nothing is cached, so nothing can be stale
	}
	return bumpWithFallback(ctx, userID, r.cache.BumpUser, r.cache.DropUserGeneration)
}

// BumpServerPermissionGeneration makes every cached permission on serverID
// miss on its next read. Call it AFTER the commit that changed a server-wide
// input (the MFA enforcement flag, #3453). Same retry, fallback and error
// contract as BumpUserPermissionGeneration.
func (r *Resolver) BumpServerPermissionGeneration(ctx context.Context, serverID string) error {
	if r.cache == nil {
		return nil // nothing is cached, so nothing can be stale
	}
	return bumpWithFallback(ctx, serverID, r.cache.BumpServer, r.cache.DropServerGeneration)
}

// permissionBumpTimeout bounds one bump with its retry and fallback.
const permissionBumpTimeout = 10 * time.Second

// bumpWithFallback runs detached from the caller's cancellation: the bump is a
// post-commit obligation, and a client that hangs up must not leave the cache
// serving the state that commit replaced. Detached is not unbounded — it gets
// its own deadline (the CompleteChannelAuthorityMutationWithRotations shape).
func bumpWithFallback(ctx context.Context, id string, bump, fallback func(context.Context, string) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), permissionBumpTimeout)
	defer cancel()
	err := bump(ctx, id)
	if err == nil {
		return nil
	}
	if err = bump(ctx, id); err == nil {
		return nil
	}
	if fallbackErr := fallback(ctx, id); fallbackErr != nil {
		return fmt.Errorf("bump permission generation: %w", errors.Join(err, fallbackErr))
	}
	return nil
}

// sbacChannelOverrideColumns is the SELECT column list, shared verbatim by the
// batched resolver and visibility queries, that aggregates the SBAC role/user
// allow/deny bitfields for a channel. Callers derive effective permissions from
// these four columns using the identical
// formula ((base | role_allow) & ~role_deny | user_allow) & ~user_deny, so the
// aggregation must stay byte-for-byte identical between them; keeping it in one
// constant guarantees the two queries can never silently drift apart.
//
// It is a compile-time string constant concatenated into each query (no fmt.Sprintf
// and no concatenation of runtime values), so it adds no dynamic-SQL surface and is
// not flagged by gosec G201/G202 or the concord-go-sql-sprintf semgrep rule.
const sbacChannelOverrideColumns = `
				COALESCE(BIT_OR(cpo.allow) FILTER (WHERE cpo.target_type = 'role'), 0) AS role_allow,
				COALESCE(BIT_OR(` + expandedChannelDenySQL + `)  FILTER (WHERE cpo.target_type = 'role'), 0) AS role_deny,
				COALESCE(BIT_OR(cpo.allow) FILTER (WHERE cpo.target_type = 'user'), 0) AS user_allow,
				COALESCE(BIT_OR(` + expandedChannelDenySQL + `)  FILTER (WHERE cpo.target_type = 'user'), 0) AS user_deny`

const batchChannelOverrideQuery = `
	WITH user_roles AS (
		SELECT mr.role_id
		FROM member_roles mr
		INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
		WHERE mr.server_id = $2 AND mr.user_id = $3
	)
	SELECT cpo.channel_id,` + sbacChannelOverrideColumns + `
	FROM channel_permission_overrides cpo
	WHERE cpo.channel_id = ANY($1::uuid[])
	  -- A channel from another server must not borrow $2's role overrides (#2869).
	  AND cpo.channel_id IN (SELECT id FROM channels WHERE server_id = $2)
	  AND (
	      (cpo.target_type = 'role' AND cpo.target_id IN (SELECT role_id FROM user_roles))
	      OR (cpo.target_type = 'user' AND cpo.target_id = $3)
	  )
	GROUP BY cpo.channel_id`

// categoryOverrideAggregateQuery is batchChannelOverrideQuery over
// category_permission_overrides for one category ($1), server ($2) and member
// ($3): the same server-qualified user_roles CTE (#2869), which covers @all
// because @all is an ordinary member_roles row, and the same target
// predicate. It is what a synced child resolves to before its type mask.
// With no GROUP BY it always returns one row.
const categoryOverrideAggregateQuery = `
	WITH user_roles AS (
		SELECT mr.role_id
		FROM member_roles mr
		INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
		WHERE mr.server_id = $2 AND mr.user_id = $3
	)
	SELECT` + sbacChannelOverrideColumns + `
	FROM category_permission_overrides cpo
	WHERE cpo.category_id = $1::uuid
	  -- A category of another server must not borrow $2's role overrides (#2869).
	  AND cpo.category_id IN (SELECT id FROM channel_groups WHERE server_id = $2)
	  AND (
	      (cpo.target_type = 'role' AND cpo.target_id IN (SELECT role_id FROM user_roles))
	      OR (cpo.target_type = 'user' AND cpo.target_id = $3)
	  )`

// GetVisibleChannelIDs returns a list of channel IDs that the user can view.
// Visibility is type-aware: text/bulletin channels require PermViewTextChannels,
// voice channels require PermViewVoiceChannels. This allows RBAC roles (and SBAC
// overrides) to independently control visibility for each channel type.
//
// Optimized to resolve visibility for ALL channels in a single SQL query,
// replicating the RBAC+SBAC resolution logic (base | role_allow &^ role_deny
// | user_allow &^ user_deny) in SQL rather than looping per-channel.
func (r *Resolver) GetVisibleChannelIDs(ctx context.Context, serverID, userID string) ([]string, error) {
	return r.visibleChannelIDs(ctx, r.db, serverID, userID, 0)
}

// GetVisibleChannelIDsTx is GetVisibleChannelIDs read on the caller's
// transaction. Every statement, the owner and administrator fast paths
// included, runs on tx, so a caller holding the server visibility lock reads
// visibility under that lock and needs no second pool connection.
func (r *Resolver) GetVisibleChannelIDsTx(ctx context.Context, tx *sql.Tx, serverID, userID string) ([]string, error) {
	if tx == nil {
		return nil, errors.New("visible channels transaction unavailable")
	}
	return r.visibleChannelIDs(ctx, tx, serverID, userID, 0)
}

// GetReadableChannelIDs returns the channel IDs in one server that the user can
// both SEE and read message history in: the type-appropriate view bit AND
// PermReadMessageHistory.
//
// The two bits are separately deniable and answer different questions. The view
// bit answers "does this channel exist for you" — the channel list — and a
// history denial must never take a channel out of it. PermReadMessageHistory
// answers "may you read what was said in it", and it is what every path that
// returns message content already enforces (messages.checkChannelAccess, message
// reactions, attachment delivery).
//
// Anything DERIVED from message content must resolve its channels through this
// method rather than GetVisibleChannelIDs. An unread count is such a derivation:
// polled, it is a live measure of message volume and timing, so serving one for a
// view-only channel hands a member a side channel on a channel they are forbidden
// to read (CWE-863).
func (r *Resolver) GetReadableChannelIDs(ctx context.Context, serverID, userID string) ([]string, error) {
	return r.visibleChannelIDs(ctx, r.db, serverID, userID, PermReadMessageHistory)
}

// visibleChannelIDs is the shared implementation of GetVisibleChannelIDs and
// GetReadableChannelIDs. alsoRequired is a bitfield of permissions a channel must
// grant IN ADDITION to the type-appropriate view bit; 0 means plain visibility.
//
// alsoRequired is folded into the per-type required mask in Go rather than added
// as a second SQL predicate, so the query keeps one shape for every caller: a
// channel qualifies when its effective permissions contain EVERY bit of the
// required mask. With alsoRequired == 0 the mask is a single view bit and the test
// is equivalent to the "view bit is set" test it generalizes.
func (r *Resolver) visibleChannelIDs(
	ctx context.Context, q rowsQuerier, serverID, userID string, alsoRequired Permission,
) ([]string, error) {
	// Membership gate: non-members see nothing, even if stale overrides exist
	var isMember bool
	if err := q.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID).Scan(&isMember); err != nil {
		return nil, fmt.Errorf("failed to check membership: %w", err)
	}
	if !isMember {
		return []string{}, nil
	}

	// Fast path: server owner sees everything.
	//
	// The owner bypasses alsoRequired too, and must: resolveServerPermissions
	// short-circuits an owner to OwnerPermissions before SBAC is consulted, so the
	// per-request check an extra bit stands in for (HasPermission) grants it
	// regardless of any override. Withholding it here would only make this
	// resolver disagree with the endpoints it feeds.
	var ownerID string
	if err := q.QueryRowContext(ctx, `SELECT owner_id FROM servers WHERE id = $1`, serverID).Scan(&ownerID); err != nil {
		readErr := ownerReadError(err)
		if errors.Is(readErr, ErrNotMember) {
			return []string{}, nil // the non-member answer above: see ownerReadError
		}
		return nil, readErr
	}
	if ownerID == userID {
		return getAllChannelIDs(ctx, q, serverID)
	}

	// Compute base role permissions (single query, same as computeRolePermissions,
	// including its server-qualifying join predicate -- see that function's comment)
	var basePerms int64
	roleQuery := `
		SELECT COALESCE(BIT_OR(r.permissions), 0)
		FROM member_roles mr
		INNER JOIN roles r ON mr.role_id = r.id AND r.server_id = mr.server_id
		WHERE mr.server_id = $1 AND mr.user_id = $2
	`
	if err := q.QueryRowContext(ctx, roleQuery, serverID, userID).Scan(&basePerms); err != nil {
		return nil, fmt.Errorf("failed to compute role permissions: %w", err)
	}

	// Fast path: administrators see everything (SBAC cannot restrict them), and
	// for the same reason they bypass alsoRequired — applyChannelOverrides returns
	// early for an administrator and Permission.Has reports true for every bit once
	// PermAdministrator is set.
	if Permission(basePerms).Has(PermAdministrator) {
		return getAllChannelIDs(ctx, q, serverID)
	}

	// Single query: for each channel, compute effective permissions with SBAC
	// overrides, then check the appropriate view permission bit based on channel type.
	//
	// The SBAC resolution mirrors applyChannelOverrides exactly:
	//   effective = ((base | role_allow) & ~role_deny | user_allow) & ~user_deny
	//
	// Required-mask mapping ($4/$5 are the type-appropriate view bit OR'd with
	// alsoRequired, combined in Go so the SQL carries one predicate shape):
	//   text, bulletin → PermViewTextChannels | alsoRequired ($4)
	//   voice          → PermViewVoiceChannels | alsoRequired ($5)
	//
	// Each channel is decided by its authority row p: its voice channel for a
	// linked chat, else itself (#467). Overrides and the type come from p, so a
	// linked chat checks bit 9 on its voice channel exactly as T does. The join
	// is inner, so a chat linked to anything but a voice channel of the same
	// server is hidden (D15).
	query := `
		WITH user_roles AS (
			SELECT mr.role_id
			FROM member_roles mr
			INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
			WHERE mr.server_id = $1 AND mr.user_id = $2
		),
		channel_overrides AS (
			SELECT
				cpo.channel_id,` + sbacChannelOverrideColumns + `
			FROM channel_permission_overrides cpo
			WHERE cpo.channel_id IN (SELECT id FROM channels WHERE server_id = $1)
			  AND (
			      (cpo.target_type = 'role' AND cpo.target_id IN (SELECT role_id FROM user_roles))
			      OR (cpo.target_type = 'user' AND cpo.target_id = $2)
			  )
			GROUP BY cpo.channel_id
		)
		SELECT c.id
		FROM channels c
		JOIN channels p
		  ON p.id = COALESCE(c.linked_voice_channel_id, c.id)
		 AND p.server_id = c.server_id
		 AND (c.linked_voice_channel_id IS NULL OR p.type = 'voice')
		LEFT JOIN channel_overrides co ON co.channel_id = p.id
		WHERE c.server_id = $1
		  AND c.type IN ('text', 'bulletin', 'voice')
		  AND p.type IN ('text', 'bulletin', 'voice')
		  AND (
		    -- Compute effective permissions via SBAC bitfield math
		    (
		      (
		        ($3::bigint | COALESCE(co.role_allow, 0)) & ~COALESCE(co.role_deny, 0)
		        | COALESCE(co.user_allow, 0)
		      ) & ~COALESCE(co.user_deny, 0)
		    ) &
		    -- Keep only the bits this channel type requires...
		    CASE WHEN p.type = 'voice' THEN $5::bigint ELSE $4::bigint END
		    -- ...and require ALL of them, not merely one: the mask carries the
		    -- type-appropriate view bit plus any caller-supplied extra bits, so a
		    -- channel granting the view bit but not the extra one is excluded.
		    = CASE WHEN p.type = 'voice' THEN $5::bigint ELSE $4::bigint END
		  )
	`

	return queryChannelIDs(ctx, q, "failed to query visible channels", query,
		serverID, userID, basePerms,
		int64(PermViewTextChannels|alsoRequired), int64(PermViewVoiceChannels|alsoRequired))
}

// GetAllVisibleChannelIDs returns every channel ID the user can view across all
// servers they belong to, resolving visibility in a single SQL round-trip.
//
// This is the cross-server counterpart to GetVisibleChannelIDs. Calling
// GetVisibleChannelIDs once per server issues 1+N queries (and up to ~4 per
// server internally), which regresses hot paths like GetServerUnreadStatus for
// users in many servers. This query folds membership, the owner/administrator
// fast paths, and the per-channel SBAC bitfield math into one statement, using
// the exact same resolution rules:
//
//	effective = ((base | role_allow) & ~role_deny | user_allow) & ~user_deny
//
// A channel is visible when the caller owns the server, is an administrator of
// it, or the effective permissions include the type-appropriate view bit
// (PermViewTextChannels for text/bulletin, PermViewVoiceChannels for voice).
func (r *Resolver) GetAllVisibleChannelIDs(ctx context.Context, userID string) ([]string, error) {
	return r.allVisibleChannelIDs(ctx, userID, 0)
}

// GetAllReadableChannelIDs is the cross-server counterpart to
// GetReadableChannelIDs: every channel the user can both see AND read message
// history in, across all their servers, in one round-trip. See
// GetReadableChannelIDs for why the two permissions must not be conflated.
func (r *Resolver) GetAllReadableChannelIDs(ctx context.Context, userID string) ([]string, error) {
	return r.allVisibleChannelIDs(ctx, userID, PermReadMessageHistory)
}

// allVisibleChannelIDs is the shared implementation of GetAllVisibleChannelIDs
// and GetAllReadableChannelIDs. alsoRequired carries the same meaning as in
// visibleChannelIDs — extra bits a channel must grant on top of the
// type-appropriate view bit — and is folded into the per-type required mask in
// Go, so the two resolvers stay predicate-for-predicate identical.
func (r *Resolver) allVisibleChannelIDs(ctx context.Context, userID string, alsoRequired Permission) ([]string, error) {
	// One statement across every server the user is a member of:
	//   - memberships: gates results to the user's servers (non-members see nothing)
	//   - base_perms:  BIT_OR of the user's role permissions per server (owner/admin fast paths)
	//   - user_roles / channel_overrides: SBAC allow/deny bitfields for the user's roles + user,
	//     with role overrides scoped to the channel's server (a role the user holds in one server
	//     must not satisfy an override on a channel in another server)
	// The final predicate mirrors GetVisibleChannelIDs: owner OR administrator OR
	// the SBAC effective permissions include the type-appropriate view bit.
	query := `
		WITH memberships AS (
			SELECT server_id
			FROM server_members
			WHERE user_id = $1
		),
		user_roles AS (
			SELECT mr.role_id, mr.server_id
			FROM member_roles mr
			INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
			WHERE mr.user_id = $1
		),
		-- This CTE spans EVERY server the user is in and groups by mr.server_id, so
		-- an unqualified join would OR a foreign role's bits into the wrong server's
		-- row -- the multi-server analogue of the scoping the channel_overrides CTE
		-- below already documents for role overrides (#2869).
		base_perms AS (
			SELECT mr.server_id,
				COALESCE(BIT_OR(r.permissions), 0) AS perms
			FROM member_roles mr
			INNER JOIN roles r ON mr.role_id = r.id AND r.server_id = mr.server_id
			WHERE mr.user_id = $1
			GROUP BY mr.server_id
		),
		channel_overrides AS (
			SELECT
				cpo.channel_id,` + sbacChannelOverrideColumns + `
			FROM channel_permission_overrides cpo
			JOIN channels ch ON ch.id = cpo.channel_id
			WHERE (
				-- Role overrides apply only when the targeted role belongs to the same
				-- server as the channel. user_roles spans every server the user is in,
				-- so without this server scoping a role the user holds in server X could
				-- satisfy an override on a channel in server Y (target_id is only
				-- UUID-validated), diverging from the per-server resolver which scopes
				-- role overrides to the channel's server.
				(cpo.target_type = 'role' AND cpo.target_id IN (
					SELECT ur.role_id FROM user_roles ur WHERE ur.server_id = ch.server_id
				))
				OR (cpo.target_type = 'user' AND cpo.target_id = $1)
			)
			GROUP BY cpo.channel_id
		)
		SELECT c.id
		FROM channels c
		-- The authority row, as in visibleChannelIDs (#467). The join is inner and
		-- applies to every arm below, so the owner and administrator fast paths
		-- skip a chat linked to anything but a voice channel of its server (D15).
		INNER JOIN channels p
			ON p.id = COALESCE(c.linked_voice_channel_id, c.id)
			AND p.server_id = c.server_id
			AND (c.linked_voice_channel_id IS NULL OR p.type = 'voice')
		INNER JOIN memberships m ON m.server_id = c.server_id
		INNER JOIN servers s ON s.id = c.server_id
		LEFT JOIN base_perms bp ON bp.server_id = c.server_id
		LEFT JOIN channel_overrides co ON co.channel_id = p.id
		WHERE c.type IN ('text', 'bulletin', 'voice')
		  AND p.type IN ('text', 'bulletin', 'voice')
		  AND (
			-- Owner fast path: owner sees every channel. As in visibleChannelIDs this
			-- bypasses alsoRequired, because resolveServerPermissions grants an owner
			-- OwnerPermissions before SBAC is consulted.
			s.owner_id = $1
			-- Administrator fast path: SBAC cannot restrict administrators, and
			-- Permission.Has reports true for every bit once PermAdministrator is set.
			OR (COALESCE(bp.perms, 0) & $2::bigint) != 0
			-- Otherwise: per-channel SBAC bitfield math against the required mask,
			-- which must be satisfied in FULL ($3/$4 carry the type-appropriate view
			-- bit OR'd with alsoRequired).
			OR (
				(
					(
						(COALESCE(bp.perms, 0) | COALESCE(co.role_allow, 0)) & ~COALESCE(co.role_deny, 0)
						| COALESCE(co.user_allow, 0)
					) & ~COALESCE(co.user_deny, 0)
				) &
				CASE WHEN p.type = 'voice' THEN $4::bigint ELSE $3::bigint END
				= CASE WHEN p.type = 'voice' THEN $4::bigint ELSE $3::bigint END
			)
		  )
	`

	return queryChannelIDs(ctx, r.db, "failed to query all visible channels", query,
		userID, int64(PermAdministrator),
		int64(PermViewTextChannels|alsoRequired), int64(PermViewVoiceChannels|alsoRequired))
}

// getAllChannelIDs returns all channel IDs for a server (used for owner/admin
// fast path). It skips a chat linked to anything but a voice channel of the
// server, which every Go entry point refuses even for the owner (#467, D15).
func getAllChannelIDs(ctx context.Context, q rowsQuerier, serverID string) ([]string, error) {
	return queryChannelIDs(ctx, q, "failed to query channels", `
		SELECT c.id
		FROM channels c
		JOIN channels p
		  ON p.id = COALESCE(c.linked_voice_channel_id, c.id)
		 AND p.server_id = c.server_id
		 AND (c.linked_voice_channel_id IS NULL OR p.type = 'voice')
		WHERE c.server_id = $1
		  AND c.type IN ('text', 'bulletin', 'voice')
		  AND p.type IN ('text', 'bulletin', 'voice')`, serverID)
}

// queryChannelIDs runs a query whose rows each carry a single channel-id column and
// collects them into a slice, wrapping any query error with wrapMsg. A nil result is
// normalized to a non-nil empty slice so callers can return it directly. The channel
// visibility resolvers (GetVisibleChannelIDs, GetAllVisibleChannelIDs) and the
// owner/admin fast path (getAllChannelIDs) share this so the row-scan/collect
// boilerplate lives in exactly one place.
//
// query is always a caller-supplied constant SQL string with values bound as
// positional parameters (never interpolated), so this introduces no dynamic-SQL
// surface for gosec G201/G202.
func queryChannelIDs(ctx context.Context, q rowsQuerier, wrapMsg, query string, args ...interface{}) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", wrapMsg, err)
	}
	defer rows.Close() //nolint:errcheck

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if ids == nil {
		ids = []string{}
	}
	return ids, nil
}

// CheckHierarchy verifies that actorID has a higher role position than targetID
// Used to enforce "you can only kick/ban users with lower roles than you"
// Returns nil if actor outranks target, ErrHierarchyViolation otherwise
//
// Bypass rules (checked before position comparison):
//   - Server owner always outranks everyone (owner gets permissions via owner-id bypass, not via roles)
//   - Users with PermAdministrator outrank every non-owner, other administrators
//     included - position is not consulted, so a lower-positioned administrator
//     may moderate a higher one (recorded as intended in #3407)
func (r *Resolver) CheckHierarchy(ctx context.Context, serverID, actorID, targetID string) error {
	return r.checkHierarchy(ctx, r.db, serverID, actorID, targetID)
}

// CheckHierarchyTx verifies hierarchy through a caller-supplied transaction.
// It reads and publishes no cache entry, so an authorization decision shares
// the caller's serialization with the write it permits.
func (r *Resolver) CheckHierarchyTx(ctx context.Context, q rowQuerier, serverID, actorID, targetID string) error {
	return r.checkHierarchy(ctx, q, serverID, actorID, targetID)
}

// hierarchyPositionsCTE names the highest role position of the actor ($2) as
// actor_max and of the target ($3) as target_max in server $1. Each join is
// server-qualified, and a member with no role row counts as position 0.
// checkHierarchy compares the two with >, VoiceRankTx with >=.
const hierarchyPositionsCTE = `
		WITH actor_max AS (
			SELECT COALESCE(MAX(r.position), 0) AS pos
			FROM member_roles mr
			INNER JOIN roles r ON mr.role_id = r.id AND r.server_id = mr.server_id
			WHERE mr.server_id = $1 AND mr.user_id = $2
		),
		target_max AS (
			SELECT COALESCE(MAX(r.position), 0) AS pos
			FROM member_roles mr
			INNER JOIN roles r ON mr.role_id = r.id AND r.server_id = mr.server_id
			WHERE mr.server_id = $1 AND mr.user_id = $3
		)`

func (r *Resolver) checkHierarchy(ctx context.Context, q rowQuerier, serverID, actorID, targetID string) error {
	serverID, actorID, _, err := canonicalPermissionIDs(serverID, actorID, "")
	if err != nil {
		return fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}
	targetID, err = requestid.Canonical(targetID)
	if err != nil {
		return fmt.Errorf(errMsgHierarchyCheckFailed, fmt.Errorf("invalid target ID: %w", err))
	}
	// Server owner bypasses hierarchy — owner can moderate anyone
	var ownerID string
	if err := q.QueryRowContext(ctx, `SELECT owner_id FROM servers WHERE id = $1`, serverID).Scan(&ownerID); err != nil {
		return fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}
	ownerID, err = requestid.Canonical(ownerID)
	if err != nil {
		return fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}
	if actorID == ownerID {
		return nil // Owner outranks everyone
	}

	// Check if actor has PermAdministrator (bypasses position-based hierarchy)
	actorPerms, err := r.computeRolePermissions(ctx, q, serverID, actorID)
	if err != nil {
		return fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}
	if actorPerms.Has(PermAdministrator) {
		// Administrator bypasses hierarchy unless target is also owner
		if targetID == ownerID {
			return ErrHierarchyViolation // Cannot moderate the server owner
		}
		return nil
	}

	// Owner is immune to moderation by non-owners (position comparison could
	// incorrectly allow this since owners may only have the @all role at position 0)
	if targetID == ownerID {
		return ErrHierarchyViolation
	}

	// Fall back to position-based comparison for non-owner, non-admin actors
	query := hierarchyPositionsCTE + `
		SELECT actor_max.pos > target_max.pos AS can_modify
		FROM actor_max, target_max
	`

	var canModify bool
	if err := q.QueryRowContext(ctx, query, serverID, actorID, targetID).Scan(&canModify); err != nil {
		return fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}

	if !canModify {
		return ErrHierarchyViolation
	}

	return nil
}
