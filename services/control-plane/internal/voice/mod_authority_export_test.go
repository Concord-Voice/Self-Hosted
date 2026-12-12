package voice

import (
	"context"
	"database/sql"
	"math"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voicecommand"
	"github.com/gin-gonic/gin"
)

// ErrVoiceModPermissionForTest exposes the permission sentinel.
var ErrVoiceModPermissionForTest = errVoiceModPermission

// ErrVoiceModHierarchyForTest exposes the hierarchy sentinel.
var ErrVoiceModHierarchyForTest = errVoiceModHierarchy

// ErrVoiceModZeroPermissionForTest exposes the zero-permission guard sentinel.
var ErrVoiceModZeroPermissionForTest = errVoiceModZeroPermission

// ErrVoiceModActorNotMemberForTest exposes the not-member sentinel.
var ErrVoiceModActorNotMemberForTest = errVoiceModActorNotMember

// VoiceModFailureClassForTest exposes the failure_class a failed read logs.
func VoiceModFailureClassForTest(err error, fallback string) string {
	return voiceModFailureClass(err, fallback)
}

// NewVoiceModReadErrorForTest builds a failed read carrying its class.
func NewVoiceModReadErrorForTest(class string, err error) error {
	return voiceModReadError{class, err}
}

func FindVoiceChannelsTxForTest(ctx context.Context, tx *sql.Tx, serverID, targetID string) ([]string, error) {
	return findVoiceChannelsTx(ctx, tx, serverID, targetID)
}

func AuthorizeMoveDestinationTxForTest(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, destID string,
	selfMove bool, need rbac.Permission,
) (perms rbac.Permission, actorAdmin bool, err error) {
	return authorizeMoveDestinationTx(ctx, tx, r, voiceActor{serverID: serverID, userID: actorID}, destID, selfMove, need)
}

func RevalidateVoiceMoveAuthorityTxForTest(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, targetID, sourceID, destID string,
) error {
	_, err := revalidateVoiceMoveAuthorityTx(ctx, tx, r, voiceActor{serverID: serverID, userID: actorID}, targetID, sourceID, destID)
	return err
}

func AuthorizeMoveSourcesTxForTest(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string, need rbac.Permission, sources []string,
) ([]string, error) {
	return authorizeMoveSourcesTx(ctx, tx, r, serverID, actorID, need, sources)
}

func FilterAuthorizedSessionSpecsTxForTest(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string,
	parent, need rbac.Permission, specs []voicecommand.CommandSpec,
) ([]voicecommand.CommandSpec, error) {
	return filterAuthorizedSessionSpecsTx(ctx, tx, r, voiceActor{serverID: serverID, userID: actorID}, parent, need, specs)
}

func RequireActorVoiceChannelPermTxForTest(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, channelID string, parent, need rbac.Permission,
) error {
	return requireActorVoiceChannelPermTx(ctx, tx, r, voiceActor{serverID: serverID, userID: actorID}, channelID, parent, need)
}

func VoiceNeedForTest(rank rbac.VoiceRank, parent, sub rbac.Permission) (rbac.Permission, error) {
	return voiceNeed(rank, parent, sub)
}

func VoiceChannelHasAllForTest(p, need rbac.Permission, actorAdmin bool) bool {
	return voiceChannelHasAll(p, need, actorAdmin)
}

func MayHoldVoicePermSomewhereForTest(
	ctx context.Context, db *sql.DB, serverID, actorID string, bits rbac.Permission,
) (bool, error) {
	return mayHoldVoicePermSomewhere(ctx, db, serverID, actorID, bits)
}

// Voice moderation scopes, as the int AuthorizeVoiceModWithForTest and
// RevalidateVoiceModAuthorityTxForTest take.
const (
	ScopeSessionForTest    = int(scopeSession)
	ScopeServerForTest     = int(scopeServer)
	ScopeMoveForTest       = int(scopeMove)
	ScopeDisconnectForTest = int(scopeDisconnect)
	ScopeRevokeForTest     = int(scopeRevoke)
)

// voiceModScopeForTest converts a test's scope; a value outside uint8 is the
// zero, unknown scope.
func voiceModScopeForTest(scope int) voiceModScope {
	if scope < 0 || scope > math.MaxUint8 {
		return 0
	}
	return voiceModScope(scope)
}

// AuthorizeVoiceModWithForTest runs the preamble and reports (self, targetID, ok).
func AuthorizeVoiceModWithForTest(
	h *Handler, c *gin.Context, parent, sub rbac.Permission, scope int, allowSelf bool,
) (self bool, targetID string, ok bool) {
	mod := h.authorizeVoiceModWith(c, voiceModPreamble{
		parent: parent, sub: sub, scope: voiceModScopeForTest(scope), allowSelf: allowSelf,
	})
	if mod == nil {
		return false, "", false
	}
	return mod.self, mod.targetID, true
}

// VoiceModRevalidationForTest is what revalidateVoiceModAuthorityTx left in
// the route's context.
type VoiceModRevalidationForTest struct {
	Rank          rbac.VoiceRank
	Need          rbac.Permission
	TargetIsOwner bool
}

// RevalidateVoiceModAuthorityTxForTest runs revalidateVoiceModAuthorityTx for
// a route of the given scope and reports the rank, need and owner it set.
func RevalidateVoiceModAuthorityTxForTest(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, targetID string,
	parent, sub rbac.Permission, scope int,
) (VoiceModRevalidationForTest, error) {
	mod := &voiceModContext{serverID: serverID, targetID: targetID, parent: parent, sub: sub, scope: voiceModScopeForTest(scope)}
	err := revalidateVoiceModAuthorityTx(ctx, tx, r, mod, actorID)
	return VoiceModRevalidationForTest{Rank: mod.rank, Need: mod.need, TargetIsOwner: mod.targetIsOwner}, err
}

// RefuseVisibleChannelDenyTxForTest runs refuseVisibleChannelDenyTx.
func RefuseVisibleChannelDenyTxForTest(
	ctx context.Context, h *Handler, tx *sql.Tx, serverID, actorID, targetID string, parent, need rbac.Permission,
) ([]string, error) {
	return h.refuseVisibleChannelDenyTx(ctx, tx, serverID, actorID, targetID, parent, need)
}

func TargetIsServerOwnerTxForTest(ctx context.Context, tx *sql.Tx, serverID, targetID string) (bool, error) {
	return targetIsServerOwnerTx(ctx, tx, serverID, targetID)
}
