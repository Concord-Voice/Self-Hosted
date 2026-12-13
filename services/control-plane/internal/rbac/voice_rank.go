package rbac

// VoiceRankTx is the voice-local rank (voice any-rank, D-P8). It answers whether
// an actor reaches a target for a voice action, with equal-or-lower reach: a
// member reaches every member whose highest role position is at or below their
// own, a peer at the same position included. checkHierarchy answers the
// stricter question of whether the actor strictly outranks the target; kick,
// ban, timeout and the role routes keep using checkHierarchy.

import (
	"context"
	"errors"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
)

// VoiceRank is where a target stands relative to an actor for a voice action.
// The zero value is invalid: VoiceRankTx returns it only with a non-nil error.
type VoiceRank uint8

const (
	// RankAtOrAbove means the actor reaches the target: the actor owns the
	// server, holds Administrator and the target is not the owner, or holds a
	// highest role position at or above the target's.
	RankAtOrAbove VoiceRank = iota + 1
	// RankBelow means the actor does not reach the target: the target owns the
	// server, or holds a higher role position than the actor.
	RankBelow
	// RankSelf means the actor is the target and neither owns the server nor
	// holds Administrator; for those two, acting on themselves is RankAtOrAbove.
	RankSelf
)

// voiceRankQuery is checkHierarchy's position comparison with >= in place of >,
// so a target at the actor's own highest position is within reach.
const voiceRankQuery = hierarchyPositionsCTE + `
		SELECT actor_max.pos >= target_max.pos AS at_or_above
		FROM actor_max, target_max
	`

// VoiceRank is VoiceRankTx on the pool.
func (r *Resolver) VoiceRank(ctx context.Context, serverID, actorID, targetID string) (VoiceRank, error) {
	return r.VoiceRankTx(ctx, r.db, serverID, actorID, targetID)
}

// VoiceRankTx ranks targetID against actorID in serverID and runs every read on
// q, so the rank shares the caller's transaction. The steps run in this order
// (D-P8):
//  1. The actor owns the server: RankAtOrAbove.
//  2. The actor's raw role permissions carry Administrator (bit 62): RankBelow
//     when the target owns the server, otherwise RankAtOrAbove.
//  3. The actor is the target: RankSelf.
//  4. The target owns the server: RankBelow.
//  5. RankAtOrAbove when the actor's highest server-qualified role position is
//     at or above the target's, otherwise RankBelow.
//
// Every error comes with the zero VoiceRank.
func (r *Resolver) VoiceRankTx(ctx context.Context, q rowQuerier, serverID, actorID, targetID string) (VoiceRank, error) {
	// canonicalPermissionIDs passes an empty third ID through, because a
	// channel is optional there. A target is required.
	if targetID == "" {
		return 0, fmt.Errorf(errMsgHierarchyCheckFailed, errors.New("invalid target ID: empty"))
	}
	serverID, actorID, targetID, err := canonicalPermissionIDs(serverID, actorID, targetID)
	if err != nil {
		return 0, fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}

	var ownerID string
	err = q.QueryRowContext(ctx, `SELECT owner_id FROM servers WHERE id = $1`, serverID).Scan(&ownerID)
	if err != nil {
		return 0, fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}
	ownerID, err = requestid.Canonical(ownerID)
	if err != nil {
		return 0, fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}
	if actorID == ownerID {
		return RankAtOrAbove, nil
	}

	actorPerms, err := RawRolePermissions(ctx, q, serverID, actorID)
	if err != nil {
		return 0, fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}
	if actorPerms.Has(PermAdministrator) {
		if targetID == ownerID {
			return RankBelow, nil
		}
		return RankAtOrAbove, nil
	}

	if actorID == targetID {
		return RankSelf, nil
	}
	if targetID == ownerID {
		return RankBelow, nil
	}

	var atOrAbove bool
	if err = q.QueryRowContext(ctx, voiceRankQuery, serverID, actorID, targetID).Scan(&atOrAbove); err != nil {
		return 0, fmt.Errorf(errMsgHierarchyCheckFailed, err)
	}
	if atOrAbove {
		return RankAtOrAbove, nil
	}
	return RankBelow, nil
}
