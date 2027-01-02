package rbac

import (
	"context"
	"database/sql"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
)

// FilterVisibleUserIDsForChannelFresh returns the candidate users who can
// currently view one exact channel. It bypasses the permission cache and
// resolves membership, owner/administrator bypasses, role permissions, and
// role/user SBAC overrides in one fresh database query.
func (r *Resolver) FilterVisibleUserIDsForChannelFresh(
	ctx context.Context,
	serverID, channelID string,
	candidateUserIDs []string,
) (viewerIDs []string, returnErr error) {
	return channelperm.FilterUsers(ctx, r.db, serverID, channelID, candidateUserIDs, 0)
}

// FilterReadableUserIDsForChannelFresh returns the candidate users who can
// currently view one exact channel and hold PermReadMessageHistory.
func (r *Resolver) FilterReadableUserIDsForChannelFresh(
	ctx context.Context,
	serverID, channelID string,
	candidateUserIDs []string,
) ([]string, error) {
	return channelperm.FilterUsers(ctx, r.db, serverID, channelID, candidateUserIDs, channelperm.ReadMessageHistory)
}

// VisibleChannelIDsForUsersFresh returns, for each candidate user who is a
// member of serverID, the subset of channelIDs that user can currently view.
func (r *Resolver) VisibleChannelIDsForUsersFresh(
	ctx context.Context,
	serverID string,
	userIDs, channelIDs []string,
) (map[string][]string, error) {
	return channelperm.VisibleChannels(ctx, r.db, serverID, userIDs, channelIDs)
}

// AllVisibleUserIDsForChannelFresh returns every member of serverID who can
// currently view channelID (including linked voice chat authority and SBAC
// overrides), bypassing the permission cache.
func (r *Resolver) AllVisibleUserIDsForChannelFresh(
	ctx context.Context,
	serverID, channelID string,
) ([]string, error) {
	return channelperm.AllViewers(ctx, r.db, serverID, channelID)
}

// FilterVisibleUserIDsForChannelTx is the transaction-bound variant for a
// channel being created or updated in the caller's transaction.
func (r *Resolver) FilterVisibleUserIDsForChannelTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID, channelID string,
	candidateUserIDs []string,
) (viewerIDs []string, returnErr error) {
	return channelperm.FilterUsers(ctx, tx, serverID, channelID, candidateUserIDs, 0)
}

// ChannelCandidates pairs one channel with the candidate users whose
// visibility should be filtered in batch.
type ChannelCandidates = channelperm.ChannelCandidates

// FilterVisibleUserIDsForChannelsTx filters candidate visibility for a batch of
// channels inside tx using one shared SQL predicate.
func (r *Resolver) FilterVisibleUserIDsForChannelsTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	in []ChannelCandidates,
) (map[string][]string, error) {
	return channelperm.FilterUsersByChannels(ctx, tx, serverID, in)
}

// CanDistributeChannelKeyTx reports whether one current channel viewer can
// serve as the sole writer for an incomplete initial key distribution.
func (r *Resolver) CanDistributeChannelKeyTx(ctx context.Context, tx *sql.Tx, serverID, channelID, userID string) (bool, error) {
	viewers, err := r.FilterVisibleUserIDsForChannelTx(ctx, tx, serverID, channelID, []string{userID})
	return len(viewers) == 1, err
}

type channelViewerQueryer = channelperm.Queryer

func filterVisibleUserIDsForChannel(
	ctx context.Context,
	queryer channelViewerQueryer,
	serverID, channelID string,
	candidateUserIDs []string,
) ([]string, error) {
	return channelperm.FilterUsers(ctx, queryer, serverID, channelID, candidateUserIDs, 0)
}
