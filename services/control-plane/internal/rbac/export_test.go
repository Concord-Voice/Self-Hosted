package rbac

import "database/sql"

// SetAuthorityCommitForTest injects an acknowledgement-lost commit for an
// external integration test while leaving production construction unchanged.
func SetAuthorityCommitForTest(h *Handler, commit func(*sql.Tx) error) {
	h.authorityCommit = commit
}

// SetSyncedCategoryPreflightForTest observes the category child-set read before
// the visibility lock is acquired, making a set-race regression deterministic.
func SetSyncedCategoryPreflightForTest(h *Handler, observe func()) {
	h.syncedCategoryPreflight = observe
}

// SetChannelKeyAuthorityPreflightForTest runs observe after each attempt's
// preflight read in withServerChannelKeyAuthorityMutation, before the
// visibility lock, so a test can change the channel set and force the retry.
func SetChannelKeyAuthorityPreflightForTest(h *Handler, observe func()) {
	h.channelKeyAuthorityPreflight = observe
}

// SkipLinkedChatPoolStageForTest skips the pool stage of the linked voice chat
// refusal (#467) on the upsert, the delete and the sync enable, so a test
// proves the stage under the channel row lock refuses on its own.
func SkipLinkedChatPoolStageForTest(h *Handler) {
	h.skipLinkedChatPoolStage = true
}

// UnsyncedChannelAnyRankTx lets the external integration test call the
// own-rows read, which production code uses only inside this package.
var UnsyncedChannelAnyRankTx = unsyncedChannelAnyRankTx

// SetAfterComputeForTest installs a hook that runs immediately after a
// cache-publishing compute returns (HasPermission, GetEffectivePermissions,
// ResolveEffectivePermissionsFresh), before its cache.Set (#3453 I-3).
func SetAfterComputeForTest(r *Resolver, fn func()) {
	r.afterCompute = fn
}
