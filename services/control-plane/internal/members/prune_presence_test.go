package members

// SetPrunePresenceForTest supplies a deterministic public-presence guard for
// tests that exercise the real PostgreSQL removal path from members_test.
func (h *Handler) SetPrunePresenceForTest(guard prunePresenceGuard) {
	h.prunePresence = guard
}
