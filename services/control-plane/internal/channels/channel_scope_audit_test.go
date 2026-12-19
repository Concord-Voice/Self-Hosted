//go:build integration

package channels_test

// #477 re-review round 3: the channel audit rows' metadata, the pooled
// refusal's read-failure fall-through, equal work on a group-move refusal, and
// the UPDATE failure's logged 500.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
)

// scopeOrdinaryUpdateFragment is the ordinary (no group move) UPDATE of
// UpdateChannel; the synced path's UPDATE sets group_id after the tier.
const scopeOrdinaryUpdateFragment = "is_nsfw = $3, emoji = $4, audio_quality_tier = $5, updated_at = NOW()"

func scopeAuditMetadata(t *testing.T, ts *testhelpers.TestServer, channelID, action, key string) string {
	t.Helper()
	var value string
	require.NoError(t, ts.DB.QueryRow(`SELECT COALESCE(metadata->>$3, '<absent>') FROM audit_log
		WHERE target_id = $1 AND action = $2 ORDER BY created_at DESC LIMIT 1`, channelID, action, key).Scan(&value))
	return value
}

// The channel audit rows carry what changed (round 3 C5, C6, C7): PATCH
// records changed_fields, the sorted names of the fields that differ from the
// locked row, DELETE the linked text channels its DELETE cascaded to, and the
// expiration change its row; every row names its authority from the one set
// server | channel_delegate | unknown. No row carries a channel value (name,
// emoji), since View Audit Log alone reads them. Kills: changed_fields taken
// from the request (it would list type), unsorted, or carrying values; the
// cascade ids missing or the deleted name recorded; the expiration row
// missing; or the old "channel" value.
func TestChannelChange_AuditRowsCarryChangesAndCascade(t *testing.T) {
	ts := setupTS(t)
	f := newScopeFixture(t, ts)

	rename := map[string]any{"name": "audited-rename", "type": "text", "emoji": "auditmoji"}
	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, rename, f.allowOnly)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, "channel_delegate", scopeAuditAuthority(t, ts, f.channelID, "channel_updated"))
	assert.JSONEq(t, `["emoji","name"]`, scopeAuditMetadata(t, ts, f.channelID, "channel_updated", "changed_fields"))
	var raw string
	require.NoError(t, ts.DB.QueryRow(`SELECT metadata::text FROM audit_log WHERE target_id = $1 AND action = 'channel_updated'
		ORDER BY created_at DESC LIMIT 1`, f.channelID).Scan(&raw))
	for _, value := range []string{"audited-rename", "auditmoji", "gated"} {
		assert.NotContains(t, raw, value, "the row carries no channel value")
	}

	code, body = scopeSend(ts, http.MethodPatch, f.patchPath+"/expiration", shortenBody(""), f.allowOnly)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, "channel_delegate", scopeAuditAuthority(t, ts, f.channelID, "channel_expiration_updated"))

	voiceID := insertScopeLinkedVoice(t, ts, f.serverID, f.otherChannelID)
	code, body = scopeSend(ts, http.MethodDelete, pathChannelsPrefix+voiceID, nil, f.owner)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, "server", scopeAuditAuthority(t, ts, voiceID, "channel_deleted"))
	assert.Equal(t, "<absent>", scopeAuditMetadata(t, ts, voiceID, "channel_deleted", "name"), "no channel name")
	assert.JSONEq(t, `["`+f.otherChannelID+`"]`, scopeAuditMetadata(t, ts, voiceID, "channel_deleted", "cascaded_channel_ids"))
	assert.False(t, chanGateChannelExists(t, ts.DB, f.otherChannelID), "the linked text channel went with it")

	code, body = scopeSend(ts, http.MethodDelete, f.patchPath, nil, f.owner)
	require.Equal(t, http.StatusOK, code, body)
	assert.JSONEq(t, `[]`, scopeAuditMetadata(t, ts, f.channelID, "channel_deleted", "cascaded_channel_ids"),
		"no cascade is an empty list, not null")
}

// A failed post-commit authority read leaves the row's authority "unknown"
// and logs channel_audit_authority_read (round 3 C1). The fault lands on the
// first statement after the UPDATE, which is that read. Kills: the read error
// swallowed with no log line, or the row dropped.
func TestChannelChange_AuditAuthorityReadFailureIsUnknownAndLogged(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newScopeFixture(t, ts)
	logs := ts.CaptureLogs(t)

	hook.Arm([]string{scopeOrdinaryUpdateFragment, ""}, nil, stmthook.ErrInjected)
	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("unknown-authority"), f.allowOnly)
	require.Equal(t, http.StatusOK, code, body)
	seen, _ := hook.Report()
	require.Equal(t, 2, seen, "the fault fired after the UPDATE")
	assert.Equal(t, "unknown", scopeAuditAuthority(t, ts, f.channelID, "channel_updated"))
	assert.Contains(t, logs.String(), "failure_class=channel_audit_authority_read")
}

// A pooled refusal probe that cannot read refuses nothing (Ruling 5,
// isRefusalReadFailure): the transaction decides and answers. The fault lands
// on the probe's override read, the first one once the permissions are
// cached. Kills: the fall-through removed, which answers the probe's 500.
func TestUpdateChannel_PoolRefusalReadFailureFallsThroughToTransaction(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newScopeFixture(t, ts)
	testhelpers.SeedPermissionGenerations(t, ts.Redis, f.serverID, f.plain.ID)
	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("probe-warm"), f.plain)
	scopeAssertForbidden(t, code, body, "warm the permission cache")

	hook.Arm([]string{"FROM channel_permission_overrides"}, nil, stmthook.ErrInjected)
	code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("probe-fault"), f.plain)
	seen, _ := hook.Report()
	require.Equal(t, 1, seen, "the pooled probe read faulted")
	scopeAssertForbidden(t, code, body, "the transaction refused")
	assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
}

// A group-move refusal issues the same number of statements whether or not
// the server enforces MFA, with the same 403 (#477 Phase 8 row 9). The actor
// holds bit 3 on the channel and not at server scope, so both halves of
// manageChannelsRefusal run. Every statement on the router's pool is counted
// (an empty fragment matches each one). Kills: a refusal or mask read skipped
// when the server does not enforce.
func TestUpdateChannel_GroupMoveRefusalEqualWorkWithAndWithoutEnforcement(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	counter := make([]string, 1000)

	counts := map[bool]int{}
	bodies := map[bool]string{}
	for _, enforcing := range []bool{false, true} {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, enforcing)
		testhelpers.SeedPermissionGenerations(t, ts.Redis, f.serverID, f.allowOnly.ID)
		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("group-warm", f.groupA), f.allowOnly)
		scopeAssertForbidden(t, code, body, "warm the permission cache")

		hook.Arm(counter, nil, nil)
		code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("group-move", f.groupA), f.allowOnly)
		counts[enforcing], _ = hook.Report()
		scopeAssertForbidden(t, code, body, "group move without server-scope bit 3")
		bodies[enforcing] = body
		assert.Empty(t, scopeChannelGroup(t, ts, f.channelID), "nothing moved")
	}
	require.Positive(t, counts[false])
	require.Less(t, counts[false], len(counter), "the counter did not saturate")
	assert.Equal(t, counts[false], counts[true], "same statements on both servers")
	assert.Equal(t, bodies[false], bodies[true])
}

// An UPDATE that fails reaches UpdateChannel's final arm: a 500 logged with
// channel_update_failed (#477 Phase 8 row 2). Kills: the class dropped from
// that log line, or the error mapped to another status.
func TestUpdateChannel_UpdateFailureIsLoggedChannelUpdateFailed(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newScopeFixture(t, ts)
	logs := ts.CaptureLogs(t)

	hook.Arm([]string{scopeOrdinaryUpdateFragment}, nil, stmthook.ErrInjected)
	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("update-fault"), f.owner)
	seen, _ := hook.Report()
	require.Equal(t, 1, seen, "the UPDATE faulted")
	assert.Equal(t, http.StatusInternalServerError, code, body)
	assert.False(t, strings.Contains(body, stmthook.ErrInjected.Error()), "the 500 body carries no error text")
	assert.Contains(t, logs.String(), "failure_class=channel_update_failed")
	assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
}
