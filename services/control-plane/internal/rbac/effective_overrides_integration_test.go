//go:build integration

package rbac_test

import (
	"context"
	"database/sql"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
)

const (
	effInvalidTargetBody  = `{"error":"Invalid target"}`
	effTargetNotFoundBody = `{"error":"Target not found","target_not_found":true}`
)

func channelEffectivePath(channelID string) string {
	return channelOverridesPath(channelID) + "/effective"
}

func categoryEffectivePath(categoryID string) string {
	return categoryOverridesPath(categoryID) + "/effective"
}

// effectiveURL is path plus a well-formed target query.
func effectiveURL(path, targetType, targetID string) string {
	q := url.Values{}
	q.Set("target_type", targetType)
	q.Set("target_id", targetID)
	return path + "?" + q.Encode()
}

// effectiveWire is the 200 body as it crosses the wire: every bitfield is a
// decimal string, so decoding a JSON number here fails the test.
type effectiveWire struct {
	TargetType             string `json:"target_type"`
	TargetID               string `json:"target_id"`
	OverridablePermissions string `json:"overridable_permissions"`
	WithoutOverride        string `json:"without_override"`
	WithOverride           string `json:"with_override"`
	OverridesIgnored       bool   `json:"overrides_ignored"`
}

type effectiveResult struct {
	targetType, targetID string
	set, without, with   rbac.Permission
	ignored              bool
}

func wireBits(t *testing.T, s, what string) rbac.Permission {
	t.Helper()
	require.Regexp(t, `^[0-9]+$`, s, "%s must be a decimal string", what)
	v, err := strconv.ParseInt(s, 10, 64)
	require.NoError(t, err, what)
	return rbac.Permission(v)
}

func decodeEffective(t *testing.T, w *httptest.ResponseRecorder) effectiveResult {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body effectiveWire
	testhelpers.ParseJSON(t, w, &body)
	return effectiveResult{
		targetType: body.TargetType,
		targetID:   body.TargetID,
		set:        wireBits(t, body.OverridablePermissions, "overridable_permissions"),
		without:    wireBits(t, body.WithoutOverride, "without_override"),
		with:       wireBits(t, body.WithOverride, "with_override"),
		ignored:    body.OverridesIgnored,
	}
}

// effFixture is a server with an owner and one plain member (@all only).
type effFixture struct {
	ts       *testhelpers.TestServer
	owner    testhelpers.TestUser
	member   testhelpers.TestUser
	serverID string
}

func newEffFixture(t *testing.T, ts *testhelpers.TestServer) effFixture {
	t.Helper()
	owner := ts.CreateTestUser(t, "eowner"+uuid.New().String()[:6])
	member := ts.CreateTestUser(t, "emember"+uuid.New().String()[:6])
	serverID := ts.CreateTestServer(t, owner.ID, "Effective Test Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	return effFixture{ts: ts, owner: owner, member: member, serverID: serverID}
}

// addMember adds a new member holding @all plus roles.
func (f effFixture) addMember(t *testing.T, roles ...string) testhelpers.TestUser {
	t.Helper()
	u := f.ts.CreateTestUser(t, "etarget"+uuid.New().String()[:6])
	f.ts.AddMemberToServer(t, f.serverID, u.ID, "member")
	for _, r := range roles {
		f.ts.AssignRoleToUser(t, f.serverID, u.ID, r)
	}
	return u
}

// defaultRole returns the @all role's id and stored permissions.
func (f effFixture) defaultRole(t *testing.T) (string, rbac.Permission) {
	t.Helper()
	var id string
	var perms int64
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT id, permissions FROM roles WHERE server_id = $1 AND is_default`, f.serverID).Scan(&id, &perms))
	return id, rbac.Permission(perms)
}

func (f effFixture) get(path, token string) *httptest.ResponseRecorder {
	return f.ts.DoRequest("GET", path, nil, testhelpers.AuthHeaders(token))
}

// channel asks the channel endpoint as the owner and decodes the 200.
func (f effFixture) channel(t *testing.T, channelID, targetType, targetID string) effectiveResult {
	t.Helper()
	got := decodeEffective(t, f.get(effectiveURL(channelEffectivePath(channelID), targetType, targetID), f.owner.AccessToken))
	assert.Equal(t, targetType, got.targetType)
	assert.Equal(t, targetID, got.targetID)
	return got
}

const vsetBits = rbac.VoiceChannelOverridablePermissions

// invalidTargetQueries are target queries both endpoints refuse with 400
// before any read; id is a valid member id, so only the spelling is wrong.
func invalidTargetQueries(id string) map[string]string {
	return map[string]string{
		"missing target_type":   "?target_id=" + id,
		"missing target_id":     "?target_type=user",
		"target_type everyone":  "?target_type=everyone&target_id=" + id,
		"empty values":          "?target_type=&target_id=",
		"not a uuid":            "?target_type=user&target_id=not-a-uuid",
		"upper-case uuid":       "?target_type=user&target_id=" + strings.ToUpper(id),
		"braced uuid":           "?target_type=user&target_id=" + url.QueryEscape("{"+id+"}"),
		"urn uuid":              "?target_type=user&target_id=" + url.QueryEscape("urn:uuid:"+id),
		"uuid without hyphens":  "?target_type=user&target_id=" + strings.ReplaceAll(id, "-", ""),
		"two target_type":       "?target_type=user&target_type=role&target_id=" + id,
		"two target_id":         "?target_type=user&target_id=" + id + "&target_id=" + id,
		"target_type uppercase": "?target_type=USER&target_id=" + id,
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /channels/{id}/overrides/effective
// ─────────────────────────────────────────────────────────────────────────────

// Authorize before reveal: a caller the list GET refuses gets
// its exact 403, and no statement carrying the target id runs. The owner on the
// same armed hook is the CONTROL that the hook sees the target read at all.
func TestEffectiveOverrides_Channel_UnauthorizedCallerRefusedBeforeTargetRead(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newEffFixture(t, ts)
	target := f.addMember(t)
	roleID := ts.CreateTestRole(t, f.serverID, "eff-target", 5, int64(rbac.PermSpeak))
	channelID := ts.CreateVoiceChannel(t, f.serverID, "eff-auth")

	list := f.get(channelOverridesPath(channelID), f.member.AccessToken)
	require.Equal(t, http.StatusForbidden, list.Code, list.Body.String())

	for targetType, targetID := range map[string]string{"user": target.ID, "role": roleID} {
		t.Run(targetType, func(t *testing.T) {
			path := effectiveURL(channelEffectivePath(channelID), targetType, targetID)

			hook.ArmArg([]string{""}, targetID, nil, nil)
			w := f.get(path, f.member.AccessToken)
			seen, _ := hook.Report()
			assert.Equal(t, http.StatusForbidden, w.Code)
			assert.Equal(t, list.Body.String(), w.Body.String(), "the list GET's 403, byte for byte")
			assert.Zero(t, seen, "no statement may read the target before authorization")

			hook.ArmArg([]string{""}, targetID, nil, nil)
			w = f.get(path, f.owner.AccessToken)
			seen, _ = hook.Report()
			assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, 1, seen, "CONTROL: an authorized caller's request reads the target")
		})
	}
}

// Channel-scope bit 30 opens this endpoint exactly where it opens the list GET.
func TestEffectiveOverrides_Channel_DelegatedManagerAuthorizedOnItsChannelOnly(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := ts.CreateTestChannel(t, f.serverID, "eff-delegated")
	y := ts.CreateTestChannel(t, f.serverID, "eff-other")
	delegate := ts.CreateTestRole(t, f.serverID, "delegate", 5, 0)
	ts.AssignRoleToUser(t, f.serverID, f.member.ID, delegate)
	ts.CreateChannelOverride(t, x, "role", delegate, int64(rbac.PermManageChannelPermissions), 0)
	invalidatePermCache(t, ts, f.serverID, f.member.ID)
	target := f.addMember(t)

	require.Equal(t, http.StatusOK, f.get(channelOverridesPath(x), f.member.AccessToken).Code,
		"CONTROL: the list GET admits bit 30 on X")
	w := f.get(effectiveURL(channelEffectivePath(x), "user", target.ID), f.member.AccessToken)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())

	list := f.get(channelOverridesPath(y), f.member.AccessToken)
	require.Equal(t, http.StatusForbidden, list.Code)
	w = f.get(effectiveURL(channelEffectivePath(y), "user", target.ID), f.member.AccessToken)
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, list.Body.String(), w.Body.String())
}

// A malformed target is refused before any read: nothing that carries the
// channel id runs, so the refusal cannot depend on the channel or the caller.
func TestEffectiveOverrides_Channel_InvalidQueryIs400WithNoRead(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newEffFixture(t, ts)
	channelID := ts.CreateVoiceChannel(t, f.serverID, "eff-invalid")
	id := f.member.ID
	base := channelEffectivePath(channelID)

	for name, query := range invalidTargetQueries(id) {
		t.Run(name, func(t *testing.T) {
			hook.ArmArg([]string{""}, channelID, nil, nil)
			w := f.get(base+query, f.owner.AccessToken)
			seen, _ := hook.Report()
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.JSONEq(t, effInvalidTargetBody, w.Body.String())
			assert.Zero(t, seen, "the query is refused before the channel is read")
		})
	}

	t.Run("CONTROL: the canonical query reads the channel", func(t *testing.T) {
		hook.ArmArg([]string{""}, channelID, nil, nil)
		w := f.get(effectiveURL(base, "user", id), f.owner.AccessToken)
		seen, _ := hook.Report()
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, 1, seen)
	})

	t.Run("malformed path id", func(t *testing.T) {
		w := f.get(effectiveURL(channelEffectivePath(invalidUUID), "user", id), f.owner.AccessToken)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.JSONEq(t, `{"error":"Invalid channel ID"}`, w.Body.String())
	})

	t.Run("absent channel", func(t *testing.T) {
		w := f.get(effectiveURL(channelEffectivePath(uuid.New().String()), "user", id), f.owner.AccessToken)
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.JSONEq(t, `{"error":"Channel not found"}`, w.Body.String())
	})
}

// A target that is not a member, or a role of another server, is a typed 404
// for an authorized caller and the list GET's 403 for anyone else.
func TestEffectiveOverrides_Channel_UnknownTargetIs404AfterAuthorization(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := ts.CreateVoiceChannel(t, f.serverID, "eff-unknown")

	nonMember := ts.CreateTestUser(t, "enonmem"+uuid.New().String()[:6])

	former := f.addMember(t)
	ts.CreateChannelOverride(t, x, "user", former.ID, int64(rbac.PermSpeak), 0)
	_, err := ts.DB.Exec(`DELETE FROM member_roles WHERE server_id = $1 AND user_id = $2`, f.serverID, former.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, f.serverID, former.ID)
	require.NoError(t, err)

	otherOwner := ts.CreateTestUser(t, "eother"+uuid.New().String()[:6])
	otherServer := ts.CreateTestServer(t, otherOwner.ID, "Other Server")
	foreignRole := ts.CreateTestRole(t, otherServer, "foreign", 5, int64(rbac.PermSpeak))

	targets := map[string][2]string{
		"random user uuid": {"user", uuid.New().String()},
		"non-member user":  {"user", nonMember.ID},
		"former member":    {"user", former.ID},
		"foreign role":     {"role", foreignRole},
	}

	list := f.get(channelOverridesPath(x), f.member.AccessToken)
	require.Equal(t, http.StatusForbidden, list.Code)

	for name, tgt := range targets {
		t.Run(name, func(t *testing.T) {
			path := effectiveURL(channelEffectivePath(x), tgt[0], tgt[1])

			w := f.get(path, f.owner.AccessToken)
			assert.Equal(t, http.StatusNotFound, w.Code)
			assert.JSONEq(t, effTargetNotFoundBody, w.Body.String())

			w = f.get(path, f.member.AccessToken)
			assert.Equal(t, http.StatusForbidden, w.Code)
			assert.Equal(t, list.Body.String(), w.Body.String(), "authorization answers before the target lookup")
		})
	}
}

// A member's values: the role layers alone without their row, all four with it.
func TestEffectiveOverrides_Channel_UserTargetLayers(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := ts.CreateVoiceChannel(t, f.serverID, "eff-layers")
	rPerms := rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermMuteMembers
	r := ts.CreateTestRole(t, f.serverID, "layers", 5, int64(rPerms))
	target := f.addMember(t, r)
	ts.CreateChannelOverride(t, x, "role", r, int64(rbac.PermSpeak), int64(rbac.PermMuteMembers))
	ts.CreateChannelOverride(t, x, "user", target.ID, int64(rbac.PermDeafenMembers), int64(rbac.PermJoinVoice))
	_, b := f.defaultRole(t)

	got := f.channel(t, x, "user", target.ID)
	wantWithout := ((b | rPerms | rbac.PermSpeak) &^ rbac.PermMuteMembers) & vsetBits
	assert.Equal(t, wantWithout, got.without)
	assert.Equal(t, (wantWithout|rbac.PermDeafenMembers)&^rbac.PermJoinVoice, got.with)
	assert.False(t, got.ignored)
	assert.Equal(t, vsetBits, got.set)

	t.Run("no row on the channel is 200 with equal values", func(t *testing.T) {
		z := ts.CreateVoiceChannel(t, f.serverID, "eff-no-row")
		got := f.channel(t, z, "user", target.ID)
		assert.Equal(t, (b|rPerms)&vsetBits, got.without)
		assert.Equal(t, got.without, got.with)
		assert.False(t, got.ignored)
	})
}

// A role's values start from its own baseline; no other role's row, @all's
// included, enters them (L20).
func TestEffectiveOverrides_Channel_RoleTargetUsesOwnBaseline(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := ts.CreateVoiceChannel(t, f.serverID, "eff-role")
	rPerms := rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermMuteMembers | rbac.PermKick
	r := ts.CreateTestRole(t, f.serverID, "baseline", 5, int64(rPerms))
	ts.CreateChannelOverride(t, x, "role", r, int64(rbac.PermSpeak), int64(rbac.PermJoinVoice))
	everyone, _ := f.defaultRole(t)
	ts.CreateChannelOverride(t, x, "role", everyone, 0, int64(rbac.PermViewVoiceChannels))

	got := f.channel(t, x, "role", r)
	assert.Equal(t, rPerms&vsetBits, got.without)
	assert.Equal(t, ((rPerms|rbac.PermSpeak)&^rbac.PermJoinVoice)&vsetBits, got.with)
	assert.NotZero(t, got.without&rbac.PermViewVoiceChannels, "the @all deny is not in the role's baseline")
	assert.NotZero(t, got.with&rbac.PermViewVoiceChannels, "the @all deny is not in the role's row")
	assert.False(t, got.ignored)
}

// The owner and bit-62 holders skip overrides, as the resolver's bypasses do.
func TestEffectiveOverrides_Channel_OwnerAndAdministratorIgnoreOverrides(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := ts.CreateVoiceChannel(t, f.serverID, "eff-bypass")
	admin := ts.CreateTestRole(t, f.serverID, "administrator", 5, int64(rbac.PermAdministrator))
	adminMember := f.addMember(t, admin)
	speak := int64(rbac.PermSpeak)
	ts.CreateChannelOverride(t, x, "user", f.owner.ID, 0, speak)
	ts.CreateChannelOverride(t, x, "user", adminMember.ID, 0, speak)
	ts.CreateChannelOverride(t, x, "role", admin, 0, speak)

	t.Run("owner", func(t *testing.T) {
		got := f.channel(t, x, "user", f.owner.ID)
		assert.True(t, got.ignored)
		assert.Equal(t, rbac.OwnerPermissions&vsetBits, got.without)
		assert.Equal(t, rbac.OwnerPermissions&vsetBits, got.with)
	})
	t.Run("member with a bit-62 role", func(t *testing.T) {
		got := f.channel(t, x, "user", adminMember.ID)
		assert.True(t, got.ignored)
		assert.Equal(t, vsetBits, got.without)
		assert.Equal(t, vsetBits, got.with)
	})
	t.Run("bit-62 role", func(t *testing.T) {
		got := f.channel(t, x, "role", admin)
		assert.True(t, got.ignored)
		assert.Equal(t, vsetBits, got.without)
		assert.Equal(t, vsetBits, got.with)
	})
	t.Run("CONTROL: a plain member's user deny applies", func(t *testing.T) {
		ts.CreateChannelOverride(t, x, "user", f.member.ID, 0, speak)
		got := f.channel(t, x, "user", f.member.ID)
		assert.False(t, got.ignored)
		assert.Zero(t, got.with&rbac.PermSpeak)
	})
}

// Values are raw, because the editor shows what roles and override rows grant
// and enrollment is part of neither. An unenrolled target on an enforcing
// server reads what an enrolled one reads, dangerous bits included.
func TestEffectiveOverrides_Channel_RawValuesIgnoreMFAMask(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
	testhelpers.EnrollInlineTOTP(t, ts.DB, f.owner.ID)
	invalidatePermCache(t, ts, f.serverID, f.owner.ID)
	x := ts.CreateTestChannel(t, f.serverID, "eff-mfa")
	r := ts.CreateTestRole(t, f.serverID, "managers", 5, int64(rbac.PermManageChannels|rbac.PermViewTextChannels))
	enrolled := f.addMember(t, r)
	unenrolled := f.addMember(t, r)
	testhelpers.EnrollInlineTOTP(t, ts.DB, enrolled.ID)

	a := f.channel(t, x, "user", enrolled.ID)
	b := f.channel(t, x, "user", unenrolled.ID)
	a.targetID, b.targetID = "", ""
	assert.Equal(t, a, b, "equal except target_id")
	assert.NotZero(t, b.without&rbac.PermManageChannels, "Manage Channels is not masked away")
}

// No value carries a bit outside the type's set; a text channel never reports
// bits 33-35, even for a role that stores them.
func TestEffectiveOverrides_Channel_ValuesStayInsideTypeSet(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := ts.CreateTestChannel(t, f.serverID, "eff-text")
	const stored = 60131378176 // ViewText | Mute | Deafen | Move | bits 33-35
	require.Equal(t, int64(rbac.PermViewTextChannels|rbac.PermMuteMembers|rbac.PermDeafenMembers|rbac.PermMoveMembers|rbac.AnyRankPermissions), int64(stored))
	r := ts.CreateTestRole(t, f.serverID, "wide", 5, stored)
	holder := f.addMember(t, r)

	for name, tgt := range map[string][2]string{"role": {"role", r}, "user": {"user", holder.ID}} {
		t.Run(name, func(t *testing.T) {
			got := f.channel(t, x, tgt[0], tgt[1])
			assert.Equal(t, "1296104456", strconv.FormatInt(int64(got.set), 10))
			assert.Zero(t, (got.without|got.with)&^rbac.TextChannelOverridablePermissions)
			assert.Zero(t, int64(got.without|got.with)&60129542144)
			assert.NotZero(t, got.without&rbac.PermViewTextChannels, "CONTROL: an in-set bit is reported")
		})
	}
}

// A temporary move grant is the member's row like any other: it is the user
// layer, and the client formula holds over it.
func TestEffectiveOverrides_Channel_TemporaryMoveGrantIsTheUserLayer(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	const tempGrantAllow = 197120 // ViewVoice | Join | Speak
	// @all without the grant's bits, so the grant is visible in with_override.
	_, err := ts.DB.Exec(`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE server_id = $1 AND is_default`,
		f.serverID, int64(tempGrantAllow))
	require.NoError(t, err)
	x := ts.CreateVoiceChannel(t, f.serverID, "eff-grant")
	rPerms := rbac.PermMuteMembers
	r := ts.CreateTestRole(t, f.serverID, "grant-role", 5, int64(rPerms))
	target := f.addMember(t, r)
	_, err = ts.DB.Exec(`
		INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
		uuid.New().String(), x, target.ID, int64(tempGrantAllow))
	require.NoError(t, err)
	_, b := f.defaultRole(t)

	got := f.channel(t, x, "user", target.ID)
	assert.Equal(t, (b|rPerms)&vsetBits, got.without)
	assert.Equal(t, got.without|tempGrantAllow, got.with)
	assert.NotEqual(t, got.without, got.with, "the grant's bits are not already held")
}

// liveAllow is the client formula's rule for a row's allow as the list GET
// returns it: drop each any-rank flag (bits 33-35) whose base permission
// (bits 18-20) is off in that same allow. Written out here, not taken from the
// package, so the documented expression itself is what the test checks.
func expandedDeny(deny rbac.Permission) rbac.Permission {
	return deny | ((deny & (rbac.PermMuteMembers | rbac.PermDeafenMembers | rbac.PermMoveMembers)) << 15)
}

func liveAllow(allow rbac.Permission) rbac.Permission {
	return allow &^ (allow & (((^allow >> 18) & 7) << 33))
}

// listedRow is one row of a list GET, as a client reads it.
type listedRow struct {
	targetType, targetID string
	allow, deny          rbac.Permission
}

func listedRows(t *testing.T, f effFixture, path string) []listedRow {
	t.Helper()
	var body struct {
		Overrides []struct {
			TargetType string `json:"target_type"`
			TargetID   string `json:"target_id"`
			Allow      string `json:"allow"`
			Deny       string `json:"deny"`
		} `json:"overrides"`
	}
	w := f.get(path, f.owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	testhelpers.ParseJSON(t, w, &body)
	rows := make([]listedRow, 0, len(body.Overrides))
	for _, o := range body.Overrides {
		rows = append(rows, listedRow{
			targetType: o.TargetType,
			targetID:   o.TargetID,
			allow:      wireBits(t, o.Allow, "allow"),
			deny:       wireBits(t, o.Deny, "deny"),
		})
	}
	return rows
}

// formulaScope is one place a stored row lives: a voice channel or a category.
type formulaScope struct {
	set       rbac.Permission
	insertSQL string
	create    func(t *testing.T, ts *testhelpers.TestServer, serverID string) string
	listPath  func(id string) string
	effective func(f effFixture, t *testing.T, id, targetType, targetID string) effectiveResult
}

// For every stored row on a voice channel and on a category, with_override ==
// (without | live) &^ expandedDeny(deny), with allow as the list GET returns it, and
// without_override equals a value computed here from the seeded roles and
// rows, so an error the resolver makes in both values still fails. A seeded
// allow may carry bits 33-35: a flag whose base bit is off beside it is stored
// inactive, as the write paths store it, so some rows hold a flag inactive and
// some live. A deny never carries them, because the write paths refuse it.
func TestEffectiveOverrides_ClientFormulaHoldsForEveryStoredRow(t *testing.T) {
	scopes := map[string]formulaScope{
		"channel": {
			set: vsetBits,
			insertSQL: `INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny, inactive_any_rank)
				VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			create: func(t *testing.T, ts *testhelpers.TestServer, serverID string) string {
				return ts.CreateVoiceChannel(t, serverID, "eff-formula")
			},
			listPath:  channelOverridesPath,
			effective: effFixture.channel,
		},
		"category": {
			set: rbac.ChannelOverridablePermissions,
			insertSQL: `INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny, inactive_any_rank)
				VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			create: func(t *testing.T, ts *testhelpers.TestServer, serverID string) string {
				return createTestCategory(t, ts, serverID, "eff-formula-cat")
			},
			listPath:  categoryOverridesPath,
			effective: effFixture.category,
		},
	}
	for name, sc := range scopes {
		t.Run(name, func(t *testing.T) { checkClientFormula(t, sc) })
	}
}

func checkClientFormula(t *testing.T, sc formulaScope) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := sc.create(t, ts, f.serverID)
	//nolint:gosec // G404: a fixed seed makes the seeded rows reproducible; this is not security randomness.
	rng := rand.New(rand.NewPCG(71, 452))
	seed := func(targetType, targetID string) {
		t.Helper()
		allow := rbac.Permission(rng.Int64()) & sc.set
		live := liveAllow(allow)
		deny := (rbac.Permission(rng.Int64()) & sc.set) &^ rbac.AnyRankPermissions
		_, err := ts.DB.Exec(sc.insertSQL, uuid.NewString(), x, targetType, targetID, int64(live), int64(deny), int64(allow&^live))
		require.NoError(t, err)
	}

	// @all holds no bit of the set and each role few of them, so the role rows
	// decide most of a member's value: an error in how the rows combine then
	// changes it.
	everyone, _ := f.defaultRole(t)
	_, err := ts.DB.Exec(`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE id = $1`, everyone, int64(sc.set))
	require.NoError(t, err)
	_, b := f.defaultRole(t)
	rolePerms := map[string]rbac.Permission{everyone: b}
	seed("role", everyone)
	roles := make([]string, 3)
	for i := range roles {
		perms := (rbac.Permission(rng.Int64()&rng.Int64()&rng.Int64()) &^ rbac.PermAdministrator) &^ rbac.AnyRankPermissions
		roles[i] = ts.CreateTestRole(t, f.serverID, "formula-"+strconv.Itoa(i), 5+i, int64(perms))
		rolePerms[roles[i]] = perms
		seed("role", roles[i])
	}
	heldBy := map[string][]string{}
	layered := 0
	for range 6 {
		var held []string
		for _, r := range roles {
			if rng.IntN(2) == 1 {
				held = append(held, r)
			}
		}
		m := f.addMember(t, held...)
		heldBy[m.ID] = held
		if len(held) > 0 {
			layered++
		}
		seed("user", m.ID)
	}
	require.Positive(t, layered, "some member must hold a role row beside @all's, so the role layers combine")

	stored := listedRows(t, f, sc.listPath(x))
	require.Len(t, stored, 10, "@all, 3 role rows and 6 member rows")
	rowOf := make(map[string]listedRow, len(stored))
	inactiveRows, liveFlagRows := 0, 0
	for _, r := range stored {
		rowOf[r.targetID] = r
		if liveAllow(r.allow) != r.allow {
			inactiveRows++
		}
		if liveAllow(r.allow)&rbac.AnyRankPermissions != 0 {
			liveFlagRows++
		}
	}
	require.Positive(t, inactiveRows, "some row must store a flag inactive, or the live rule is never exercised")
	require.Positive(t, liveFlagRows, "some row must hold a flag live, or a formula that drops every flag would pass")

	// wantWithout is a target's value without its own row. A role's is its own
	// baseline. A member's is the BIT_OR of @all and the held roles, then the
	// live allows and the denies of those roles' rows.
	wantWithout := func(r listedRow) rbac.Permission {
		if r.targetType == "role" {
			return rolePerms[r.targetID] & sc.set
		}
		raw, roleAllow, roleDeny := b, liveAllow(rowOf[everyone].allow), rowOf[everyone].deny
		for _, h := range heldBy[r.targetID] {
			raw |= rolePerms[h]
			roleAllow |= liveAllow(rowOf[h].allow)
			roleDeny |= rowOf[h].deny
		}
		return ((raw | roleAllow) &^ expandedDeny(roleDeny)) & sc.set
	}

	for _, r := range stored {
		got := sc.effective(f, t, x, r.targetType, r.targetID)
		assert.False(t, got.ignored, "%s %s", r.targetType, r.targetID)
		assert.Equal(t, wantWithout(r), got.without, "independent without_override: %s %s", r.targetType, r.targetID)
		assert.Equal(t, (got.without|liveAllow(r.allow))&^expandedDeny(r.deny), got.with, "%s %s", r.targetType, r.targetID)
	}
}

// At the effective endpoint, an inactive flag never pairs with its base
// permission from another role. Member T holds role A with Move Members live
// and role B with only Move any rank, stored inactive; T's own row on voice X
// allows Speak. Both of T's values carry bit 20 and not bit 35, and role B's
// carry no bit of S. The control moves B's flag live beside its base bit, and
// both targets then report bit 35. Kills: an effective read of
// inactive_any_rank.
func TestEffectiveOverrides_Channel_InactiveFlagNeverPairs(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := ts.CreateVoiceChannel(t, f.serverID, "eff-i13")
	roleA := ts.CreateTestRole(t, f.serverID, "i13-a", 5, int64(rbac.PermMoveMembers))
	roleB := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, inactive_any_rank, is_default, is_managed)
		VALUES ($1, $2, 'i13-b', 6, 0, $3, FALSE, FALSE)`, roleB, f.serverID, int64(rbac.PermMoveMembersAnyRank))
	require.NoError(t, err)
	target := f.addMember(t, roleA, roleB)
	ts.CreateChannelOverride(t, x, "user", target.ID, int64(rbac.PermSpeak), 0)

	member := f.channel(t, x, "user", target.ID)
	assert.NotZero(t, member.without&rbac.PermMoveMembers, "without_override carries bit 20")
	assert.NotZero(t, member.with&rbac.PermMoveMembers, "with_override carries bit 20")
	assert.Zero(t, (member.without|member.with)&rbac.PermMoveMembersAnyRank, "the inactive flag never pairs with role A's bit 20")
	assert.NotZero(t, member.with&rbac.PermSpeak, "CONTROL: T's own row applies")
	role := f.channel(t, x, "role", roleB)
	assert.Zero(t, (role.without|role.with)&rbac.AnyRankPermissions, "role B carries no bit of S")

	_, err = ts.DB.Exec(`UPDATE roles SET permissions = $2, inactive_any_rank = 0 WHERE id = $1`,
		roleB, int64(rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank))
	require.NoError(t, err)
	member = f.channel(t, x, "user", target.ID)
	assert.NotZero(t, member.without&rbac.PermMoveMembersAnyRank, "CONTROL: a live flag reaches without_override")
	assert.NotZero(t, member.with&rbac.PermMoveMembersAnyRank, "CONTROL: a live flag reaches with_override")
	role = f.channel(t, x, "role", roleB)
	assert.NotZero(t, role.without&role.with&rbac.PermMoveMembersAnyRank, "CONTROL: role B's live flag is reported")
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /categories/{id}/overrides/effective
// ─────────────────────────────────────────────────────────────────────────────

// category asks the category endpoint as the owner and decodes the 200.
func (f effFixture) category(t *testing.T, categoryID, targetType, targetID string) effectiveResult {
	t.Helper()
	got := decodeEffective(t, f.get(effectiveURL(categoryEffectivePath(categoryID), targetType, targetID), f.owner.AccessToken))
	assert.Equal(t, targetType, got.targetType)
	assert.Equal(t, targetID, got.targetID)
	return got
}

// A store fault inside the snapshot is the route's own 500, at a load and at
// COMMIT. The statement callback holds Hook's mutex, so ArmCommit runs outside
// it; an ACCESS EXCLUSIVE lock holds the role-row read until it has.
func TestEffectiveOverrides_Channel_StoreFaultIs500(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newEffFixture(t, ts)
	roleID := ts.CreateTestRole(t, f.serverID, "eff-fault", 5, int64(rbac.PermSpeak))
	path := effectiveURL(channelEffectivePath(ts.CreateVoiceChannel(t, f.serverID, "eff-fault")), "role", roleID)
	const roleRow = `SELECT allow, deny FROM channel_permission_overrides`
	const fetchFailed = `{"error":"Failed to fetch overrides"}`

	t.Run("load", func(t *testing.T) {
		hook.ArmArg([]string{roleRow}, roleID, nil, stmthook.ErrInjected)
		w := f.get(path, f.owner.AccessToken)
		seen, _ := hook.Report()
		require.Equal(t, 1, seen, "the role-row read must fire the hook")
		assert.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
		assert.JSONEq(t, fetchFailed, w.Body.String())
	})

	t.Run("commit", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		blocker, err := ts.DB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() {
			if err := blocker.Rollback(); !errors.Is(err, sql.ErrTxDone) {
				assert.NoError(t, err)
			}
		}()
		_, err = blocker.ExecContext(ctx, `LOCK TABLE channel_permission_overrides IN ACCESS EXCLUSIVE MODE`)
		require.NoError(t, err)
		reached := make(chan struct{})
		hook.ArmArg([]string{roleRow}, roleID, func() error { close(reached); return nil }, nil)

		var w *httptest.ResponseRecorder
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			w = f.get(path, f.owner.AccessToken)
		}()
		defer func() {
			// Release the lock before the context is cancelled, then join the request.
			if err := blocker.Rollback(); !errors.Is(err, sql.ErrTxDone) {
				assert.NoError(t, err)
			}
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Error("the request did not finish during teardown")
			}
		}()
		select {
		case <-reached:
		case <-finished:
			t.Fatalf("the role-row read was not reached: %d %s", w.Code, w.Body.String())
		case <-ctx.Done():
			t.Fatal("the role-row read was not reached before the deadline")
		}
		hook.ArmCommit(false, stmthook.ErrInjected)
		require.NoError(t, blocker.Rollback())
		select {
		case <-finished:
		case <-ctx.Done():
			t.Fatal("the request did not finish before the deadline")
		}
		assert.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
		assert.JSONEq(t, fetchFailed, w.Body.String())
		// ArmCommit is one-shot: an unconsumed fault fails this control.
		probe, err := hookedDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		require.NoError(t, probe.Commit(), "the read must consume the commit fault")
	})
}

// Every read on the route's path that fails is a 500 with the route's own
// body, never a 403, a 404 or a 200 built from a missing value. Each case runs
// on a fresh server with no permission cached, so the read it arms runs. The
// same request without the fault is the CONTROL that the fault is the only
// cause.
func TestEffectiveOverrides_StoreFaultsAre500(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	const (
		memberRead  = `FROM server_members WHERE server_id = $1 AND user_id = $2`
		fetchFailed = `{"error":"Failed to fetch overrides"}`
		checkFailed = `{"error":"Failed to check permissions"}`
	)

	type scene struct {
		f                             effFixture
		target, delegate              testhelpers.TestUser
		roleID, channelID, categoryID string
	}
	newScene := func(t *testing.T) scene {
		t.Helper()
		f := newEffFixture(t, ts)
		s := scene{f: f, target: f.addMember(t)}
		s.roleID = ts.CreateTestRole(t, f.serverID, "eff-fault-target", 5, int64(rbac.PermSpeak))
		s.channelID = ts.CreateVoiceChannel(t, f.serverID, "eff-fault")
		s.categoryID = createTestCategory(t, ts, f.serverID, "eff-fault-cat")
		delegateRole := ts.CreateTestRole(t, f.serverID, "eff-fault-delegate", 6, 0)
		ts.CreateChannelOverride(t, s.channelID, "role", delegateRole, int64(rbac.PermManageChannelPermissions), 0)
		s.delegate = f.addMember(t, delegateRole)
		for _, u := range []string{f.owner.ID, s.delegate.ID, s.target.ID} {
			invalidatePermCache(t, ts, f.serverID, u)
		}
		return s
	}
	channelArg := func(s scene) string { return s.channelID }
	categoryArg := func(s scene) string { return s.categoryID }
	serverArg := func(s scene) string { return s.f.serverID }
	ownerArg := func(s scene) string { return s.f.owner.ID }
	delegateArg := func(s scene) string { return s.delegate.ID }
	targetArg := func(s scene) string { return s.target.ID }
	roleArg := func(s scene) string { return s.roleID }

	cases := []struct {
		name     string
		sequence []string
		arg      func(s scene) string
		category bool // the category endpoint, else the channel endpoint
		role     bool // the target is s.roleID, else s.target
		delegate bool // the caller is s.delegate, else the owner
		body     string
	}{
		{name: "channel lookup", sequence: []string{`linked_voice_channel_id IS NOT NULL FROM channels WHERE id = $1`},
			arg: channelArg, body: fetchFailed},
		{name: "category lookup", sequence: []string{`SELECT server_id FROM channel_groups WHERE id = $1`},
			arg: categoryArg, category: true, body: fetchFailed},
		{name: "caller authorization/channel", sequence: []string{memberRead}, arg: ownerArg, body: checkFailed},
		{name: "caller authorization/category", sequence: []string{memberRead}, arg: ownerArg, category: true, body: checkFailed},
		// The first membership read is the delegate's server-scope resolve,
		// the second its channel-scope resolve for bit 30.
		{name: "delegated authorization/channel", sequence: []string{memberRead, memberRead},
			arg: delegateArg, delegate: true, body: checkFailed},
		{name: "target membership/channel", sequence: []string{memberRead}, arg: targetArg, body: fetchFailed},
		{name: "target membership/category", sequence: []string{memberRead}, arg: targetArg, category: true, body: fetchFailed},
		// The resolver's owner read also selects enforce_mfa_dangerous_actions,
		// so this fragment matches only the target's owner read.
		{name: "target owner read/channel", sequence: []string{`SELECT owner_id FROM servers WHERE id = $1`},
			arg: serverArg, body: fetchFailed},
		{name: "target owner read/category", sequence: []string{`SELECT owner_id FROM servers WHERE id = $1`},
			arg: serverArg, category: true, body: fetchFailed},
		{name: "channel user aggregate", sequence: []string{`GROUP BY cpo.channel_id`}, arg: targetArg, body: fetchFailed},
		{name: "category user aggregate", sequence: []string{`FROM category_permission_overrides cpo`},
			arg: targetArg, category: true, body: fetchFailed},
		{name: "category role row", sequence: []string{`SELECT allow, deny FROM category_permission_overrides`},
			arg: roleArg, category: true, role: true, body: fetchFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newScene(t)
			scope := channelEffectivePath(s.channelID)
			if tc.category {
				scope = categoryEffectivePath(s.categoryID)
			}
			path := effectiveURL(scope, "user", s.target.ID)
			if tc.role {
				path = effectiveURL(scope, "role", s.roleID)
			}
			token := s.f.owner.AccessToken
			if tc.delegate {
				token = s.delegate.AccessToken
			}

			hook.ArmArg(tc.sequence, tc.arg(s), nil, stmthook.ErrInjected)
			w := s.f.get(path, token)
			seen, _ := hook.Report()
			require.Equal(t, len(tc.sequence), seen, "the armed read must fire the hook")
			assert.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			assert.JSONEq(t, tc.body, w.Body.String())

			w = s.f.get(path, token)
			assert.Equal(t, http.StatusOK, w.Code, "CONTROL: the same request without the fault: %s", w.Body.String())
		})
	}
}

// The scope, role and role-row reads share one snapshot. A role row rewritten
// and committed just before the role-row read is not seen, so the values
// never mix two states of the table.
func TestEffectiveOverrides_Channel_ReadsShareOneSnapshot(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newEffFixture(t, ts)
	x := ts.CreateVoiceChannel(t, f.serverID, "eff-snapshot")
	roleID := ts.CreateTestRole(t, f.serverID, "eff-snapshot", 5, int64(rbac.PermViewVoiceChannels|rbac.PermSpeak))
	ts.CreateChannelOverride(t, x, "role", roleID, 0, int64(rbac.PermSpeak))
	rewriteRow := func() error {
		_, err := ts.DB.Exec(`UPDATE channel_permission_overrides SET allow = $3, deny = 0
			WHERE channel_id = $1 AND target_type = 'role' AND target_id = $2`, x, roleID, int64(rbac.PermMuteMembers))
		return err
	}

	hook.ArmArg([]string{`SELECT allow, deny FROM channel_permission_overrides`}, roleID, rewriteRow, nil)
	got := f.channel(t, x, "role", roleID)
	seen, betweenErr := hook.Report()
	require.Equal(t, 1, seen, "the role-row read must fire the hook")
	require.NoError(t, betweenErr)
	assert.False(t, got.ignored)
	assert.Zero(t, got.with&rbac.PermSpeak, "the snapshot still holds the Speak deny")
	assert.Zero(t, got.with&rbac.PermMuteMembers, "the snapshot does not hold the new Mute allow")

	got = f.channel(t, x, "role", roleID)
	assert.NotZero(t, got.with&rbac.PermSpeak, "CONTROL: the rewritten row is read now")
	assert.NotZero(t, got.with&rbac.PermMuteMembers, "CONTROL: the rewritten row is read now")
}

// A linked chat has no permissions of its own (#467): its values are its
// voice channel's, so the endpoint refuses it with the override writes' 400.
// The refusal comes after the list GET's authorization, so a caller without
// access gets the 403 and cannot tell which channel is a chat.
func TestEffectiveOverrides_Channel_LinkedChatRefusedAfterAuthorization(t *testing.T) {
	lf := newLinkedChatFixture(t)
	f := effFixture{ts: lf.ts, owner: lf.owner, member: lf.member, serverID: lf.serverID}
	target := f.addMember(t)
	path := effectiveURL(channelEffectivePath(lf.chatID), "user", target.ID)

	w := f.get(path, lf.member.AccessToken)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	w = f.get(path, lf.owner.AccessToken)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"A voice channel's chat uses its voice channel's permissions","linked_voice_chat":true}`, w.Body.String())

	w = f.get(effectiveURL(channelEffectivePath(lf.voiceID), "user", target.ID), lf.owner.AccessToken)
	assert.Equal(t, http.StatusOK, w.Code, "CONTROL: the chat's voice channel answers: %s", w.Body.String())
}

// The category endpoint is server-scoped like the category list GET: channel
// bit 30 on a child channel does not open it, and nothing about the target is
// read before the refusal.
func TestEffectiveOverrides_Category_UnauthorizedCallerRefusedBeforeTargetRead(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newEffFixture(t, ts)
	catID := createTestCategory(t, ts, f.serverID, "eff-cat-auth")
	child := ts.CreateTestChannel(t, f.serverID, "eff-cat-child")
	assignChannelToCategory(t, ts, child, catID, false)
	delegate := ts.CreateTestRole(t, f.serverID, "delegate", 5, 0)
	ts.CreateChannelOverride(t, child, "role", delegate, int64(rbac.PermManageChannelPermissions), 0)
	delegated := f.addMember(t, delegate)
	target := f.addMember(t)
	roleID := ts.CreateTestRole(t, f.serverID, "eff-target", 4, int64(rbac.PermSpeak))

	require.Equal(t, http.StatusOK, f.get(channelOverridesPath(child), delegated.AccessToken).Code,
		"CONTROL: bit 30 opens the child channel's list GET")

	callers := map[string]testhelpers.TestUser{"plain member": f.member, "bit 30 on a child channel": delegated}
	for callerName, caller := range callers {
		list := f.get(categoryOverridesPath(catID), caller.AccessToken)
		require.Equal(t, http.StatusForbidden, list.Code, callerName)
		for targetType, targetID := range map[string]string{"user": target.ID, "role": roleID} {
			t.Run(callerName+"/"+targetType, func(t *testing.T) {
				path := effectiveURL(categoryEffectivePath(catID), targetType, targetID)

				hook.ArmArg([]string{""}, targetID, nil, nil)
				w := f.get(path, caller.AccessToken)
				seen, _ := hook.Report()
				assert.Equal(t, http.StatusForbidden, w.Code)
				assert.Equal(t, list.Body.String(), w.Body.String(), "the category list GET's 403, byte for byte")
				assert.Zero(t, seen, "no statement may read the target before authorization")

				hook.ArmArg([]string{""}, targetID, nil, nil)
				w = f.get(path, f.owner.AccessToken)
				seen, _ = hook.Report()
				assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, 1, seen, "CONTROL: an authorized caller's request reads the target")
			})
		}
	}
}

func TestEffectiveOverrides_Category_InvalidAndUnknown(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	catID := createTestCategory(t, ts, f.serverID, "eff-cat-invalid")
	id := f.member.ID

	t.Run("malformed path id", func(t *testing.T) {
		w := f.get(effectiveURL(categoryEffectivePath(invalidUUID), "user", id), f.owner.AccessToken)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.JSONEq(t, `{"error":"Invalid category ID"}`, w.Body.String())
	})
	t.Run("absent category", func(t *testing.T) {
		w := f.get(effectiveURL(categoryEffectivePath(uuid.New().String()), "user", id), f.owner.AccessToken)
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.JSONEq(t, `{"error":"Category not found"}`, w.Body.String())
	})
	for name, query := range invalidTargetQueries(id) {
		t.Run(name, func(t *testing.T) {
			w := f.get(categoryEffectivePath(catID)+query, f.owner.AccessToken)
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.JSONEq(t, effInvalidTargetBody, w.Body.String())
		})
	}

	nonMember := ts.CreateTestUser(t, "enonmem"+uuid.New().String()[:6])
	otherOwner := ts.CreateTestUser(t, "eother"+uuid.New().String()[:6])
	otherServer := ts.CreateTestServer(t, otherOwner.ID, "Other Server")
	foreignRole := ts.CreateTestRole(t, otherServer, "foreign", 5, int64(rbac.PermSpeak))
	for name, tgt := range map[string][2]string{"non-member user": {"user", nonMember.ID}, "foreign role": {"role", foreignRole}} {
		t.Run(name, func(t *testing.T) {
			w := f.get(effectiveURL(categoryEffectivePath(catID), tgt[0], tgt[1]), f.owner.AccessToken)
			assert.Equal(t, http.StatusNotFound, w.Code)
			assert.JSONEq(t, effTargetNotFoundBody, w.Body.String())
		})
	}
	t.Run("CONTROL: a member target is found", func(t *testing.T) {
		f.category(t, catID, "user", id)
	})
}

// A synced voice child resolves to its category's rows, so its values are the
// category's values ANDed with the voice set (the category set keeps bit 10,
// which the voice set drops).
func TestEffectiveOverrides_Category_SyncedVoiceChildMatchesCategory(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	catID := createTestCategory(t, ts, f.serverID, "eff-cat-sync")
	child := ts.CreateVoiceChannel(t, f.serverID, "eff-cat-voice")
	assignChannelToCategory(t, ts, child, catID, true)
	rPerms := rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermMuteMembers | rbac.PermViewTextChannels
	r := ts.CreateTestRole(t, f.serverID, "synced", 5, int64(rPerms))
	target := f.addMember(t, r)
	everyone, _ := f.defaultRole(t)

	put := func(targetType, targetID string, allow, deny rbac.Permission) {
		t.Helper()
		w := f.ts.DoRequest("PUT", categoryOverridesPath(catID), map[string]any{
			"target_type": targetType,
			"target_id":   targetID,
			"allow":       bitsJSON(int64(allow)),
			"deny":        bitsJSON(int64(deny)),
		}, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	put("role", everyone, rbac.PermVideo, rbac.PermSpeak)
	put("role", r, rbac.PermDeafenMembers, rbac.PermJoinVoice)
	put("user", target.ID, rbac.PermMoveMembers, rbac.PermMuteMembers)
	var copied int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, child).Scan(&copied))
	require.Equal(t, 3, copied, "the sync copied every category row to the child")

	for name, tgt := range map[string][2]string{"user": {"user", target.ID}, "role": {"role", r}} {
		t.Run(name, func(t *testing.T) {
			cat := f.category(t, catID, tgt[0], tgt[1])
			ch := f.channel(t, child, tgt[0], tgt[1])
			assert.Equal(t, rbac.ChannelOverridablePermissions, cat.set)
			assert.Equal(t, strconv.FormatInt(int64(rbac.ChannelOverridablePermissions), 10), strconv.FormatInt(int64(cat.set), 10))
			assert.Equal(t, cat.without&vsetBits, ch.without)
			assert.Equal(t, cat.with&vsetBits, ch.with)
			assert.Equal(t, cat.ignored, ch.ignored)
			assert.NotZero(t, cat.without&rbac.PermViewTextChannels, "the category keeps bit 10")
			assert.NotEqual(t, cat.without, cat.with, "CONTROL: the target's row changes its value")
		})
	}
}

func TestEffectiveOverrides_Category_ValuesInsideUnion(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	catID := createTestCategory(t, ts, f.serverID, "eff-cat-union")
	r := ts.CreateTestRole(t, f.serverID, "server-only", 5, int64(rbac.PermKick|rbac.PermBan|rbac.PermViewTextChannels))
	holder := f.addMember(t, r)

	for name, tgt := range map[string][2]string{"role": {"role", r}, "user": {"user", holder.ID}} {
		t.Run(name, func(t *testing.T) {
			got := f.category(t, catID, tgt[0], tgt[1])
			assert.Zero(t, (got.without|got.with)&^rbac.ChannelOverridablePermissions)
			assert.NotZero(t, got.without&rbac.PermViewTextChannels, "CONTROL: an in-set bit is reported")
		})
	}
}

// The owner and bit-62 holders skip a category's overrides too: the bypasses
// do not depend on the scope.
func TestEffectiveOverrides_Category_OwnerAndAdministratorIgnoreOverrides(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	catID := createTestCategory(t, ts, f.serverID, "eff-cat-bypass")
	admin := ts.CreateTestRole(t, f.serverID, "administrator", 5, int64(rbac.PermAdministrator))
	adminMember := f.addMember(t, admin)
	denySpeak := func(t *testing.T, targetType, targetID string) {
		t.Helper()
		_, err := ts.DB.Exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, $3, $4, 0, $5)`, uuid.New().String(), catID, targetType, targetID, int64(rbac.PermSpeak))
		require.NoError(t, err)
	}
	denySpeak(t, "user", f.owner.ID)
	denySpeak(t, "user", adminMember.ID)
	denySpeak(t, "role", admin)

	t.Run("owner", func(t *testing.T) {
		got := f.category(t, catID, "user", f.owner.ID)
		assert.True(t, got.ignored)
		assert.Equal(t, rbac.OwnerPermissions&rbac.ChannelOverridablePermissions, got.without)
		assert.Equal(t, rbac.OwnerPermissions&rbac.ChannelOverridablePermissions, got.with)
	})
	t.Run("member with a bit-62 role", func(t *testing.T) {
		got := f.category(t, catID, "user", adminMember.ID)
		assert.True(t, got.ignored)
		assert.Equal(t, rbac.ChannelOverridablePermissions, got.without)
		assert.Equal(t, rbac.ChannelOverridablePermissions, got.with)
	})
	t.Run("bit-62 role", func(t *testing.T) {
		got := f.category(t, catID, "role", admin)
		assert.True(t, got.ignored)
		assert.Equal(t, rbac.ChannelOverridablePermissions, got.without)
		assert.Equal(t, rbac.ChannelOverridablePermissions, got.with)
	})
	t.Run("CONTROL: a plain member's user deny applies", func(t *testing.T) {
		denySpeak(t, "user", f.member.ID)
		got := f.category(t, catID, "user", f.member.ID)
		assert.False(t, got.ignored)
		assert.NotZero(t, got.without&rbac.PermSpeak, "@all grants Speak without the row")
		assert.Zero(t, got.with&rbac.PermSpeak)
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// A scope deleted after the handler's pool lookup
// ─────────────────────────────────────────────────────────────────────────────

const (
	channelScopeRead  = `FROM channels WHERE id = $1 AND server_id = $2`
	categoryScopeRead = `FROM channel_groups WHERE id = $1 AND server_id = $2`
)

// deleteScope is a hook callback that deletes a channel or a category on the
// fixture pool, so the delete commits beside the request's own transaction.
func deleteScope(ts *testhelpers.TestServer, query, id string) func() error {
	return func() error {
		_, err := ts.DB.Exec(query, id)
		return err
	}
}

// The handler finds the scope on the pool before it authorizes, and reads the
// values in a snapshot afterwards. A scope deleted before the snapshot is the
// route's own 404, never a 200 built from the empty rows the cascade left. A
// scope deleted once the snapshot is taken still reads as it was, so the
// values never mix the two states.
func TestEffectiveOverrides_ScopeDeletedAfterLookup(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newEffFixture(t, ts)
	target := f.addMember(t)
	_, b := f.defaultRole(t)
	require.NotZero(t, b&rbac.PermViewTextChannels, "@all must hold View Text for the seeded deny to show")
	viewText := int64(rbac.PermViewTextChannels)
	const targetMemberRead = `FROM server_members WHERE server_id = $1 AND user_id = $2`

	scopes := []struct {
		name, scopeRead, deleteSQL, notFound string
		path                                 func(string) string
		create                               func(t *testing.T) string
	}{
		{
			name:      "channel",
			scopeRead: channelScopeRead,
			deleteSQL: `DELETE FROM channels WHERE id = $1`,
			notFound:  `{"error":"Channel not found"}`,
			path:      channelEffectivePath,
			create: func(t *testing.T) string {
				// A text channel, so the delete cascades to no linked chat.
				id := ts.CreateTestChannel(t, f.serverID, "eff-gone")
				ts.CreateChannelOverride(t, id, "user", target.ID, 0, viewText)
				return id
			},
		},
		{
			name:      "category",
			scopeRead: categoryScopeRead,
			deleteSQL: `DELETE FROM channel_groups WHERE id = $1`,
			notFound:  `{"error":"Category not found"}`,
			path:      categoryEffectivePath,
			create: func(t *testing.T) string {
				id := createTestCategory(t, ts, f.serverID, "eff-gone-cat")
				_, err := ts.DB.Exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
					VALUES ($1, $2, 'user', $3, 0, $4)`, uuid.New().String(), id, target.ID, viewText)
				require.NoError(t, err)
				return id
			},
		},
	}
	for _, sc := range scopes {
		t.Run(sc.name+"/deleted before the snapshot", func(t *testing.T) {
			id := sc.create(t)
			path := effectiveURL(sc.path(id), "user", target.ID)
			hook.ArmArg([]string{sc.scopeRead}, id, deleteScope(ts, sc.deleteSQL, id), nil)
			w := f.get(path, f.owner.AccessToken)
			seen, betweenErr := hook.Report()
			require.Equal(t, 1, seen, "the in-snapshot scope read must fire the hook")
			require.NoError(t, betweenErr)
			assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
			assert.JSONEq(t, sc.notFound, w.Body.String())
		})
		t.Run(sc.name+"/deleted inside the snapshot", func(t *testing.T) {
			id := sc.create(t)
			path := effectiveURL(sc.path(id), "user", target.ID)
			// The owner's own reads carry the owner's id, so only the
			// target's membership read matches.
			hook.ArmArg([]string{targetMemberRead}, target.ID, deleteScope(ts, sc.deleteSQL, id), nil)
			got := decodeEffective(t, f.get(path, f.owner.AccessToken))
			seen, betweenErr := hook.Report()
			require.Equal(t, 1, seen, "the target's membership read must fire the hook")
			require.NoError(t, betweenErr)
			assert.False(t, got.ignored)
			assert.NotZero(t, got.without&rbac.PermViewTextChannels, "without the row the target sees the scope")
			assert.Zero(t, got.with&rbac.PermViewTextChannels, "the snapshot still holds the deleted scope's row")

			w := f.get(path, f.owner.AccessToken)
			assert.Equal(t, http.StatusNotFound, w.Code, "CONTROL: the scope is gone now: %s", w.Body.String())
		})
	}
}

// ListChannelOverrides reads its rows the same way: a channel deleted before
// the snapshot is a 404, not an empty list, and one deleted inside it still
// lists its rows.
func TestListChannelOverrides_ChannelDeletedAfterLookup(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newEffFixture(t, ts)
	target := f.addMember(t)
	const deleteChannel = `DELETE FROM channels WHERE id = $1`
	seeded := func(t *testing.T) string {
		t.Helper()
		id := ts.CreateTestChannel(t, f.serverID, "list-gone")
		ts.CreateChannelOverride(t, id, "user", target.ID, 0, int64(rbac.PermViewTextChannels))
		return id
	}

	t.Run("deleted before the snapshot", func(t *testing.T) {
		id := seeded(t)
		hook.ArmArg([]string{channelScopeRead}, id, deleteScope(ts, deleteChannel, id), nil)
		w := f.get(channelOverridesPath(id), f.owner.AccessToken)
		seen, betweenErr := hook.Report()
		require.Equal(t, 1, seen, "the in-snapshot channel read must fire the hook")
		require.NoError(t, betweenErr)
		assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		assert.JSONEq(t, `{"error":"Channel not found"}`, w.Body.String())
	})
	t.Run("deleted inside the snapshot", func(t *testing.T) {
		id := seeded(t)
		hook.ArmArg([]string{`ORDER BY target_type, created_at`}, id, deleteScope(ts, deleteChannel, id), nil)
		w := f.get(channelOverridesPath(id), f.owner.AccessToken)
		seen, betweenErr := hook.Report()
		require.Equal(t, 1, seen, "the override list read must fire the hook")
		require.NoError(t, betweenErr)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			Overrides []struct {
				TargetID string `json:"target_id"`
			} `json:"overrides"`
			OverridablePermissions string `json:"overridable_permissions"`
		}
		testhelpers.ParseJSON(t, w, &body)
		require.Len(t, body.Overrides, 1, "the snapshot still holds the deleted channel's row")
		assert.Equal(t, target.ID, body.Overrides[0].TargetID)
		assert.Equal(t, strconv.FormatInt(int64(rbac.TextChannelOverridablePermissions), 10), body.OverridablePermissions)

		w = f.get(channelOverridesPath(id), f.owner.AccessToken)
		assert.Equal(t, http.StatusNotFound, w.Code, "CONTROL: the channel is gone now: %s", w.Body.String())
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// capabilities.effective_permissions
// ─────────────────────────────────────────────────────────────────────────────

type capabilitiesBody struct {
	Capabilities struct {
		EffectivePermissions    *bool `json:"effective_permissions"`
		ChannelScopedManagement *bool `json:"channel_scoped_management"`
	} `json:"capabilities"`
}

// Both override list GETs advertise the effective endpoints; GET
// /channels/{id}/permissions, which has no such feature, does not.
func TestListOverrides_EffectivePermissionsCapability(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	text := ts.CreateTestChannel(t, f.serverID, "cap-text")
	voice := ts.CreateVoiceChannel(t, f.serverID, "cap-voice")
	catID := createTestCategory(t, ts, f.serverID, "cap-category")

	decode := func(t *testing.T, path string) capabilitiesBody {
		t.Helper()
		w := f.get(path, f.owner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body capabilitiesBody
		testhelpers.ParseJSON(t, w, &body)
		return body
	}

	for name, path := range map[string]string{
		"text channel list":  channelOverridesPath(text),
		"voice channel list": channelOverridesPath(voice),
		"category list":      categoryOverridesPath(catID),
	} {
		t.Run(name, func(t *testing.T) {
			caps := decode(t, path).Capabilities
			require.NotNil(t, caps.EffectivePermissions, "effective_permissions must be present")
			assert.True(t, *caps.EffectivePermissions)
			require.NotNil(t, caps.ChannelScopedManagement, "channel_scoped_management must stay")
			assert.True(t, *caps.ChannelScopedManagement)
		})
	}

	t.Run("GET /channels/{id}/permissions keeps only channel_scoped_management", func(t *testing.T) {
		caps := decode(t, channelPermissionsPath(text)).Capabilities
		assert.Nil(t, caps.EffectivePermissions)
		require.NotNil(t, caps.ChannelScopedManagement)
		assert.True(t, *caps.ChannelScopedManagement)
	})
}
