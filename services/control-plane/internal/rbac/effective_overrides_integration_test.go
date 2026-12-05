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

// anyRankSeedMask is bits 33-35 (the voice any-rank bits). Seeded
// override rows clear it, so they meet SH PR 1's CHECKs on either side of it;
// before SH PR 1 widens the voice set the clear is a no-op. Once SH PR 1 is in
// the stack it may be replaced by rbac.AnyRankPermissions.
const anyRankSeedMask = 0xE00000000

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

// Authorize before reveal (§7.3 step 3): a caller the list GET refuses gets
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

// Values are raw (D-P13): an unenrolled target on an enforcing server reads
// what an enrolled one reads, dangerous bits included.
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
	require.Equal(t, int64(rbac.PermViewTextChannels|rbac.PermMuteMembers|rbac.PermDeafenMembers|rbac.PermMoveMembers)|anyRankSeedMask, int64(stored))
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

// For every stored row on a channel, with_override == (without | allow) &^ deny.
func TestEffectiveOverrides_Channel_ClientFormulaHoldsForEveryStoredRow(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newEffFixture(t, ts)
	x := ts.CreateVoiceChannel(t, f.serverID, "eff-formula")
	//nolint:gosec // G404: a fixed seed makes the seeded rows reproducible; this is not security randomness.
	rng := rand.New(rand.NewPCG(71, 452))
	rowBits := func() int64 { return int64((rbac.Permission(rng.Int64()) & vsetBits) &^ anyRankSeedMask) }

	everyone, _ := f.defaultRole(t)
	ts.CreateChannelOverride(t, x, "role", everyone, rowBits(), rowBits())
	roles := make([]string, 3)
	for i := range roles {
		perms := (rbac.Permission(rng.Int64()) &^ rbac.PermAdministrator) &^ anyRankSeedMask
		roles[i] = ts.CreateTestRole(t, f.serverID, "formula-"+strconv.Itoa(i), 5+i, int64(perms))
		ts.CreateChannelOverride(t, x, "role", roles[i], rowBits(), rowBits())
	}
	for range 6 {
		var held []string
		for _, r := range roles {
			if rng.IntN(2) == 1 {
				held = append(held, r)
			}
		}
		m := f.addMember(t, held...)
		ts.CreateChannelOverride(t, x, "user", m.ID, rowBits(), rowBits())
	}

	type storedRow struct {
		targetType, targetID string
		allow, deny          rbac.Permission
	}
	var stored []storedRow
	rows, err := ts.DB.Query(`SELECT target_type, target_id, allow, deny FROM channel_permission_overrides WHERE channel_id = $1`, x)
	require.NoError(t, err)
	for rows.Next() {
		var r storedRow
		require.NoError(t, rows.Scan(&r.targetType, &r.targetID, &r.allow, &r.deny))
		stored = append(stored, r)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.Len(t, stored, 10, "@all, 3 role rows and 6 member rows")

	for _, r := range stored {
		got := f.channel(t, x, r.targetType, r.targetID)
		assert.False(t, got.ignored, "%s %s", r.targetType, r.targetID)
		assert.Equal(t, (got.without|r.allow)&^r.deny, got.with, "%s %s", r.targetType, r.targetID)
	}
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

// A linked chat has no permissions of its own (#467, D8): its values are its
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
// /channels/{id}/permissions, which has no such feature, does not (D-P20).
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
