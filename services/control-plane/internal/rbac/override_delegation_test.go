package rbac

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// A delegated read that cannot decide logs its fixed class and, for a
// database error, the SQLSTATE, never the cause's text (#477 Phase 8 row 1).
func TestDelegationCheckFailure_LogArgs(t *testing.T) {
	secret := "11111111-2222-3333-4444-555555555555"
	dbErr := fmt.Errorf("wrap: %w", &pq.Error{Code: "40001", Message: "conflict on " + secret})
	args := delegationCheckFailure{class: "delegated_prior_row", cause: dbErr}.logArgs()
	assert.Equal(t, []any{"failure_class", "delegated_prior_row", "sqlstate", "40001"}, args)
	assert.NotContains(t, fmt.Sprint(args...), secret)

	args = delegationCheckFailure{class: "delegated_target_id", cause: errors.New("bad id " + secret)}.logArgs()
	assert.Equal(t, []any{"failure_class", "delegated_target_id"}, args)
}

// An EnrollmentDenial read failure on the delegated path is a
// delegationCheckFailure, so the pool falls through like the bit-30 probe;
// RS5 and no denial pass through unchanged (#477 Phase 8 row 10).
func TestDelegatedRS5(t *testing.T) {
	require.NoError(t, delegatedRS5(nil, "c"))

	rs5 := stepup.EnrollmentRequired()
	assert.Same(t, rs5, delegatedRS5(rs5, "c"))

	cause := errors.New("read failed")
	got := delegatedRS5(stepup.VerificationFailed(cause), "delegated_rs5_server_read")
	var failure delegationCheckFailure
	require.ErrorAs(t, got, &failure)
	assert.Equal(t, "delegated_rs5_server_read", failure.class)
	assert.ErrorIs(t, got, cause)
	var stepErr *stepup.Error
	assert.False(t, errors.As(got, &stepErr), "the pool must not write a 500 for it")
	assert.Equal(t, http.StatusInternalServerError, stepup.VerificationFailed(cause).Status)
}

// TestDelegatedOverrideDecision_Table pins rules R1-R7 of spec §7.2 on the pure
// decision. Every refusing row asserts the specific rule sentinel and the
// parent with errors.Is, and that no other rule's sentinel matches, so a rule
// that fires in place of another is caught. Messages are never compared.
func TestDelegatedOverrideDecision_Table(t *testing.T) {
	const (
		send  = PermSendMessages
		view  = PermViewTextChannels
		bit3  = PermManageChannels
		bit30 = PermManageChannelPermissions
		bit62 = PermAdministrator
	)
	held := send | view | bit30 // what a delegated actor typically holds
	role := overrideTarget{targetType: "role", position: 1, actorMaxPosition: 5}
	allRole := overrideTarget{targetType: "role", isDefault: true, position: 0, actorMaxPosition: 5}
	user := overrideTarget{targetType: "user", actorOutranks: true}
	bits := func(allow, deny Permission) *overrideBits { return &overrideBits{allow: allow, deny: deny} }
	none := overrideBits{}

	allSentinels := []error{
		errDelegationR2ChangesManagerBit, errDelegationR3RowCarriesManagerBit, errDelegationR4ChangedBitNotHeld,
		errDelegationR5SelfGain, errDelegationR6TargetIsActor, errDelegationR6TargetNotOutranked,
		errDelegationR7RoleNotBelowActor, errDelegationUnknownTargetType,
	}

	rows := []struct {
		name                        string
		masked, rawBefore, rawAfter Permission
		prior                       overrideBits
		next                        *overrideBits
		supersedes                  bool // the write supersedes a live move grant
		target                      overrideTarget
		want                        error // nil means the write passes
	}{
		// Passing controls.
		{name: "pass: role upsert of a held bit", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0), target: role},
		{name: "pass: role upsert that denies a held bit", masked: held, rawBefore: held, rawAfter: held - send, prior: none, next: bits(0, send), target: role},
		{name: "pass: user outranked", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0), target: user},
		{name: "pass: @all write of a held bit", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(0, view), target: allRole},
		{name: "pass: @all passes whatever the positions", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{targetType: "role", isDefault: true, position: 9, actorMaxPosition: 0}},
		{name: "pass: role strictly lower", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{targetType: "role", position: 4, actorMaxPosition: 5}},
		{name: "pass: delete of a row whose bits the actor holds", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send, deny: view}, next: nil, target: role},
		{name: "pass: no-op write on a role the actor outranks", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send}, next: bits(send, 0), target: role},
		{name: "pass: masked holds the changed bit, raw agrees", masked: send | view, rawBefore: send | view, rawAfter: send | view,
			prior: none, next: bits(view, 0), target: role},

		// Rule order: the first refusing rule wins (R2, R3, R4, R5, then R6/R7).
		{name: "order: R4 and R5 both fail, R4 is reported", masked: send, rawBefore: send, rawAfter: send | view,
			prior: none, next: bits(view, 0), target: role, want: errDelegationR4ChangedBitNotHeld},
		{name: "order: R5 and R6 both fail, R5 is reported", masked: held, rawBefore: send, rawAfter: send | view,
			prior: none, next: bits(view, 0), target: overrideTarget{targetType: "user", isActor: true}, want: errDelegationR5SelfGain},
		{name: "R4: masked narrower than raw (MFA mask) refuses a bit raw holds", masked: send, rawBefore: send | view, rawAfter: send | view,
			prior: none, next: bits(view, 0), target: role, want: errDelegationR4ChangedBitNotHeld},

		// R2: the write changes bit 3, 30 or 62.
		{name: "R2: bit 62 allow added", masked: held | bit62, rawBefore: held, rawAfter: held, prior: none, next: bits(bit62, 0), target: role,
			want: errDelegationR2ChangesManagerBit},
		{name: "R2: bit 62 deny added", masked: held | bit62, rawBefore: held, rawAfter: held, prior: none, next: bits(0, bit62), target: role,
			want: errDelegationR2ChangesManagerBit},
		{name: "R2: bit 3 allow added", masked: held | bit3, rawBefore: held, rawAfter: held, prior: none, next: bits(bit3, 0), target: role,
			want: errDelegationR2ChangesManagerBit},
		{name: "R2: bit 30 deny added", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(0, bit30), target: role,
			want: errDelegationR2ChangesManagerBit},
		{name: "R2: bits 3 and 30 together", masked: held | bit3, rawBefore: held, rawAfter: held, prior: none, next: bits(bit3|bit30, 0), target: role,
			want: errDelegationR2ChangesManagerBit},
		{name: "R2: bit 3 and 30 added next to a harmless bit", masked: held | bit3, rawBefore: held, rawAfter: held, prior: none,
			next: bits(send|bit3, bit30), target: role, want: errDelegationR2ChangesManagerBit},
		{name: "R2: a legacy bit-62 deny removed by an edit", masked: held | bit62, rawBefore: held, rawAfter: held,
			prior: overrideBits{deny: bit62}, next: bits(send, 0), target: role, want: errDelegationR2ChangesManagerBit},

		// R3: the stored row carries bit 3, 30 or 62 (changed or not).
		{name: "R3: stored bit 62 allow, only bit 11 edited", masked: held | bit62, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: bit62}, next: bits(bit62|send, 0), target: role, want: errDelegationR3RowCarriesManagerBit},
		{name: "R3: stored bit 3, unchanged by the edit", masked: held | bit3, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: bit3}, next: bits(bit3|send, 0), target: role, want: errDelegationR3RowCarriesManagerBit},
		{name: "R3: stored bit 30 deny, unchanged by the edit", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{deny: bit30}, next: bits(send, bit30), target: role, want: errDelegationR3RowCarriesManagerBit},
		{name: "R3: stored bit 3 and 30, no-op write", masked: held | bit3, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: bit3 | bit30}, next: bits(bit3|bit30, 0), target: role, want: errDelegationR3RowCarriesManagerBit},

		// R4: the actor holds every changed bit.
		{name: "R4: changed allow bit not held", masked: send, rawBefore: send, rawAfter: send, prior: none, next: bits(view, 0), target: role,
			want: errDelegationR4ChangedBitNotHeld},
		{name: "R4: changed deny bit not held", masked: send, rawBefore: send, rawAfter: send, prior: none, next: bits(0, view), target: role,
			want: errDelegationR4ChangedBitNotHeld},
		{name: "R4: delete of a row carrying a bit not held", masked: send, rawBefore: send, rawAfter: send,
			prior: overrideBits{allow: send, deny: view}, next: nil, target: role, want: errDelegationR4ChangedBitNotHeld},
		{name: "R4: bit 62 in actorMasked confers no other bit", masked: bit62, rawBefore: bit62, rawAfter: bit62, prior: none, next: bits(send, 0), target: role,
			want: errDelegationR4ChangedBitNotHeld},
		{name: "R4: @all write of a bit the actor lacks", masked: send, rawBefore: send, rawAfter: send, prior: none, next: bits(view, 0), target: allRole,
			want: errDelegationR4ChangedBitNotHeld},

		// R4 on a supersession: every bit of next counts as changed, so a
		// re-PUT of a move grant's own bits needs every one of them held. The
		// same no-op write without the flag passes, so the flag is what refuses.
		{name: "R4: superseding a move grant with its own bits, one not held", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send | PermSpeak}, next: bits(send|PermSpeak, 0), supersedes: true, target: user,
			want: errDelegationR4ChangedBitNotHeld},
		{name: "R4: superseding a move grant adds a deny bit not held", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send}, next: bits(send, PermSpeak), supersedes: true, target: user,
			want: errDelegationR4ChangedBitNotHeld},
		{name: "pass: the same no-op write that supersedes nothing", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send | PermSpeak}, next: bits(send|PermSpeak, 0), target: user},
		{name: "pass: superseding a move grant whose every bit the actor holds", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send | view}, next: bits(send|view, 0), supersedes: true, target: user},
		{name: "R3 before R4 on a supersession: the real prior row carries bit 30", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: bit30 | PermSpeak}, next: bits(bit30|PermSpeak, 0), supersedes: true, target: user,
			want: errDelegationR3RowCarriesManagerBit},

		// R5: no self-gain on the raw values.
		{name: "R5: delete frees the actor", masked: held, rawBefore: held - send, rawAfter: held,
			prior: overrideBits{deny: send}, next: nil, target: role, want: errDelegationR5SelfGain},
		{name: "R5: @all deny removal frees the actor", masked: held, rawBefore: held - send, rawAfter: held,
			prior: overrideBits{deny: send}, next: bits(0, 0), target: allRole, want: errDelegationR5SelfGain},
		{name: "R5: write gains a bit the actor lacked before", masked: held, rawBefore: send, rawAfter: send | view,
			prior: none, next: bits(view, 0), target: role, want: errDelegationR5SelfGain},

		// R6: user target.
		{name: "R6: no-op write to the actor's own user row", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send}, next: bits(send, 0), target: overrideTarget{targetType: "user", isActor: true, actorOutranks: true},
			want: errDelegationR6TargetIsActor},
		{name: "R6: the actor targeting themself, not outranked", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{targetType: "user", isActor: true}, want: errDelegationR6TargetIsActor},
		{name: "R6: user target not outranked", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{targetType: "user"}, want: errDelegationR6TargetNotOutranked},
		{name: "R6: delete on a user target not outranked", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send}, next: nil, target: overrideTarget{targetType: "user"}, want: errDelegationR6TargetNotOutranked},

		// R7: role target strictly below the actor's highest role.
		{name: "R7: equal position", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{targetType: "role", position: 5, actorMaxPosition: 5}, want: errDelegationR7RoleNotBelowActor},
		{name: "R7: higher position", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{targetType: "role", position: 6, actorMaxPosition: 5}, want: errDelegationR7RoleNotBelowActor},
		{name: "R7: actor with no role, position 0 is not below", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{targetType: "role", position: 0, actorMaxPosition: 0}, want: errDelegationR7RoleNotBelowActor},
		{name: "R7: no-op write on an equal-position role", masked: held, rawBefore: held, rawAfter: held,
			prior: overrideBits{allow: send}, next: bits(send, 0),
			target: overrideTarget{targetType: "role", position: 5, actorMaxPosition: 5}, want: errDelegationR7RoleNotBelowActor},

		// Unknown target type: refused, never let through.
		{name: "unknown target type", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{targetType: "channel", actorOutranks: true, isDefault: true}, want: errDelegationUnknownTargetType},
		{name: "empty target type", masked: held, rawBefore: held, rawAfter: held, prior: none, next: bits(send, 0),
			target: overrideTarget{}, want: errDelegationUnknownTargetType},
	}

	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			err := delegatedOverrideDecision(tc.masked, tc.rawBefore, tc.rawAfter, tc.prior, tc.next, tc.supersedes, tc.target)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.want, "the specific rule refused")
			assert.ErrorIs(t, err, errDelegatedOverrideRefused, "every refusal wraps the parent")
			for _, other := range allSentinels {
				if !errors.Is(tc.want, other) {
					assert.NotErrorIs(t, err, other, "no other rule's sentinel matches")
				}
			}
		})
	}
}

// A delete is decided as next = (0, 0): the same prior row refuses identically
// whether next is nil or the explicit zero row, and both pass when held.
func TestDelegatedOverrideDecision_DeleteIsZeroRow(t *testing.T) {
	const held = PermSendMessages | PermViewTextChannels
	role := overrideTarget{targetType: "role", position: 1, actorMaxPosition: 5}
	prior := overrideBits{allow: PermSendMessages, deny: PermViewTextChannels}
	zero := &overrideBits{}

	assert.Equal(t,
		delegatedOverrideDecision(held, held, held, prior, nil, false, role),
		delegatedOverrideDecision(held, held, held, prior, zero, false, role))
	require.NoError(t, delegatedOverrideDecision(held, held, held, prior, nil, false, role))

	lacking := PermSendMessages
	errNil := delegatedOverrideDecision(lacking, lacking, lacking, prior, nil, false, role)
	errZero := delegatedOverrideDecision(lacking, lacking, lacking, prior, zero, false, role)
	require.ErrorIs(t, errNil, errDelegationR4ChangedBitNotHeld)
	require.ErrorIs(t, errZero, errDelegationR4ChangedBitNotHeld)
}

// Both channel override 500 sites, the upsert's and the delete's, log a
// delegated read failure through logOverrideWriteFailure: the class, the
// SQLSTATE, the server and the channel, and never the cause text (#477 Phase 8
// row 1, round 3 C3). Kills: either site reverted to "error", err (the cause
// text appears and the class does not), or the ids dropped.
func TestOverrideWriteFailureSites_LogClassAndSQLStateWithoutCause(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const cause = "cause-text-that-must-not-log"
	err := fmt.Errorf("wrapped: %w", delegationCheckFailure{
		class: "delegated_prior_row", cause: &pq.Error{Code: "57014", Message: cause},
	})
	sites := map[string]func(h *Handler, c *gin.Context){
		"upsert": func(h *Handler, c *gin.Context) {
			h.respondChannelOverrideWriteError(c, "server-1", "channel-1", channelOverrideWriteState{}, err)
		},
		"delete": func(h *Handler, c *gin.Context) {
			h.respondChannelOverrideDeleteError(c, "server-1", "channel-1", nil, err)
		},
	}
	for name, respond := range sites {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPut, "/", nil)
			respond(&Handler{log: logger.NewWithWriter(&out)}, c)
			require.Equal(t, http.StatusInternalServerError, w.Code)
			logged := out.String()
			for _, want := range []string{"failure_class=delegated_prior_row", "sqlstate=57014", "server_id=server-1", "channel_id=channel-1"} {
				assert.Contains(t, logged, want)
			}
			assert.NotContains(t, logged, cause)
		})
	}
}
