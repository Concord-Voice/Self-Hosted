# Withhold `enroll_existing` from the self-host authority's delegation scope

- **Issue:** #611 (not filed yet; proposed title and body under "Open questions for the lead")
- **Date:** 2026-12-11
- **Repository:** Self-Hosted, at `origin/main` 1ade9fc1
- **Intended path:** `docs/superpowers/specs/2026-12-11-611-authority-scope-enroll-existing-design.md`
- **Status:** Draft for lead review (Phase 2)

## 1. Problem

`concord-selfhost authority init` and `authority upgrade` write the first
delegation of a new account-key authority realm. They take its `scope` from one
constant, which today lists all 15 scope values, `enroll_existing` included:

- `infrastructure/deploy/selfhost-authority.sh:37-38` sets
  `AUTHORITY_SCOPE='add_device bind_recovery cancel_pending cancel_recovery_bind enroll_existing enroll_new erase recover replace_root revoke_root rotate_ek rotate_root status suspend unsuspend'`.
- `_authority_init_keys` splits that constant into the JSON `scope` array of
  `delegation-1.json` (`selfhost-authority.sh:356-363`). Init and upgrade share
  this path (`verb_authority`, `selfhost-authority.sh:50-56`).

`enroll_existing` moves an account that existed before the authority (a member
of the sealed legacy population) onto an account root (contract §2.9 rows 2-4).
The design of record admits it to a production scope only after two client
safeguards ship. The first is retention of the legacy signing key through a
forced sign-out (DoR D-102). The second is the own-pin check while an account
is absent (DoR D-183). The authority implements and tests rows 2-4 under a test
delegation, but production scope leaves the op out until then (DoR D-168).
Neither safeguard ships yet, so the self-host installer grants an op that the
design does not yet allow.

The authority obeys the scope of the delegation it signs under. Step 2 of
`policy.Admit` refuses an op that is not in scope with `policy_disabled`
(`services/control-plane/internal/authority/policy/policy.go:68-70`). The
second admission path does the same (`policy/private.go:83`). Clients do the same
for results (`internal/authoritycontract/trustcheck.go:52-61`,
`out_of_scope`). So the delegation's scope is the control. Removing the op
from it is enough to withhold the op in all three places.

### Upgrade path: does anything rewrite the scope of an existing install?

No. `init` and `upgrade` shipped in v0.4.0 (`CHANGELOG.md`: `## [0.4.0] - 2026-12-01`), and v0.4.1 also has
them (`git show v0.4.0:infrastructure/deploy/selfhost-authority.sh` has
`AUTHORITY_SCOPE=`; v0.3.0 does not). An operator who ran either verb on
v0.4.x holds delegation 1 with `enroll_existing`. Nothing changes that later:

- **`authority upgrade` is not an in-place upgrade.** It sets up a new realm on
  an install that already has accounts. It refuses when `AUTHORITY_DIR` exists
  (`selfhost-authority.sh:267`), so running it again on a realm that exists
  does nothing.
- **`up` and `update` do not touch trust.** `_authority_lifecycle up` rebuilds
  the image, migrates, and recreates the authority
  (`selfhost-authority.sh:467-491`). It never reads or writes a delegation.
- **`authority renew` copies the scope forward.** It loads the current
  `ceremony/delegation-$serial.json` and changes only serial, min-valid serial,
  RSK, CAK, TLS keys and window (`selfhost-authority.sh:496-498` "everything
  else as the current delegation has it"; the `d.update(...)` at `:583-585`).
  The scope stays the same. The shell test asserts this
  (`infrastructure/deploy/tests/test-selfhost-authority.sh:266-267`).

So changing line 38 alone fixes only realms that are created after the release
that ships this change. Existing realms keep `enroll_existing` through every
renewal. This spec also changes `renew` (§3.2).

## 2. Decisions applied

| # | Decision | Effect here |
|---|----------|-------------|
| 1 | Lead decision of 2026-12-11: remove `enroll_existing` from the self-host authority scope now. Enable it only after legacy-key retention (D-102) and the own-pin check (D-183) ship. | §3.1, §3.2 |
| 2 | DoR D-168: the authority implements rows 2-4 and tests them under a test delegation that has the op in scope. A later change owns enablement. | Contract vectors and authority tests keep the op (§4) |
| 3 | DoR D-17/D-102: launch scope is the published ops plus `status` and `add_device`, with `enroll_existing` gated on retention. | The 14-value scope in §3.1 |
| 4 | Approval item S14-3 (this batch): the installer stops granting the op at init and upgrade. `scripts/authority-vectors` keeps it. Existing accounts enroll only after a later release. | Scope of this change |

## 3. Design

### 3.1 New realms: drop the op from `AUTHORITY_SCOPE`

`selfhost-authority.sh:37-38` becomes:

```bash
# The delegation scope that init, upgrade and renew grant, sorted; checked by
# the same test. enroll_existing is withheld until legacy-key retention and the
# own-pin check ship (DoR D-102, D-168, D-183); the contract still defines it.
readonly AUTHORITY_SCOPE='add_device bind_recovery cancel_pending cancel_recovery_bind enroll_new erase recover replace_root revoke_root rotate_ek rotate_root status suspend unsuspend'
```

The result is 14 values. The contract's `scope` field takes 1 to 15 values from
`scopeValues` (`internal/authoritycontract/msg_trust.go:49`,
`enums.go:136-140`), so 14 is valid. `status` stays, which restore and status
reads need (`authoritycontract/restore.go:74-81`,
`authority/store/reads.go:149`).

### 3.2 Existing realms: `renew` drops any op that `AUTHORITY_SCOPE` leaves out

In `_authority_renew_keys`, the Python step that writes the next spec
(`selfhost-authority.sh:579-590`) gets one more argument, `$AUTHORITY_SCOPE`.
It sets `scope` to the current scope **intersected** with that set, keeping the
current order (which is sorted). It prints the dropped values on stdout, and
the shell keeps them in a variable:

```python
allowed = set(scope_arg.split())
dropped = [s for s in d["scope"] if s not in allowed]
d["scope"] = [s for s in d["scope"] if s in allowed]
if not d["scope"]: sys.exit("no scope value is left")   # cannot happen: status is always kept
print(" ".join(dropped))
```

The shell tells the operator about a dropped value only after the swap
succeeds, at the point of no return (`selfhost-authority.sh:612-613`). It prints
`Delegation N no longer grants OP.` there. If sign-delegation, add-trust, the
place step or the swap fails, renew unstages, the realm keeps the op, and
renew says nothing about a dropped value.

Reasons for this design:

- **Intersect, never widen.** Renew does not add an op that the current
  delegation leaves out. A later release that enables `enroll_existing` must
  decide how an existing realm gains it. The decision is about the safeguards,
  not about the date a renewal happens to run.
- **The narrowing takes effect.** Renew sets `min_valid_serial` to the new
  serial and swaps in a new RSK (`:583`, §2.16). The authority installs the new
  delegation when it starts and signs only under it. `policy.Admit` reads the
  scope from that signing delegation (`authority/store/commit.go:74`,
  `device.go:248`). So after the renew, `enroll_existing` gets `policy_disabled`.
- **No change to the renew sequence.** The step still writes the spec with
  `open(dst, "x")`, and a failure still calls `_authority_renew_unstage`. The
  sign, add-trust, swap and point-of-no-return logic is unchanged.

The comment block above `_authority_renew` (`:496-511`) gets one sentence:
"The scope keeps only the values in AUTHORITY_SCOPE, so a renewal drops an op
that this release withholds and never adds one."

### 3.3 Operator-facing text

- `concord-selfhost` help for `authority renew` (`infrastructure/deploy/concord-selfhost:273-278`)
  adds: "it also drops any scope value this release no longer grants".
- CHANGELOG `[Prerelease]` → `### Changed`: one line under `**Self-host:**`
  (text in the plan, Task 4). It tells operators who ran `authority init` or
  `upgrade` on 0.4.x to run `concord-selfhost authority renew` once.
- Init/upgrade success text (`:396-410`) is unchanged.

### 3.4 Files touched

| File | Change |
|------|--------|
| `infrastructure/deploy/selfhost-authority.sh` | §3.1 constant and comment; §3.2 renew intersection and comment |
| `services/control-plane/cmd/authority-ceremony/selfhost_script_test.go` | Expected scope = contract scope values minus `enroll_existing`; consumer test through `policy.Admit` |
| `infrastructure/deploy/tests/test-selfhost-authority.sh` | First delegation has 14 values without the op; a renew of a 15-value delegation drops it |
| `infrastructure/deploy/concord-selfhost` | Help line (§3.3) |
| `CHANGELOG.md` | One `### Changed` line |

No migrations, lockfiles, compose files, workflows or contract code change.

## 4. Out of scope

- **Enabling `enroll_existing`.** That is a later release, after legacy-key
  retention (D-102) and the own-pin check (D-183) ship (DoR D-168; lead
  decision of 2026-12-11).
- **Contract and vectors.** `scripts/authority-vectors/gen.mjs` (for example
  `:99-101`, `:3097-3151`), `internal/authoritycontract` (`OpEnrollExisting`,
  `enums.go:8`; `scopeValues`) and the authority's store and policy tests keep
  the op. They use a test realm whose default scope has all 15 values
  (`internal/authority/authoritytest/realm.go:81-87,152`).
- **The authority database `CHECK` lists**
  (`internal/authority/store/migrations/000001_authority.up.sql:255,280`).
  Their op enums stay.
- **A hard-coded refusal inside the authority** that ignores scope. Open
  question 3 covers it.
- **Forcing a renew on existing realms.** `up`, `update` and `health` do not
  renew. Open question 2 covers a warning.

## 5. Acceptance criteria

No issue exists yet. These are the ACs of the proposed issue (§9). None are
added beyond it.

1. `authority init` and `authority upgrade` write a first delegation whose
   `scope` is the sorted 14 values without `enroll_existing`.
2. `authority renew` on a realm whose current delegation lists
   `enroll_existing` signs a next delegation without it. It keeps every other
   current value, and it reports the dropped value.
3. `authority renew` never adds a scope value that the current delegation
   leaves out.
4. The contract test checks the script's scope against the contract's values
   minus `enroll_existing`. It also proves that the authority's admission
   refuses `enroll_existing` with `policy_disabled` under that scope.
5. The contract, the authority's tests and `scripts/authority-vectors` keep
   `enroll_existing` unchanged.
6. The changelog and the `renew` help say that renew drops a withheld op, and
   tell 0.4.x operators who already set up an authority to run
   `authority renew` once.

AC note for the lead: ACs 2 and 3 go beyond the approval item's text ("stop
granting that op at init and upgrade"). I added them because, without them,
the item would not reach realms that already exist (§1). If you want a
line-38-only change, drop ACs 2, 3 and the second half of AC 6.

## 6. Security considerations

- **Effect.** After this change, a new realm never signs `enroll_existing`.
  An existing realm stops signing it at its next renew. Before then, nothing
  calls the authority: the control plane has no client integration yet
  (`selfhost-authority.sh:6-10`, `:406-410`). So the remaining
  window has no live caller.
- **Residual: renewal is manual.** A v0.4.x realm keeps the op until its
  operator runs `renew`, and delegation 1 lives up to 180 days
  (`AUTHORITY_LIFETIME_MS`, `:42`). The release that ships the client
  integration must not depend on an operator having renewed. Open question 2
  proposes a check.
- **Old delegations.** Delegation 1 stays in the trust history. A renew sets
  `min_valid_serial` to the new serial and replaces the RSK. Statuses under the
  old serial then report `status_superseded`
  (`authoritycontract/trustcheck.go:81-87`). The authority no longer holds the
  old RSK, so it cannot sign new results under delegation 1.
- **Fail closed.** If the intersection leaves no value, renew stops before it
  signs (`sys.exit`, then `_authority_renew_unstage`). This cannot happen
  today, because `status` is in both sets.
- **No widening.** Renew cannot grant an op that the current delegation does
  not have, even if a later `AUTHORITY_SCOPE` lists it.
- **Placeholders.** None of the touched lines holds an `[internal]`
  placeholder (checked: 0 in each file).

## 7. Test strategy

| Level | Test | Asserts |
|-------|------|---------|
| Go, contract | `TestSelfhostAuthorityScriptMatchesTheContract` (`selfhost_script_test.go:22-48`) | `AUTHORITY_SCOPE` == sorted contract scope values minus `OpEnrollExisting`; the op is absent |
| Go, consumer | New `TestSelfhostAuthorityScopeRefusesEnrollExisting` in the same file | `policy.Admit` with `Scope` = the script's value and `Op = enroll_existing` returns `RefusalPolicyDisabled`. A sibling case with `enroll_new` does not return `policy_disabled`, so the test is not vacuous. This tests the seam where the scope is used (`.claude/rules/domains/tests.md` "Test the consumer, not the handshake"). |
| Shell, init | `test-selfhost-authority.sh:190-202` | `len(scope) == 14`, `"enroll_existing" not in scope`, sorted |
| Shell, renew (existing) | `:256-268` | Unchanged: a renew of a 14-value delegation keeps the same scope |
| Shell, renew (legacy realm) | New block after `:268` | Add `enroll_existing` to the current `delegation-N.json` (as a v0.4.x realm has it), renew, then check: the next spec lacks it, keeps the other 14, and the output names the dropped value |
| Shell, no widening | Same block | Remove `suspend` from the current spec, renew, and check that the next spec still lacks `suspend` |

Commands (all from the repository root):

- `cd services/control-plane && go test ./cmd/authority-ceremony/ -run 'TestSelfhostAuthority' -count=1`
- `cd services/control-plane && go test ./internal/authority/policy/ ./internal/authoritycontract/ -count=1`
  (a regression check: these must still pass with no change)
- `bash infrastructure/deploy/tests/test-selfhost-authority.sh` (Linux; on the
  Mac, `scripts/tests/run-selfhost-deploy-tests.sh` runs it in Docker)
- `shellcheck infrastructure/deploy/selfhost-authority.sh infrastructure/deploy/tests/test-selfhost-authority.sh`

CI: `pr-ci.yml` runs every `infrastructure/deploy/tests/test-selfhost-*.sh`
(`.github/workflows/pr-ci.yml:526`) and the control-plane Go tests.

## 8. Docs to update

- `CHANGELOG.md` `[Prerelease]` `### Changed`: one line (plan Task 4).
- `infrastructure/deploy/concord-selfhost` help text for `authority renew`.
- `selfhost-authority.sh` comments at `:37` and above `_authority_renew`.
- No runbook names the scope (`grep -rn "enroll_existing\|full scope" docs`
  finds none), so no runbook changes.

## 9. Decisions (2026-12-11)

1. The public issue is filed with neutral wording, labels `type: chore`, `area: ops`, `release: 1.0`.
2. ACs 2 and 3 (renew drops a withheld op and never widens the scope) are kept.
3. No `health` or `up` warning in this change. The later client-integration release refuses to turn on its authority client while the live delegation lists `enroll_existing`.
4. No build-time switch in `policy.Admit`. The gate stays in the delegation scope (D-168).

## Review notes

Changes after the verified review of 2026-12-11. Each finding was checked
against the code at `origin/main` 1ade9fc1 and accepted.

- The proposed labels no longer include a security label (§9 question 1).
- §4 now names only the enablement gates of the lead decision (D-102, D-183).
- Renew reports a dropped value only after the swap succeeds (§3.2). Before,
  it reported the value before steps that can still fail and unstage.
- The v0.4.0 date is the CHANGELOG release date (2026-12-01). The tagged
  commit is dated 2026-11-24 and the tag was made 2026-11-29.
- Plan Task 5: the store integration tests skip without
  `AUTHORITY_TEST_DATABASE_URL`
  (`internal/testhelpers/authoritydb/authoritydb.go:29`), not `DATABASE_URL`.
