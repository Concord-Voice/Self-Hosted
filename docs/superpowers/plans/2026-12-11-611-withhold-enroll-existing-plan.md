# Withhold `enroll_existing` from the self-host authority scope: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to carry out this plan task by task.
> Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `authority init` and `upgrade` stop granting `enroll_existing`, and
`authority renew` drops it from realms that already have it, without ever
widening a scope.

**Architecture:** There is one scope constant in
`infrastructure/deploy/selfhost-authority.sh`. Init and upgrade use it as is.
Renew intersects the current delegation's scope with it. A Go contract test
pins the constant to the contract's values minus the op. It also proves that
the authority's admission refuses the op under that scope.

**Tech stack:** bash and an inline `python3` step in the installer, the bash
test harness in `infrastructure/deploy/tests/`, and Go `testing` with `testify`.

**Spec:** `docs/superpowers/specs/2026-12-11-611-withhold-enroll-existing-design.md`

**Branch:** `chore/611-withhold-enroll-existing` (replace 611 with the issue
number once it is filed)

**Governing rules:** `.claude/rules/domains/tests.md` (Go `_test.go`),
`.claude/rules/domains/backend.md` (control-plane Go),
`.claude/rules/internal-placeholders.md` (`infrastructure/deploy/**`,
`services/**`).

**Protected paths:** `infrastructure/` matches a protected pattern in
`.claude/repo-config.json`, and the hooks ask before each edit there. That
prompt is expected.

---

### Task 1: New realms get the 14-value scope

**Files:**
- Modify: `services/control-plane/cmd/authority-ceremony/selfhost_script_test.go:44-48`
- Modify: `infrastructure/deploy/tests/test-selfhost-authority.sh:190-202`
- Modify: `infrastructure/deploy/selfhost-authority.sh:37-38`

- [ ] **Step 1: Write the failing Go assertion.** Replace lines 44-48 with:

```go
	// enroll_existing is withheld until legacy-key retention and the own-pin
	// check ship (DoR D-102, D-168, D-183); the contract keeps the op.
	granted := []string{ac.OpAddDevice, ac.OpBindRecovery, ac.OpCancelPending, ac.OpCancelRecoveryBind,
		ac.OpEnrollNew, ac.OpErase, ac.OpRecover, ac.OpReplaceRoot, ac.OpRevokeRoot,
		ac.OpRotateEK, ac.OpRotateRoot, ac.ScopeStatus, ac.OpSuspend, ac.OpUnsuspend}
	slices.Sort(granted)
	scope := strings.Fields(value("AUTHORITY_SCOPE"))
	require.Equal(t, granted, scope)
	require.NotContains(t, scope, ac.OpEnrollExisting)
```

Update the doc comment at lines 19-21. Replace "the full scope" with "the
scope it grants (every value but enroll_existing)".

- [ ] **Step 2: Write the failing shell assertion.** In the heredoc at
`test-selfhost-authority.sh:193`, replace
`assert d["scope"] == sorted(d["scope"]) and len(d["scope"]) == 15` with:

```python
assert d["scope"] == sorted(d["scope"]) and len(d["scope"]) == 14
assert "enroll_existing" not in d["scope"] and "status" in d["scope"]
```

At line 201, change the pass text to
`"the first delegation carries the keys, the granted scope and 180 days"`.

- [ ] **Step 3: Run both and confirm that they fail.**

Run: `cd services/control-plane && go test ./cmd/authority-ceremony/ -run TestSelfhostAuthorityScriptMatchesTheContract -count=1`
Expected: `FAIL`, with a diff that shows the extra `"enroll_existing"`.

Run: `scripts/tests/run-selfhost-deploy-tests.sh` (on Linux, run
`bash infrastructure/deploy/tests/test-selfhost-authority.sh` directly)
Expected: `FAIL: the first delegation spec is wrong`.

- [ ] **Step 4: Change the constant.** Replace `selfhost-authority.sh:37-38` with:

```bash
# The delegation scope that init, upgrade and renew grant, sorted; checked by
# the same test. enroll_existing is withheld until legacy-key retention and the
# own-pin check ship (DoR D-102, D-168, D-183); the contract still defines it.
readonly AUTHORITY_SCOPE='add_device bind_recovery cancel_pending cancel_recovery_bind enroll_new erase recover replace_root revoke_root rotate_ek rotate_root status suspend unsuspend'
```

- [ ] **Step 5: Run both again.**
Expected: the Go test prints `ok`. The shell suite prints
`PASS: the first delegation carries the keys, the granted scope and 180 days`,
and the existing renew check still prints
`PASS: renew installs serial 2 ... and scope`.

- [ ] **Step 6: Commit.**

```bash
git add services/control-plane/cmd/authority-ceremony/selfhost_script_test.go \
  infrastructure/deploy/tests/test-selfhost-authority.sh infrastructure/deploy/selfhost-authority.sh
git commit -m "fix: stop granting enroll_existing in new self-host authority realms"
```

---

### Task 2: Prove that the authority refuses the op under the script's scope

**Files:**
- Modify: `services/control-plane/cmd/authority-ceremony/selfhost_script_test.go` (new test, new import)

- [ ] **Step 1: Write the test.** Add the import
`"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/policy"`
and the test below. Read the script with the same `value` helper. Extract it
from `TestSelfhostAuthorityScriptMatchesTheContract` into a file-level
`scriptValue(t, name string) string` so that both tests share it. Keep the
`fs.ErrNotExist` skip.

```go
// The scope above is the control: the authority's admission refuses an op
// outside its delegation's scope before it reads the head or the bundle.
func TestSelfhostAuthorityScopeRefusesEnrollExisting(t *testing.T) {
	scope := strings.Fields(scriptValue(t, "AUTHORITY_SCOPE"))
	admit := func(op string) policy.Decision {
		return policy.Admit(policy.Input{Head: policy.Head{Pub: ac.GenesisPublishedHead()},
			Intent: ac.Intent{Op: op}, Actor: ac.ActorUser, Scope: scope})
	}
	require.Equal(t, ac.RefusalPolicyDisabled, admit(ac.OpEnrollExisting).Refusal)
	// Not vacuous: an op the script grants passes the scope step.
	require.NotEqual(t, ac.RefusalPolicyDisabled, admit(ac.OpEnrollNew).Refusal)
}
```

- [ ] **Step 2: Prove that the test can fail.** Temporarily put
`enroll_existing` back into `AUTHORITY_SCOPE` and run:

`cd services/control-plane && go test ./cmd/authority-ceremony/ -run TestSelfhostAuthorityScope -count=1`
Expected: `FAIL` on the `RefusalPolicyDisabled` assertion. Revert the
temporary edit, then confirm that `git diff infrastructure/deploy/selfhost-authority.sh`
is empty.

- [ ] **Step 3: Run the test with the real constant.**
Run: the same command. Expected: `ok`.

- [ ] **Step 4: Run the regression packages.**
Run: `cd services/control-plane && go test ./internal/authority/policy/ ./internal/authoritycontract/ ./cmd/authority-ceremony/ -count=1`
Expected: `ok` for all three. The D-168 tests keep the op in their test scope.

- [ ] **Step 5: Commit.**

```bash
git add services/control-plane/cmd/authority-ceremony/selfhost_script_test.go
git commit -m "test: prove the self-host scope makes the authority refuse enroll_existing"
```

---

### Task 3: `renew` drops a withheld op and never widens

**Files:**
- Modify: `infrastructure/deploy/tests/test-selfhost-authority.sh` (new block before `echo "failures: $fails"`)
- Modify: `infrastructure/deploy/selfhost-authority.sh:496-511` (comment) and `:579-590` (Python step)

- [ ] **Step 1: Write the failing tests.** Add before `echo "failures: $fails"`:

```bash
# ── renew on a realm set up before enroll_existing was withheld ────────
# A 0.4.x realm lists all 15 values; renew keeps the 14 this release grants.
fixture
run_init "$PASS"$'\n'"$PASS" --export-dir "$EXPORT" || fail "legacy-realm init: $(cat "$ROOT/out")"
python3 - "$AUTH/ceremony/delegation-1.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p))
d["scope"] = sorted(d["scope"] + ["enroll_existing"])
json.dump(d, open(p, "w"), separators=(",", ":"))
PY
: >"$CALLS"; docker_set SALT=7
if VERB=renew run_init ''; then
  python3 - "$AUTH/ceremony/delegation-1.json" "$AUTH/ceremony/delegation-2.json" <<'PY'
import json, sys
old, new = (json.load(open(p))["scope"] for p in sys.argv[1:])
assert "enroll_existing" in old and "enroll_existing" not in new
assert new == sorted(new) and new == [s for s in old if s != "enroll_existing"]
PY
  [[ $? -eq 0 ]] && grep -qF 'Delegation 2 no longer grants enroll_existing.' "$ROOT/out" \
    && pass "renew drops enroll_existing from a realm that lists it, and says so" \
    || fail "renew kept a withheld op: $(cat "$AUTH/ceremony/delegation-2.json"; cat "$ROOT/out")"
else
  fail "renew of a legacy realm failed: $(cat "$ROOT/out")"
fi

# renew never adds a value the current delegation leaves out.
python3 - "$AUTH/ceremony/delegation-2.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p))
d["scope"].remove("suspend")
json.dump(d, open(p, "w"), separators=(",", ":"))
PY
: >"$CALLS"; docker_set SALT=8
if VERB=renew run_init ''; then
  [[ "$(python3 -c 'import json,sys; print("suspend" in json.load(open(sys.argv[1]))["scope"])' "$AUTH/ceremony/delegation-3.json")" == False ]] \
    && pass "renew does not widen the scope" || fail "renew widened: $(cat "$AUTH/ceremony/delegation-3.json")"
else
  fail "renew of a narrowed realm failed: $(cat "$ROOT/out")"
fi
```

Before you add this, check two details in the file. First, check how the
existing renew test sets the fake trust's serial: the fake tool's trust is the
last spec it copied. Second, check whether editing `delegation-1.json` also
needs `public/trust` edited. Renew reads the scope from `ceremony/`, not from
the trust, so it does not. Also check that the `if python3 - <<PY` form stays
out of `if` conditions: Semgrep's bash parser refuses that form (see the note
at line 189). The block above runs the heredoc as its own statement for that
reason.

- [ ] **Step 2: Run it and confirm that it fails.**
Run: `scripts/tests/run-selfhost-deploy-tests.sh`
Expected: `FAIL: renew kept a withheld op: ...`. The "does not widen" check
already passes, because renew copies the scope unchanged today.

- [ ] **Step 3: Carry out the intersection.** In `_authority_renew_keys`,
change the Python step (`selfhost-authority.sh:579-590`) to:

```bash
  local dropped
  dropped=$(python3 -c '
import json, sys
src, dst, serial, rsk, cak, tls, nb, life, granted = sys.argv[1:]
d = json.load(open(src))
allowed = set(granted.split())
dropped = [s for s in d["scope"] if s not in allowed]
d.update(serial=int(serial), min_valid_serial=int(serial), rsk_public_keys=[rsk], cak_public_keys=[cak],
         authority_tls_keys=d["authority_tls_keys"][-1:] + ([tls] if tls else []),
         not_before_ms=int(nb), not_after_ms=int(nb) + int(life),
         scope=[s for s in d["scope"] if s in allowed])
if not d["scope"]:
    sys.exit("no scope value is left")
with open(dst, "x") as f:
    json.dump(d, f, separators=(",", ":"))
    f.write("\n")
print(" ".join(dropped))
' "$dir/ceremony/delegation-$serial.json" "$spec" "$next" "$rsk_point" "$cak_point" "$tls_point" "$((now - 60000))" "$AUTHORITY_LIFETIME_MS" "$AUTHORITY_SCOPE") \
    || { _authority_warn 'cannot write the next delegation spec'; _authority_renew_unstage "$dir" "$next"; return 1; }
```

Keep `local dropped` on its own line. `local dropped=$(...)` would hide the
Python exit status from the `||`. If the function already declares its locals
in one `local` line, add `dropped` there instead.

Report the dropped values only after the swap succeeds, so the operator is
never told an op was dropped when renew then unstages. After the
point-of-no-return `rm -f -- "$dir/public/trust.prev" ...` line (`:612-613`),
add:

```bash
  local op
  for op in $dropped; do
    printf 'Delegation %s no longer grants %s.\n' "$next" "$op"
  done
```

`$dropped` is unquoted on purpose: scope values are single words from a fixed
enum, and the loop splits on spaces. If shellcheck flags SC2086, read the values
into an array with `read -ra` instead of disabling the check.

Above the Python step, add to the comment at `:575-578`: "The scope keeps
only the values AUTHORITY_SCOPE grants: a renewal drops an op this release
withholds and never adds one." Add the same sentence to the header comment
of `_authority_renew` (`:496-511`), after "everything else as the current
delegation has it".

- [ ] **Step 4: Run it again.**
Run: `scripts/tests/run-selfhost-deploy-tests.sh`
Expected: `PASS: renew drops enroll_existing from a realm that lists it, and says so`
and `PASS: renew does not widen the scope`. Every earlier renew check still
passes, and the run ends with `failures: 0`.

- [ ] **Step 5: Run shellcheck.**
Run: `shellcheck infrastructure/deploy/selfhost-authority.sh infrastructure/deploy/tests/test-selfhost-authority.sh`
Expected: no output.

- [ ] **Step 6: Commit.**

```bash
git add infrastructure/deploy/selfhost-authority.sh infrastructure/deploy/tests/test-selfhost-authority.sh
git commit -m "fix: drop withheld scope values when renewing the self-host authority"
```

---

### Task 4: Operator text

**Files:**
- Modify: `infrastructure/deploy/concord-selfhost:273-278`
- Modify: `CHANGELOG.md` (`[Prerelease]`, `### Changed`)

- [ ] **Step 1: Help text.** After the `authority renew [--rotate-tls]` lines
that end "keep it and fix the cause.", add this line with the same indent:
`               It also drops any scope value this release no longer grants.`
Then confirm that `scripts/tests/test-concord-selfhost.sh` still passes. If it
snapshots the help text, update the snapshot in the same commit.

- [ ] **Step 2: Changelog.** Under `## [Prerelease]` → `### Changed`, add the
heading if it is missing, in Keep-a-Changelog order. Add:

```markdown
- **Self-host:** `concord-selfhost authority init` and `upgrade` no longer grant `enroll_existing` in the authority's delegation scope, which moves accounts made before the authority onto an account root. A later release grants it once the client-side safeguards it needs ship. `authority renew` now drops any scope value that the release no longer grants and never adds one. If you set up an authority on 0.4.x, run `concord-selfhost authority renew` once to remove the op.
```

Leave the summary paragraph and the `**N Total Changes**` line alone.

- [ ] **Step 3: Check the changelog.**
Run: `bash .github/scripts/verify-changelog.sh` (if it takes arguments, read its
usage line first).
Expected: it exits 0.

- [ ] **Step 4: Commit.**

```bash
git add infrastructure/deploy/concord-selfhost CHANGELOG.md scripts/tests/test-concord-selfhost.sh
git commit -m "docs: tell operators that authority renew drops withheld scope values"
```

---

### Task 5: Whole-branch checks

- [ ] **Step 1: Go.**
Run: `cd services/control-plane && go vet ./cmd/authority-ceremony/ && go test ./cmd/authority-ceremony/ ./internal/authority/... ./internal/authoritycontract/ -count=1`
Expected: every package prints `ok`. The store integration tests skip when
`AUTHORITY_TEST_DATABASE_URL` is unset
(`internal/testhelpers/authoritydb/authoritydb.go:29,74-75`). Setting
`DATABASE_URL` does not make them run. A skip is fine here because no store
code changed.

- [ ] **Step 2: Self-host suite.**
Run: `scripts/tests/run-selfhost-deploy-tests.sh`
Expected: every suite ends with `failures: 0`.

- [ ] **Step 3: Check that the contract and vectors are untouched.**
Run: `git diff --stat origin/main...HEAD -- scripts/authority-vectors services/control-plane/internal docs/design`
Expected: no output.

- [ ] **Step 4: `[internal]` placeholder check** (`.claude/rules/internal-placeholders.md`).

```bash
git fetch -q origin main
git diff --no-color --no-ext-diff --no-textconv --no-relative -U0 origin/main...HEAD -- \
    ':(top)client/admin' ':(top)docs/api' ':(top)infrastructure/deploy' ':(top)infrastructure/docker' ':(top)services' \
  | awk '/^diff --git /{h=0} /^@@/{h=1; next} h && /^[-+]/' | grep -F '[internal]'
```
Expected: no output.

- [ ] **Step 5: Check the public-repository wording.** Run `git diff origin/main...HEAD`.
Confirm that no added line names another repository, a tracker
issue, or a competitor. Confirm that every new mention of
`@`-names is in backticks.

- [ ] **Step 6: Hand over to Phase 4 (PR).** The PR body lists the six spec ACs.
It notes that the vectors and the contract keep the op, and it closes the
issue with `Closes #611`.

---

## Self-review

- Spec coverage: §3.1 is Task 1, the §7 consumer test is Task 2, §3.2 is
  Task 3, and §3.3/§8 are Task 4. AC1 is Task 1. AC2 and AC3 are Task 3. AC4
  is Tasks 1 and 2. AC5 is Task 5 step 3. AC6 is Task 4.
- Predicted Phase-8 reviewers: `code-reviewer`, `security-reviewer`
  (authority trust and scope), `system-engineer` (installer shell),
  `test-writer`, `docs-reviewer` (changelog and help), plus Gitar.
- Conflict surface: `CHANGELOG.md` (`[Prerelease]`, shared by every PR),
  `infrastructure/deploy/selfhost-authority.sh` and
  `infrastructure/deploy/tests/test-selfhost-authority.sh` (shared with other
  authority work in flight), and `infrastructure/deploy/concord-selfhost`.
