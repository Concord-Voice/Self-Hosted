#!/usr/bin/env bash
# check-self-hosted-runners.sh — fail on non-allowlisted self-hosted runners.
#
# Walks every .yml/.yaml file directly under .github/workflows (dot-prefixed
# names and any extension case included) and checks every job's runs-on
# against scripts/security/self-hosted-runner-allowlist.txt. A spec that has
# any label other than a GitHub-hosted one (ubuntu-*, windows-*, macos-*) is
# allowed iff every label in it appears in the allowlist. A runs-on mapping is
# checked as its labels plus `group:<name>`.
#
# A SuperCI `superci/...` label passes only through the pinned route job; a
# static one fails. The one routed form resolved instead of warned about is
#   ${{ [cond &&] fromJSON(needs.R.outputs.runs-on).J[index] [|| 'label'] }}
# where R is a job in the same file that calls the SuperCI route workflow
# pinned to a full commit SHA with a literal with.jobs (no ${{ }}). cond is
# names, comparisons, parentheses and complete '...' literals only (no &&,
# ||, brackets or braces); index has no quotes. The label R requests for J and
# the fallback are each checked as a single-label spec. Any other expression
# that reads a pinned route job's output fails.
#
# A job that can reach a private-key secret fails unless every runs-on label
# is GitHub-hosted (an unresolved expression counts as not hosted). Secret
# references are read from the parsed ${{ }} bodies (and bare `if:` values)
# of the job and of the workflow's top-level env and defaults. A body ends at
# the first }} outside a '...' literal, and literal text is never a reference. A job can reach
# a private key through a secret whose name contains PRIVATE_KEY, any secrets
# access other than secrets.<NAME> (secrets[...], toJSON(secrets),
# secrets || x, secrets.*), or secrets: inherit. A reusable-workflow call that
# can reach one fails unless it calls a local workflow whose every job has a
# static, GitHub-hosted runs-on. GitHub App and SSH private keys stay on
# GitHub-hosted runners.
#
# Exit codes:
#   0  — all runners pass (no self-hosted, or fully allowlisted).
#   1  — a label is not allowlisted, a SuperCI label is static, a route is
#        misused, or a private-key job may leave GitHub-hosted runners.
#   2  — one or more runs-on: values are expressions (e.g. ${{ matrix.x }})
#        and cannot be statically verified. Always a warn-worthy case.
#   10 — workflow enumeration/parsing failed (e.g. PyYAML missing); refuses
#        to report clean.
#
# Runbook: [internal]supply-chain-defense.md. Spec: #715.

set -euo pipefail

# The required PR workflow supplies the protected-source policy path.
ALLOWLIST="${RUNNER_ALLOWLIST_PATH:-scripts/security/self-hosted-runner-allowlist.txt}"
WORKFLOWS_GLOB=".github/workflows"

load_allowlist() {
  [[ -f "$ALLOWLIST" ]] || { echo ""; return 0; }
  awk 'BEGIN{FS="#"} { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $1); if ($1 != "") print $1 }' "$ALLOWLIST"
}

enumerate_runs_on() {
  local wf
  [[ -d "$WORKFLOWS_GLOB" ]] || return 0
  while IFS= read -r wf; do
    # The caller's `||` disables set -e here and the loop returns its last
    # command's status, so a parser failure must leave the function itself.
    python3 - "$wf" <<'PY' || return
import json, re, sys
try:
    import yaml
except ImportError:
    print("[ERROR] PyYAML not available for workflow parsing", file=sys.stderr)
    sys.exit(10)


class NoMerge(yaml.SafeLoader):
    """Merge keys read differently between YAML readers, so refuse them."""
    def flatten_mapping(self, node):
        if any(k.tag == "tag:yaml.org,2002:merge" for k, _ in node.value):
            raise yaml.constructor.ConstructorError(None, None, f"merge keys are refused (line {node.start_mark.line + 1})")
        super().flatten_mapping(node)


path = sys.argv[1]
with open(path) as f:
    doc = yaml.load(f, Loader=NoMerge)
if not isinstance(doc, dict):
    sys.exit(0)
jobs = doc.get("jobs") or {}
expr_re = re.compile(r"\$\{\{.*?\}\}", re.S)
route_uses = re.compile(r"supercorp-ai/superci/\.github/workflows/route\.yml@[0-9a-f]{40}")
cond_tok = r"(?:[A-Za-z0-9_.\s!=<>()-]|'[^']*')"
routed_re = re.compile(
    r"\$\{\{\s*(?:" + cond_tok + r"+?\s*&&\s*)?"
    r"fromJSON\(needs\.([A-Za-z0-9_-]+)\.outputs\.runs-on\)\.([A-Za-z0-9_-]+)\[[A-Za-z0-9_.-]*\]"
    r"(?:\s*\|\|\s*'([^']+)')?\s*\}\}")
hosted_re = re.compile(r"(ubuntu|windows|macos)-[A-Za-z0-9._-]+")
# A use of the secrets context: not a property of another object (x.secrets).
secret_ref = re.compile(r"(?<![\w.-])secrets(?![\w-])", re.I)
named_ref = re.compile(r"\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)(?![\w*])")
KEY_MSG = ("can reach a private-key secret (a secret named *PRIVATE_KEY, any secrets access other "
           "than secrets.<NAME>, or secrets: inherit) but may run on a non-GitHub-hosted runner; "
           "keep it on GitHub-hosted runners")


def emit(job_name, payload):
    print(f"{path}\t{job_name}\t{json.dumps(payload)}")


def fail(job_name, message):
    emit(job_name, {"fail": message})


def strings(node, key=None):
    """(key, value) for every string under node."""
    if isinstance(node, str):
        yield key, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from strings(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v, key)


def scan_expr(s, i, closing):
    """Expression text from s[i] with each '...' literal emptied, and the index after it.

    With closing, it ends at the first }} outside a literal. '' inside a literal is an
    escaped quote. An unterminated literal is kept as text, so it hides nothing.
    """
    out, n = [], len(s)
    while i < n:
        if s[i] == "'":
            j = i + 1
            while j < n and (s[j] != "'" or s[j + 1:j + 2] == "'"):
                j += 2 if s[j] == "'" else 1
            if j >= n:
                out.append(s[i:])
                break
            out.append("''")
            i = j + 1
        elif closing and s.startswith("}}", i):
            return "".join(out), i + 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out), n


def expr_bodies(key, value):
    """The expressions in value, literals emptied; a bare if: value is one whole."""
    if key == "if":
        yield scan_expr(value, 0, False)[0]
    i = value.find("${{")
    while i >= 0:
        body, i = scan_expr(value, i + 3, True)
        yield body
        i = value.find("${{", i)


def reaches_private_key(node):
    for key, value in strings(node):
        for body in expr_bodies(key, value):
            for m in secret_ref.finditer(body):
                named = named_ref.match(body, m.end())
                if not named or "PRIVATE_KEY" in named.group(1).upper():
                    return True
    return False


workflow_reach = reaches_private_key([doc.get("env"), doc.get("defaults")])


def job_reach(job):
    return workflow_reach or job.get("secrets") == "inherit" or reaches_private_key(job)


def static_labels(ro):
    """The labels of a static runs-on, or None if it holds an expression or is malformed."""
    if isinstance(ro, str):
        labels = [ro]
    elif isinstance(ro, list):
        labels = ro
    elif isinstance(ro, dict) and set(ro) <= {"group", "labels"} and ro:
        labels = ([] if ro.get("labels") is None else
                  [ro["labels"]] if isinstance(ro["labels"], str) else ro["labels"])
        if not isinstance(labels, list):
            return None
        labels = list(labels) + ([f"group:{ro['group']}"] if "group" in ro else [])
    else:
        return None
    if not all(isinstance(x, str) and not expr_re.search(x) for x in labels):
        return None
    return labels


def local_callee_hosted(uses):
    """Whether every job of a local reusable workflow has a static, GitHub-hosted runs-on."""
    if not uses.startswith("./.github/workflows/"):
        return False
    try:
        with open(uses[2:]) as f:
            callee = yaml.load(f, Loader=NoMerge)
    except (OSError, yaml.YAMLError):
        return False
    callee_jobs = callee.get("jobs") if isinstance(callee, dict) else None
    if not isinstance(callee_jobs, dict) or not callee_jobs:
        return False
    for job in callee_jobs.values():
        labels = static_labels(job.get("runs-on")) if isinstance(job, dict) else None
        if not labels or not all(hosted_re.fullmatch(x) for x in labels):
            return False
    return True


# Labels each pinned route job requests, by routed job name.
routes = {}
for job_name, job in jobs.items():
    if not isinstance(job, dict) or not route_uses.fullmatch(str(job.get("uses", ""))):
        continue
    spec_text = (job.get("with") or {}).get("jobs") if isinstance(job.get("with"), dict) else None
    if not isinstance(spec_text, str) or "${{" in spec_text:
        # GitHub expands ${{ }} before the route reads the spec, even inside a YAML comment.
        fail(job_name, "the SuperCI route job's with.jobs must be a literal string with no ${{ }}")
        routes[job_name] = {}
        continue
    try:
        spec = yaml.load(spec_text, Loader=NoMerge) or {}
    except yaml.YAMLError:
        spec = None
    if not isinstance(spec, dict):
        fail(job_name, "the SuperCI route job's with.jobs is not a YAML mapping")
        routes[job_name] = {}
        continue
    routes[job_name] = {
        k: v if isinstance(v, str) else (v.get("runs-on") if isinstance(v, dict) else None)
        for k, v in spec.items()}


def reads_route(ro):
    flat = re.sub(r"\s+", "", ro).lower()
    return any(f"needs.{r.lower()}." in flat or f"needs['{r.lower()}']" in flat for r in routes)


def resolve_routed(ro):
    """Labels of a canonical routed expression, [] if it misuses a route, None if unresolved."""
    m = routed_re.fullmatch(ro.strip()) if ro.count("${{") == 1 else None
    if not m or m.group(1) not in routes:
        return [] if reads_route(ro) else None
    label = routes[m.group(1)].get(m.group(2))
    if not isinstance(label, str) or expr_re.search(label):
        return None  # a missing or expression-valued route label stays on the expression path
    return [label] + ([m.group(3)] if m.group(3) else [])


for job_name, job in jobs.items():
    if not isinstance(job, dict):
        continue
    ro = job.get("runs-on")
    if ro is None:
        uses = job.get("uses")
        if isinstance(uses, str) and job_reach(job) and not local_callee_hosted(uses):
            # The callee picks its own runners; only a local callee can be read.
            fail(job_name, "calls a reusable workflow whose runners are not all GitHub-hosted and " + KEY_MSG)
        continue
    labels = static_labels(ro)
    if labels is not None:
        static = [x for x in labels if x.lower().startswith("superci/")]
        if static:
            fail(job_name, f"names SuperCI label {static[0]} statically; take it from the pinned route job")
    elif isinstance(ro, str) and expr_re.search(ro):
        labels = resolve_routed(ro)
        if labels == []:
            fail(job_name, f"reads the SuperCI route output outside the one resolvable form: {ro}")
            labels = None  # and is still held to the private-key rule as unresolved
        if labels and len(labels) > 1 and labels[1].lower().startswith("superci/"):
            fail(job_name, f"names SuperCI label {labels[1]} statically; take it from the pinned route job")
    if labels is None:
        raw = ro if isinstance(ro, str) else json.dumps(ro)
        if job_reach(job):
            fail(job_name, KEY_MSG)
        emit(job_name, {"expr": True, "raw": raw})
        continue
    if job_reach(job) and any(not hosted_re.fullmatch(x) for x in labels):
        fail(job_name, KEY_MSG)
    for label in labels:
        emit(job_name, label)
PY
  done < <(find "$WORKFLOWS_GLOB" -maxdepth 1 -type f \( -iname '*.yml' -o -iname '*.yaml' \) | LC_ALL=C sort)
}

main() {
  local allowlist
  allowlist=$(load_allowlist)

  local had_fail=0
  local had_expr=0

  # Run enumerate_runs_on into a temp file so we can check its exit code.
  # Process substitution (< <(...)) does NOT propagate child exit codes under
  # `set -e`, which would silently mask parser failures (e.g. missing PyYAML)
  # and cause the linter to report a false-clean result on workflows it can't
  # actually parse.
  local enum_output enum_rc=0
  enum_output=$(mktemp)
  # shellcheck disable=SC2064  # intentional: capture $enum_output at trap-set
  trap "rm -f $enum_output" EXIT
  enumerate_runs_on > "$enum_output" || enum_rc=$?
  if [[ $enum_rc -ne 0 ]]; then
    echo "[ERROR] runner-linter: workflow enumeration failed (rc=$enum_rc) — refusing to report clean" >&2
    exit 10
  fi

  # Each line holds one label (a JSON string), a failure or an expression.
  while IFS=$'\t' read -r file job payload; do
    [[ -n "$file" ]] || continue
    local kind value
    kind=$(python3 -c '
import json, sys
v = json.loads(sys.argv[1])
print("fail\t" + v["fail"] if isinstance(v, dict) and "fail" in v else
      "expr\t" + v["raw"] if isinstance(v, dict) else "label\t" + v)
' "$payload")
    value=${kind#*$'\t'}
    case "${kind%%$'\t'*}" in
      fail)
        echo "[FAIL] $file (job \"$job\"): $value"
        had_fail=1 ;;
      expr)
        echo "[WARN] $file (job \"$job\"): runs-on is an expression, cannot statically verify: $value"
        had_expr=1 ;;
      label)
        if [[ ! "$value" =~ ^(ubuntu|windows|macos)-[A-Za-z0-9._-]+$ ]] && ! grep -qxF -- "$value" <<< "$allowlist"; then
          echo "[FAIL] $file (job \"$job\"): runs-on includes non-allowlisted self-hosted label $value; missing from allowlist: $value"
          had_fail=1
        fi ;;
    esac
  done < "$enum_output"

  if [[ $had_fail -eq 1 ]]; then
    exit 1
  fi
  if [[ $had_expr -eq 1 ]]; then
    exit 2
  fi
  exit 0
}

main "$@"
