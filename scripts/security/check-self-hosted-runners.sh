#!/usr/bin/env bash
# check-self-hosted-runners.sh — fail on non-allowlisted self-hosted runners.
#
# Walks .github/workflows/*.yml and checks every job's runs-on against
# scripts/security/self-hosted-runner-allowlist.txt. A spec that has any label
# other than a GitHub-hosted one (ubuntu-*, windows-*, macos-*) is allowed iff
# every label in it appears in the allowlist.
#
# One runs-on expression shape is resolved instead of warned about: a SuperCI
# route job's output, optionally behind a condition and with a quoted fallback,
#   ${{ [cond &&] fromJSON(needs.R.outputs.runs-on).J[...] [|| 'label'] }}
# where R is a job in the same file that calls the SuperCI route workflow
# pinned to a full commit SHA. The label R requests for J and the fallback are
# each checked as a single-label spec. cond may not contain `||`, so it can
# never be the expression's value. A runs-on with more than one ${{ }} is never
# resolved; it takes the expression path.
#
# A job that can reach a private-key secret fails outright unless every runs-on
# label is GitHub-hosted (an unresolved expression counts as not hosted). It can
# reach one if the job, or the workflow's top-level env or defaults, has
# secrets.*PRIVATE_KEY, indexed access secrets[...], or toJSON(secrets), or the
# job passes secrets: inherit. For a reusable-workflow call, with.runs-on is the
# runner checked. GitHub App and SSH private keys stay on GitHub-hosted runners.
#
# Exit codes:
#   0  — all runners pass (no self-hosted, or fully allowlisted).
#   1  — one or more self-hosted jobs have labels not in the allowlist.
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
  for wf in "$WORKFLOWS_GLOB"/*.yml "$WORKFLOWS_GLOB"/*.yaml; do
    [[ -f "$wf" ]] || continue
    # The caller's `||` disables set -e here and the loop returns its last
    # command's status, so a parser failure must leave the function itself.
    python3 - "$wf" <<'PY' || return
import json, re, sys
try:
    import yaml
except ImportError:
    print("[ERROR] PyYAML not available for workflow parsing", file=sys.stderr)
    sys.exit(10)

path = sys.argv[1]
with open(path) as f:
    doc = yaml.safe_load(f)
if not isinstance(doc, dict):
    sys.exit(0)
jobs = doc.get("jobs") or {}
expr_re = re.compile(r"\$\{\{.*?\}\}")
route_uses = re.compile(r"supercorp-ai/superci/\.github/workflows/route\.yml@[0-9a-f]{40}")
routed_re = re.compile(
    r"\$\{\{\s*(?:[^|{}]+?\s*&&\s*)?"
    r"fromJSON\(needs\.([A-Za-z0-9_-]+)\.outputs\.runs-on\)\.([A-Za-z0-9_-]+)\[[^\]]*\]"
    r"(?:\s*\|\|\s*'([^']+)')?\s*\}\}")

# Labels each pinned route job requests, by routed job name.
routes = {}
for job_name, job in jobs.items():
    if not isinstance(job, dict) or not route_uses.fullmatch(str(job.get("uses", ""))):
        continue
    spec = yaml.safe_load(str((job.get("with") or {}).get("jobs") or "")) or {}
    if isinstance(spec, dict):
        routes[job_name] = {
            k: v if isinstance(v, str) else (v.get("runs-on") if isinstance(v, dict) else None)
            for k, v in spec.items()}


hosted_re = re.compile(r"(ubuntu|windows|macos)-[A-Za-z0-9._-]+")
# secrets.*PRIVATE_KEY, or any indirect access that can reach one: secrets[...] or toJSON(secrets).
private_key_re = re.compile(r"secrets\.[A-Za-z0-9_]*PRIVATE_KEY|secrets\s*\[|toJSON\(\s*secrets\s*\)", re.IGNORECASE)
workflow_env = json.dumps(doc.get("env") or {}) + json.dumps(doc.get("defaults") or {})


def flag_private_key(job_name, job, labels):
    if any(not hosted_re.fullmatch(str(lab)) for lab in labels) and (
            job.get("secrets") == "inherit" or private_key_re.search(json.dumps(job) + workflow_env)):
        print(f"{path}\t{job_name}\t" + json.dumps({"private_key": True}))


def resolve_routed(ro):
    if ro.count("${{") != 1:
        return None
    m = routed_re.fullmatch(ro.strip())
    if not m:
        return None
    label = routes.get(m.group(1), {}).get(m.group(2))
    if not isinstance(label, str) or expr_re.search(label):
        return None  # a missing or expression-valued route label stays on the expression path
    return [label] + ([m.group(3)] if m.group(3) else [])


for job_name, job in jobs.items():
    if not isinstance(job, dict):
        continue
    ro = job.get("runs-on")
    if ro is None:
        # ponytail: a reusable-workflow call is checked only for the private-key rule, through with.runs-on.
        w = job.get("with")
        if job.get("uses") and isinstance(w, dict) and w.get("runs-on") is not None:
            flag_private_key(job_name, job, [str(w["runs-on"])])
        continue
    if isinstance(ro, str):
        candidates = resolve_routed(ro) if expr_re.search(ro) else None
        if candidates:
            flag_private_key(job_name, job, candidates)
            for label in candidates:
                print(f"{path}\t{job_name}\t{json.dumps(label)}")
            continue
        if expr_re.search(ro):
            payload = {"expr": True, "raw": ro}
        else:
            payload = ro
    elif isinstance(ro, list) and any(expr_re.search(str(x)) for x in ro):
        payload = {"expr": True, "raw": json.dumps(ro)}
    elif isinstance(ro, list):
        payload = list(ro)
    else:
        payload = {"expr": True, "raw": repr(ro)}
    if isinstance(payload, dict):
        flag_private_key(job_name, job, [payload["raw"]])
    else:
        flag_private_key(job_name, job, payload if isinstance(payload, list) else [payload])
    print(f"{path}\t{job_name}\t{json.dumps(payload)}")
PY
  done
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

  while IFS=$'\t' read -r file job runs_on_json; do
    [[ -n "$file" ]] || continue

    if [[ "$runs_on_json" == '{"private_key": true}' ]]; then
      echo "[FAIL] $file (job \"$job\"): can reach a private-key secret (secrets.*PRIVATE_KEY, secrets[...], toJSON(secrets) or secrets: inherit) but may run on a non-GitHub-hosted runner; keep it on GitHub-hosted runners"
      had_fail=1
      continue
    fi

    if python3 -c '
import json, sys
v = json.loads(sys.argv[1])
sys.exit(0 if isinstance(v, dict) and v.get("expr") else 1)
' "$runs_on_json"; then
      local raw
      raw=$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["raw"])' "$runs_on_json")
      echo "[WARN] $file (job \"$job\"): runs-on is an expression, cannot statically verify: $raw"
      had_expr=1
      continue
    fi

    local labels
    labels=$(python3 -c '
import json, sys
v = json.loads(sys.argv[1])
if isinstance(v, str):
    labels = [v]
elif isinstance(v, list):
    labels = [str(x) for x in v]
else:
    labels = []
for lab in labels:
    print(lab)
' "$runs_on_json")

    if ! grep -Evq '^(ubuntu|windows|macos)-[A-Za-z0-9._-]+$' <<< "$labels"; then
      continue
    fi

    local missing
    missing=$(comm -23 <(echo "$labels" | sort -u) <(echo "$allowlist" | sort -u))
    if [[ -n "$missing" ]]; then
      local labels_pretty
      labels_pretty=$(echo "$labels" | tr '\n' ',' | sed 's/,$//')
      echo "[FAIL] $file (job \"$job\"): runs-on includes non-allowlisted self-hosted labels [$labels_pretty]; missing from allowlist: $(echo "$missing" | tr '\n' ',' | sed 's/,$//')"
      had_fail=1
    fi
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
