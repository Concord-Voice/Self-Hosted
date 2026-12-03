#!/usr/bin/env python3
"""Check the Self-Hosted protected scan wrapper and CodeQL config reference."""
from pathlib import Path
import os
import re
import subprocess
import sys
import yaml

root = Path(__file__).resolve().parents[3]

def workflow(name):
    return yaml.load((root / ".github/workflows" / name).read_text(), Loader=yaml.BaseLoader)

required = workflow("required-pr-build.yml")
assert required["on"]["pull_request"]["branches"] == ["__ruleset_only__"]
assert "concurrency" not in required
jobs = required["jobs"]
pr = jobs["pr-ci"]
osv = jobs["osv"]
for job, path in ((pr, "pr-ci.yml"), (osv, "osv-scanner.yml")):
    assert re.fullmatch(
        rf"Concord-Voice/Self-Hosted/\.github/workflows/{path}@[0-9a-f]{{40}}",
        job["uses"],
    ), f"{path} must use a full Self-Hosted commit pin"
assert pr["with"] == {"trusted-source": "true", "enforcement-only": "true"}
assert "secrets" not in pr, "pr-ci.yml declares no secrets to receive"
assert osv["needs"] == ["pr-ci"]
assert "always()" in osv["if"] and '"osv":true' in osv["if"]
assert jobs["publish-install-script-warnings"]["needs"] == ["pr-ci"]
assert jobs["publish-install-script-warnings"]["if"] == "${{ always() }}"

summary = next(s for s in jobs["result"]["steps"] if s["name"] == "Summarize exact Go and npm dependency changes")
assert summary["if"] == "${{ steps.pins.outcome == 'success' }}"
assert "refs/scan/pr-merge^1" in summary["run"]
assert all(f":(glob)**/{name}" in summary["run"] for name in ("go.mod", "go.sum", "package.json", "package-lock.json"))
assert "dependency-graph/compare/$base...$merge" in summary["run"]
assert "protected/.github/scripts/dependency-review.py" in summary["run"]

license_workflow = workflow("license-check.yml")
assert license_workflow["on"]["workflow_call"]["inputs"] == {
    "protected": {"type": "boolean", "required": "true"},
    "selection": {"description": "Protected PR CI selection and exact candidate commit", "type": "string", "required": "true"},
}
license_jobs = license_workflow["jobs"]
verdict = license_jobs["protected-verdict"]
assert verdict["if"] == "${{ always() && inputs.protected }}"
assert verdict["needs"] == ["select-licenses", "check-npm-licenses", "check-go-licenses"]
for job in ("check-npm-licenses", "check-go-licenses"):
    steps = license_jobs[job]["steps"]
    checkout = next(s for s in steps if s.get("with", {}).get("path") == "license-policy")
    assert checkout["with"]["ref"] == "${{ fromJSON(toJSON(job)).workflow_sha }}"
    assert checkout["with"]["persist-credentials"] == "false"
    assert license_jobs[job]["permissions"] == {"contents": "read"}

for npm, go, npm_result, go_result, expected in (
    ("[]", "false", "skipped", "skipped", 0),
    ('["client/admin"]', "false", "success", "skipped", 0),
    ("[]", "true", "skipped", "success", 0),
    ('["client/admin"]', "false", "failure", "skipped", 1),
    ('["client/admin"]', "false", "skipped", "skipped", 1),
    ("[]", "true", "skipped", "cancelled", 1),
    ("", "", "skipped", "skipped", 1),
):
    result = subprocess.run(
        ["bash", "-c", verdict["steps"][0]["run"]],
        env={**os.environ, "SELECTION_RESULT": "success", "NPM_WORKSPACES": npm,
             "GO_SELECTED": go, "NPM_RESULT": npm_result, "GO_RESULT": go_result},
        capture_output=True,
        text=True,
    )
    assert result.returncode == expected, result.stdout + result.stderr

codeql = workflow("codeql.yml")
init = next(s for s in codeql["jobs"]["analyze"]["steps"] if s.get("name") == "Initialize CodeQL")
config_ref = init["with"]["config-file"]
assert re.fullmatch(
    r"remote=Concord-Voice/Self-Hosted@main:.github/codeql/codeql-config.yml",
    config_ref,
), "CodeQL config must come from protected main, as in Alpha"
config = yaml.safe_load((root / ".github/codeql/codeql-config.yml").read_text())
assert config["queries"][0]["uses"] == "./.github/codeql/queries/go/LogInjectionUnstructured.ql"
assert ".github/codeql/**" in (root / "CODEOWNERS").read_text()
codeowners = [line.split() for line in (root / "CODEOWNERS").read_text().splitlines()
              if line.strip() and not line.lstrip().startswith("#")]
assert ["/scripts/ci/", "@Concord-Voice/security"] in codeowners
assert all(owners == ["@Concord-Voice/security"] for pattern, *owners in codeowners
           if pattern.lstrip("/").startswith("scripts/ci")), "a later rule re-owns scripts/ci"
# CODEOWNERS matches case-sensitively, so a case variant of an owned path gets no owner, and on a
# case-insensitive checkout it lands on top of the reviewed file. Refuse any case collision.
tracked = subprocess.run(["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True).stdout.decode().split("\0")
folded = {}
for path in filter(None, tracked):
    folded.setdefault(path.casefold(), []).append(path)
collisions = [paths for paths in folded.values() if len(paths) > 1]
assert not collisions, f"case-colliding tracked paths: {collisions}"
subprocess.run(
    [sys.executable, "-I", str(Path(__file__).with_name("test_dependency_review.py"))],
    check=True,
)
print("Self-Hosted protected workflow checks passed")
