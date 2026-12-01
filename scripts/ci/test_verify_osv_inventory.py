#!/usr/bin/env python3
"""Regression checks for the offline OSV lockfile inventory guard."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
VERIFY = ROOT / "scripts/ci/verify-osv-inventory.py"
REQUIRED_ROOT_EXCEPTIONS = {
    "client/admin/package-lock.json",
    "package-lock.json",
}


class OSVInventoryTests(unittest.TestCase):
    def tracked_lockfiles(self):
        return subprocess.check_output(
            ["git", "-C", str(ROOT), "ls-files", "--", ":(glob)**/package-lock.json"],
            text=True,
        ).splitlines()

    def test_root_gitignore_has_exceptions_for_the_previously_omitted_lockfiles(self):
        ignored = (ROOT / ".gitignore").read_text()
        for path in REQUIRED_ROOT_EXCEPTIONS:
            with self.subTest(path=path):
                self.assertIn(f"!/{path}", ignored)

    def test_inventory_guard_accepts_every_tracked_lockfile_and_rejects_an_omission(self):
        tracked = self.tracked_lockfiles()
        self.assertIn("package-lock.json", tracked, "the exact glob must include the root lockfile when present")
        sources = [f"/github/workspace/{path}" for path in tracked]
        with tempfile.TemporaryDirectory() as directory:
            result_file = Path(directory) / "inventory.json"
            result_file.write_text(json.dumps({"results": [
                {"source": {"path": path, "type": "lockfile"}} for path in sources
            ]}))
            command = [sys.executable, str(VERIFY), "--results", str(result_file),
                       "--workspace", str(ROOT), "--source-root", "/github/workspace"]
            passed = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(0, passed.returncode, passed.stdout + passed.stderr)

            result_file.write_text(json.dumps({"results": [
                {"source": {"path": path, "type": "lockfile"}} for path in sources[1:]
            ]}))
            omitted = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(0, omitted.returncode)
            self.assertIn(tracked[0], omitted.stderr)

    def test_workflow_uses_offline_inventory_for_scheduled_and_protected_candidate_lanes(self):
        workflow = (ROOT / ".github/workflows/osv-scanner.yml").read_text()
        inventory_job = workflow.split("  verify-osv-inventory:", 1)[1].split("\n  scan-pr:", 1)[0]
        protected_inventory = workflow.split("working-directory: engine-bootstrap", 1)[1].split(
            "\n\n      - name: Report new vulnerabilities", 1)[0]
        self.assertIn("verify-osv-inventory:", workflow)
        self.assertIn("repository: Concord-Voice/Self-Hosted", inventory_job)
        self.assertIn("ref: ${{ github.event.pull_request.base.sha || github.sha }}", inventory_job)
        self.assertIn("path: engine-bootstrap", inventory_job)
        self.assertIn("bash engine-bootstrap/scripts/ci/install-docker-engine.sh", inventory_job)
        self.assertLess(inventory_job.index("Install locked Engine from trusted bootstrap"),
                        inventory_job.index("docker run --rm --network none"))
        self.assertNotIn("bash scripts/ci/install-docker-engine.sh", inventory_job)
        self.assertIn("python3 -m unittest discover -s scripts/ci -p test_verify_osv_inventory.py", workflow)
        self.assertIn("Verify offline lockfile inventory", workflow)
        self.assertIn("--network none", workflow)
        self.assertIn("--offline --experimental-disable-plugins vulnmatch/osvlocal", workflow)
        self.assertIn("--no-call-analysis=go", workflow)
        self.assertIn("working-directory: engine-bootstrap", workflow)
        self.assertIn("python3 -I scripts/ci/verify-osv-inventory.py", workflow)
        self.assertNotIn("scan/scripts/ci/verify-osv-inventory.py", workflow)
        self.assertIn("scan --config=/results/config.toml --offline", protected_inventory)
        self.assertNotIn("osv-scanner.toml", protected_inventory)
        for mode in ("required-full", "required-relevant"):
            self.assertIn(f"vars.CI_SCAN_RELEVANCE_MODE == '{mode}'", inventory_job)
        self.assertIn("new-inventory.json", workflow)
        self.assertNotIn("old-inventory.json", workflow,
                         "a known-incomplete base must not block the coverage-restoring candidate")


if __name__ == "__main__":
    unittest.main()
