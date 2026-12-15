"""The main-branch Sonar SBOM must reflect the installed Linux CI pins."""

import importlib.util
from pathlib import Path
import re
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "ci-pip-sbom.py"
SPEC = importlib.util.spec_from_file_location("ci_pip_sbom", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
PRE_COMMIT = MODULE.ROOT / ".pre-commit-config.yaml"
SEMGREP_WORKFLOW = MODULE.ROOT / ".github/workflows/semgrep.yml"


class CiPipSbomTests(unittest.TestCase):
    def test_current_linux_pins_have_package_urls(self):
        components = MODULE.components()
        pins = {item["name"]: item["version"] for item in components}
        self.assertEqual(len(components), len(pins))
        self.assertIn("pyyaml", pins)
        self.assertIn("squawk-cli", pins)
        self.assertIn("semgrep", pins)
        self.assertNotIn("pywin32", pins)
        for item in components:
            self.assertEqual(item["purl"], f"pkg:pypi/{item['name']}@{item['version']}")

    def test_pins_match_their_other_copies(self):
        # Dependabot bumps only the requirement files. These copies must follow,
        # or local hooks and the Semgrep scan run a different version than CI.
        # Every spelling counts (quoted or not, any case, -_. separators,
        # extras, any operator), so a stale or loosened copy cannot hide. The
        # upstream semgrep pre-commit hook is pinned by its own rev and is not
        # one of these copies.
        pins = {item["name"]: item["version"] for item in MODULE.components()}
        hooks = PRE_COMMIT.read_text()
        for name, spelled in (("pyyaml", r"py[-_.]?yaml"), ("squawk-cli", r"squawk[-_.]?cli")):
            found = set(re.findall(
                rf"(?<![\w.-]){spelled}(?:\[[^\]]*\])?\s*(===?|[<>!~]=|[<>])\s*([^\s'\",\]#]+)",
                hooks, re.IGNORECASE))
            self.assertEqual(found, {("==", pins[name])}, f"{name} pins in .pre-commit-config.yaml")
        found = set(re.findall(r"^\s*SEMGREP_VERSION:\s*'([^']+)'", SEMGREP_WORKFLOW.read_text(), re.MULTILINE))
        self.assertEqual(found, {pins["semgrep"]}, "SEMGREP_VERSION in .github/workflows/semgrep.yml")

    def test_unknown_marker_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "requirements.txt").write_text("example==1.0 ; python_version < '3.12' \\\n")
            old_root, old_manifests = MODULE.ROOT, MODULE.MANIFESTS
            try:
                MODULE.ROOT, MODULE.MANIFESTS = root, ("requirements.txt",)
                with self.assertRaisesRegex(ValueError, "unsupported CI Pip pin"):
                    MODULE.components()
            finally:
                MODULE.ROOT, MODULE.MANIFESTS = old_root, old_manifests


if __name__ == "__main__":
    unittest.main()
