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
        # The files are parsed, so comments, quoting, escapes and duplicate keys
        # read as pre-commit and Actions read them. A hook dependency that names
        # one of the packages must be exactly name==pin: another operator, a
        # marker, or a URL, path or VCS source fails. The upstream semgrep
        # pre-commit hook is pinned by its own rev and is not one of these copies.
        import yaml  # workflow-lint installs .github/requirements-pyyaml.txt

        pins = {item["name"]: item["version"] for item in MODULE.components()}
        spellings = {"pyyaml": r"py[-_.]*yaml", "squawk-cli": r"squawk[-_.]*cli"}
        # name [extras] (specifier | @ url) ; marker. A URL, path, archive file,
        # VCS source or pip option is not a name and is searched instead.
        requirement = re.compile(
            r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([=<>!~][^;@]*|@[^;]*)?(;.*)?", re.DOTALL)
        found = {name: set() for name in spellings}
        for repo in yaml.safe_load(PRE_COMMIT.read_text())["repos"]:
            for hook in repo.get("hooks", []):
                for dep in map(str, hook.get("additional_dependencies", [])):
                    plain = requirement.fullmatch(dep.strip())
                    if plain and not re.search(r"\.(whl|zip|tgz|tar(\.\w+)?)$", plain.group(1), re.IGNORECASE):
                        name = re.sub(r"[-_.]+", "-", plain.group(1)).lower()
                        if name in found:
                            spec = re.sub(r"\s+", "", plain.group(2) or "")
                            found[name].add(dep if plain.group(3) or spec.startswith("@") else spec)
                        continue
                    for name, spelled in spellings.items():
                        if re.search(rf"(?<![a-z0-9]){spelled}(?![a-z0-9])", dep, re.IGNORECASE):
                            found[name].add(dep)
        for name in spellings:
            self.assertEqual(found[name], {"==" + pins[name]}, f"{name} in .pre-commit-config.yaml additional_dependencies")

        versions = []

        def collect(node):
            if isinstance(node, dict):
                versions.extend(str(value) for key, value in node.items() if key == "SEMGREP_VERSION")
                node = list(node.values())
            if isinstance(node, list):
                for item in node:
                    collect(item)

        collect(yaml.safe_load(SEMGREP_WORKFLOW.read_text()))
        self.assertEqual(set(versions), {pins["semgrep"]}, "SEMGREP_VERSION in .github/workflows/semgrep.yml")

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
