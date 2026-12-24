"""The graph response is report data, including any advisory metadata."""

from pathlib import Path
import runpy
import unittest


render = runpy.run_path(str(Path(__file__).resolve().parents[1] / "dependency-review.py"))["render"]


class DependencyReviewTest(unittest.TestCase):
    def test_reports_go_bump_and_npm_lockfile_addition(self):
        go = {
            "ecosystem": "gomod",
            "manifest": "services/control-plane/go.mod",
            "name": "example.org/module",
            "scope": "runtime",
            "license": "Apache-2.0",
        }
        npm = {
            "ecosystem": "npm",
            "manifest": "client/admin/package-lock.json",
            "name": "fixture-package",
            "scope": "development",
            "license": "ISC",
            "change_type": "added",
            "version": "3.0.0",
            "vulnerabilities": [{"advisory_ghsa_id": "GHSA-fixture", "severity": "medium"}],
        }
        report = render([
            {**go, "change_type": "removed", "version": "1.0.0"},
            {**go, "change_type": "added", "version": "2.0.0"},
            npm,
        ])
        self.assertIn("example.org/module | runtime | 1.0.0 (Apache-2.0) | 2.0.0 (Apache-2.0)", report)
        self.assertIn("fixture-package | development | — | 3.0.0 (ISC) | GHSA-fixture (medium)", report)

    def test_preserves_multiple_resolutions_and_escapes_untrusted_cells(self):
        change = {
            "ecosystem": "npm",
            "manifest": "client/admin/package.json",
            "name": "fixture|<tag>",
            "scope": "runtime",
            "license": None,
            "change_type": "added",
        }
        report = render([{**change, "version": "2.0.0"}, {**change, "version": "1.0.0"}])
        self.assertIn("fixture&#124;&lt;tag&gt; | runtime | — | 1.0.0 (unknown), 2.0.0 (unknown)", report)

    def test_empty_and_malformed_results_have_distinct_outcomes(self):
        self.assertIn("returned no resolved", render([]))
        with self.assertRaisesRegex(ValueError, "expected an array"):
            render({"message": "unavailable"})
        with self.assertRaisesRegex(ValueError, "has no manifest"):
            render([{"ecosystem": "npm"}])


if __name__ == "__main__":
    unittest.main()
