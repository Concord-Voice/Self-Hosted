"""Local Git, API and ZIP fixtures for the protected Sonar data boundary."""

import importlib.util
import io
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "prepare-protected-pr-analysis.py"
SPEC = importlib.util.spec_from_file_location("prepare_protected_pr_analysis", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def run(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL).decode().strip()


def zipped(name, content, mode=stat.S_IFREG | 0o644):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        entry = zipfile.ZipInfo(name)
        entry.external_attr = mode << 16
        entry.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(entry, content)
    return output.getvalue()


class FakeGitHub(MODULE.GitHub):
    def __init__(self, case):
        super().__init__("local-test-token")
        self.case = case

    def request(self, path, limit=MODULE.MAX_API, binary=False):
        self.case.requests.append(path)
        if path == "/actions/runs/42/attempts/2":
            return self.case.run_data
        if path == "/actions/runs/42/artifacts?per_page=100&page=1":
            return {"total_count": len(self.case.metadata), "artifacts": self.case.metadata}
        if path == "/pulls/7":
            return self.case.pr_data
        if path == "/actions/runs/42/attempts/2/jobs?per_page=100":
            return {"total_count": len(self.case.jobs_data), "jobs": self.case.jobs_data}
        if binary and path.startswith("/actions/artifacts/") and path.endswith("/zip"):
            return self.case.zips[int(path.split("/")[3])]
        raise AssertionError(f"unexpected API request: {path}")


class ArtifactDownloadDiagnosticTest(unittest.TestCase):
    path = "/actions/artifacts/123/zip"
    location = "https://fixture.blob.core.windows.net/artifact?sig=synthetic-signed-secret"

    def error(self, code):
        error = HTTPError(self.location, 403, "synthetic-private-message",
                          {"X-Private": "synthetic-private-header"},
                          io.BytesIO(b"synthetic-private-body"))
        # Construct with an integer first: urllib may format it before our code runs.
        error.code = code
        self.addCleanup(error.close)
        return error

    def opened(self, outcome, location=None):
        redirect = HTTPError(MODULE.API + self.path, 302, "redirect",
                             {"Location": location or self.location}, None)
        self.addCleanup(redirect.close)
        return patch.object(MODULE, "OPEN", side_effect=[redirect, outcome])

    def assert_download_rejected(self, error, expected, during_read=False):
        outcome = error
        if during_read:
            outcome = io.BytesIO()
            outcome.url = self.location
            def fail_read(*args):
                raise error
            outcome.read = fail_read
        with self.opened(outcome) as opened:
            with self.assertRaises(MODULE.Reject) as caught:
                MODULE.GitHub("synthetic-api-token").request(self.path, binary=True)
        self.assertEqual(str(caught.exception), expected)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertEqual(opened.call_count, 2, "failed download must not retry")
        self.assertIsNone(opened.call_args_list[1].args[0].get_header("Authorization"))
        for private in (self.location, "synthetic-api-token", "synthetic-private-message",
                        "synthetic-private-header", "synthetic-private-body"):
            self.assertNotIn(private, str(caught.exception))

    def test_http_status_is_validated_and_private_inputs_are_not_formatted(self):
        class PrivateCode:
            def __repr__(self):
                raise AssertionError("must not format an unvalidated status")
            __str__ = __repr__

        codes = [403, 404, 410, 429, 500, 503, None, True, False, "403", 403.0,
                 99, 600, -1, PrivateCode()]
        for index, code in enumerate(codes):
            with self.subTest(index=index):
                status = str(code) if type(code) is int and 100 <= code <= 599 else "unknown"
                self.assert_download_rejected(self.error(code),
                                             f"artifact download failed: HTTP status {status}")

    def test_fixed_transport_categories_cover_open_and_read_failures(self):
        for error_type, category in ((TimeoutError, "timeout"), (URLError, "url-error"),
                                     (OSError, "os-error")):
            for during_read in (False, True):
                with self.subTest(category=category, during_read=during_read):
                    self.assert_download_rejected(
                        error_type(self.location + " synthetic-api-token"),
                        f"artifact download failed: {category}", during_read)

    def test_success_and_existing_redirect_and_size_guards(self):
        for url, data, expected in ((self.location, b"zip", None),
                                    (self.location + "&again=1", b"zip", "artifact redirected again"),
                                    (self.location, b"oversized", "API byte bound exceeded")):
            with self.subTest(expected=expected):
                response = io.BytesIO(data)
                response.url = url
                with self.opened(response) as opened:
                    client = MODULE.GitHub("synthetic-api-token")
                    if expected:
                        with self.assertRaisesRegex(MODULE.Reject, expected):
                            client.request(self.path, limit=3, binary=True)
                    else:
                        self.assertEqual(client.request(self.path, limit=3, binary=True), b"zip")
                self.assertEqual(opened.call_count, 2)

    def test_untrusted_redirect_is_rejected_before_download(self):
        with self.opened(None, "https://untrusted.invalid/?sig=synthetic-secret") as opened:
            with self.assertRaisesRegex(MODULE.Reject, "artifact redirect host invalid"):
                MODULE.GitHub("synthetic-api-token").request(self.path, binary=True)
        self.assertEqual(opened.call_count, 1)


class PrepareTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.upstream = self.root / "upstream"
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.upstream)], check=True)
        run(self.upstream, "config", "user.email", "test@example.invalid")
        run(self.upstream, "config", "user.name", "Fixture")
        (self.upstream / "README.md").write_text("base\n")
        shared = self.upstream / "services/control-plane/internal/shared.go"
        shared.parent.mkdir(parents=True)
        shared.write_text("package x\n\nconst FromBase = 1\n\n\n\n\nconst FromHead = 1\n")
        for name in MODULE.SUPPORT | {"sonar-project.properties"}:
            destination = self.upstream / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(MODULE.ROOT / name, destination)
        run(self.upstream, "add", ".")
        run(self.upstream, "commit", "-qm", "base")
        self.base = run(self.upstream, "rev-parse", "HEAD")
        self.trusted = self.root / "trusted"
        subprocess.run(["git", "clone", "-q", str(self.upstream), str(self.trusted)], check=True)
        source = {
            "packages/protocol/src/app.ts": "export const app = 1;\n",
            "client/admin/src/app.ts": "export const app = 1;\n",
            "services/control-plane/internal/x.go": "package internal\n",
            "services/control-plane/coverage.out": "mode: atomic\nservices/control-plane/evil.go:1.1,2.1 1 1\n",
            "services/media-plane/src/app.ts": "export const app = 1;\n",
            "scripts/evil.sh": "exit 1\n",
            ".github/dependabot.yml": "version: 2\nupdates: []\n",
            "sonar-project.properties": "sonar.projectKey=attacker\n",
            "packages/protocol/tsconfig.json": '{"extends":"/etc/passwd"}\n',
        }
        for name, contents in source.items():
            target = self.upstream / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(contents)
        (self.upstream / "packages/protocol/src/app.ts").chmod(0o755)
        run(self.upstream, "add", ".")
        run(self.upstream, "commit", "-qm", "head")
        self.head = run(self.upstream, "rev-parse", "HEAD")
        run(self.upstream, "checkout", "--detach", self.head)
        run(self.upstream, "update-ref", "refs/pull/7/head", self.head)
        run(self.upstream, "update-ref", "refs/heads/main", self.base)
        self.candidate = {"caller_run_id": 42, "caller_run_attempt": 2, "pr_number": 7,
                          "expected_head_sha": self.head, "expected_base_sha": self.base}
        self.payload = {**self.candidate, "pr_ci_result": "success",
                        "selection": {"version": 1, "known": True, "mode": "required-full",
                                      "head_sha": self.head, "base_sha": self.base,
                                      "merge_sha": self.head, "policy_sha": self.base,
                                      "selected": {key: key == "sonar" for key in MODULE.SELECTION_KEYS},
                                      "coverage_required": {key: True for key in MODULE.COMPONENTS}},
                        "jobs": {key: "success" for key in ("ioc", "build", "semgrep", "eslint", "govulncheck")},
                        "coverage": {key: True for key in MODULE.COMPONENTS}}
        self.verified = {"payload": self.payload,
                         "claims": {"repository": MODULE.REPO, "repository_id": "1359565266",
                                    "event_name": "pull_request", "run_id": "42", "run_attempt": "2",
                                    "workflow_ref": MODULE.REPO + "/.github/workflows/required-pr-build.yml@refs/heads/main",
                                    "workflow_sha": self.base}}
        self.run_data = {"id": 42, "run_attempt": 2, "event": "pull_request", "head_sha": self.head,
                         "status": "in_progress", "conclusion": None,
                         "path": ".github/workflows/required-pr-build.yml",
                         "repository": {"full_name": MODULE.REPO, "id": 1359565266},
                         "pull_requests": [{"number": 7}], "run_started_at": "2026-10-17T00:00:00Z"}
        self.pr_data = {"number": 7, "state": "open", "head": {"sha": self.head, "ref": "feature/a:b"},
                        "base": {"sha": self.base, "ref": "main"}, "merge_commit_sha": self.head}
        names = ("report", "ioc / Supply-chain IOC scan", "semgrep / Semgrep SAST",
                 "eslint / ESLint SARIF", "govulncheck / govulncheck (control-plane)",
                 "build / Desktop / Merge Coverage", "build / Control Plane / Merge Coverage",
                 "build / Media Plane / Test + Coverage", "build / Admin Portal / Test + Coverage")
        self.jobs_data = [{"name": "Protected scan enforcement / " + name, "conclusion": "success",
                           "status": "completed", "run_id": 42, "run_attempt": 2, "head_sha": self.head}
                          for name in names]
        proof = zipped("proof.json", b'{"payload_b64":"fixture","oidc_jwt":"fixture"}')
        reports = {
            "desktop": b"TN:\nSF:src/app.ts\nDA:1,1\nend_of_record\n",
            "control_plane": b"mode: atomic\nservices/control-plane/internal/x.go:1.1,2.1 1 1\n",
            "media_plane": b"TN:\nSF:src/app.ts\nDA:1,1\nend_of_record\n",
            "admin": b"TN:\nSF:src/app.ts\nDA:1,1\nend_of_record\n",
        }
        self.zips = {1: proof}
        self.metadata = [self.artifact_meta(1, "protected-sonar-caller-proof-42-2", proof)]
        for index, (component, spec) in enumerate(MODULE.COMPONENTS.items(), 2):
            archive = zipped(spec[1], reports[component])
            self.zips[index] = archive
            self.metadata.append(self.artifact_meta(index, spec[0], archive))
        self.requests = []
        self.api = FakeGitHub(self)

    @staticmethod
    def artifact_meta(identity, name, archive):
        return {"id": identity, "name": name, "expired": False,
                "workflow_run": {"id": 42}, "size_in_bytes": len(archive),
                "created_at": "2026-10-17T00:01:00Z", "expires_at": "2099-01-01T00:00:00Z"}

    def verify(self, proof, verified):
        self.assertIn(b"oidc_jwt", proof.read_bytes())
        verified.write_text(json.dumps(self.verified))
        return self.verified

    def prepare(self):
        with patch.object(MODULE, "ROOT", self.trusted), patch.object(MODULE, "GIT_REMOTE", str(self.upstream)), patch.object(MODULE, "verify_proof", self.verify):
            MODULE.prepare(self.candidate, self.root / "analysis", self.api)

    def v2_selection(self):
        """The v2 contract is the caller's complete selection plus merge-base provenance."""
        return {**self.payload["selection"], "version": 2, "merge_base_sha": self.base,
                "changed_files": 1, "hotfix": False, "advisory": {}, "workers": [],
                "npm_workspaces": [], "license_go": False, "codeql_matrix": '{"include":[]}'}

    def bind_v2_merge(self, base_changes=False, head_changes=False, executable=False, head_executable=False):
        shared = self.upstream / "services/control-plane/internal/shared.go"
        if head_changes or head_executable:
            run(self.upstream, "checkout", "--detach", self.head)
            if head_changes:
                shared.write_text(shared.read_text().replace("FromHead = 1", "FromHead = 2"))
            if head_executable:
                shared.chmod(0o755)
            run(self.upstream, "add", str(shared))
            run(self.upstream, "commit", "-qm", "head changes shared file")
            self.head = run(self.upstream, "rev-parse", "HEAD")
            run(self.upstream, "update-ref", "refs/pull/7/head", self.head)
            self.candidate["expected_head_sha"] = self.head
            self.payload["expected_head_sha"] = self.head
            self.payload["selection"]["head_sha"] = self.head
            self.run_data["head_sha"] = self.head
            self.pr_data["head"]["sha"] = self.head
            for job in self.jobs_data:
                job["head_sha"] = self.head
        run(self.upstream, "checkout", "--detach", self.base)
        if base_changes:
            shared.write_text(shared.read_text().replace("FromBase = 1", "FromBase = 2"))
            (shared.parent / "base_only.go").write_text("package x\n")
            run(self.upstream, "add", ".")
            run(self.upstream, "commit", "-qm", "new default branch source")
        if executable:
            run(self.upstream, "update-index", "--chmod=+x", str(shared.relative_to(self.upstream)))
            run(self.upstream, "commit", "-qm", "change mode only")
        first = run(self.upstream, "rev-parse", "HEAD")
        run(self.upstream, "update-ref", "refs/heads/main", first)
        run(self.upstream, "merge", "--no-ff", "-qm", "fixture merge", self.head)
        merge = run(self.upstream, "rev-parse", "HEAD")
        run(self.upstream, "update-ref", "refs/pull/7/merge", merge)
        self.pr_data["merge_commit_sha"] = merge
        self.verified["claims"]["event_sha"] = merge
        self.payload["selection"] = {**self.v2_selection(), "merge_sha": merge, "merge_base_sha": first}
        return merge

    def test_valid_proof_prepares_inert_sources_full_history_and_all_reports(self):
        self.prepare()
        analysis = self.root / "analysis"
        self.assertEqual(run(analysis, "rev-parse", "HEAD"), self.head)
        self.assertEqual(run(analysis, "rev-parse", "HEAD^"), self.base)
        self.assertEqual((analysis / "packages/protocol/src/app.ts").read_text(), "export const app = 1;\n")
        self.assertFalse((analysis / "scripts/evil.sh").exists())
        self.assertEqual((analysis / "packages/protocol/src/app.ts").stat().st_mode & 0o111, 0)
        self.assertIn("SF:packages/src/app.ts", (analysis / "coverage/lcov.info").read_text())
        self.assertTrue((analysis / "services/control-plane/coverage.out").is_file())
        props = (analysis / "sonar-project.properties").read_text()
        self.assertIn("sonar.pullrequest.key=7", props)
        self.assertIn("sonar.pullrequest.branch=feature/a\\:b", props)
        self.assertNotIn("attacker", props)
        self.assertNotIn("/etc/passwd", (analysis / "packages/protocol/tsconfig.json").read_text())
        dependabot = Path(".github/dependabot.yml")
        self.assertTrue((analysis / dependabot).is_file())
        self.assertEqual((analysis / dependabot).read_bytes(), (self.trusted / dependabot).read_bytes())
        sources = next(line.removeprefix("sonar.sources=") for line in props.splitlines()
                       if line.startswith("sonar.sources="))
        self.assertIn(dependabot.as_posix(), sources.split(","))
        self.assertIn("/pulls/7", self.requests)

    def test_schema_v2_full_selection_prepares_only_when_merge_base_matches(self):
        self.bind_v2_merge()
        self.prepare()
        self.assertEqual(run(self.root / "analysis", "rev-parse", "HEAD"), self.head)

    def add_coverage(self, name):
        index = 3
        existing = MODULE.one_zip(self.zips[index], "coverage.out", MODULE.MAX_COVERAGE)
        self.zips[index] = zipped("coverage.out", existing + (
            f"services/control-plane/internal/{name}:1.1,2.1 1 1\n".encode()
        ))
        self.metadata[index - 1]["size_in_bytes"] = len(self.zips[index])

    def test_schema_v2_omits_proven_base_only_go_entries(self):
        self.bind_v2_merge(base_changes=True)
        self.add_coverage("base_only.go")
        self.add_coverage("shared.go")
        self.prepare()
        output = (self.root / "analysis" / "services/control-plane/coverage.out").read_text()
        self.assertEqual(output, "mode: atomic\nservices/control-plane/internal/x.go:1.1,2.1 1 1\n")

    def test_schema_v2_retains_go_coverage_with_mode_only_difference(self):
        self.bind_v2_merge(executable=True)
        self.add_coverage("shared.go")
        self.prepare()
        output = (self.root / "analysis" / "services/control-plane/coverage.out").read_text()
        self.assertIn("services/control-plane/internal/shared.go:1.1,2.1 1 1", output)

    def test_schema_v2_requires_pr_touched_go_sources_to_match(self):
        self.bind_v2_merge(base_changes=True, head_changes=True)
        self.add_coverage("shared.go")
        with self.assertRaisesRegex(MODULE.Reject, "Go coverage source differs on PR head"):
            self.prepare()

    def test_schema_v2_refuses_to_drop_coverage_when_pr_changes_mode_and_base_changes_source(self):
        self.bind_v2_merge(base_changes=True, head_executable=True)
        self.add_coverage("shared.go")
        with self.assertRaisesRegex(MODULE.Reject, "Go coverage source differs on PR head"):
            self.prepare()

    def test_schema_v2_rejects_signed_first_parent_mismatch(self):
        self.bind_v2_merge(base_changes=True)
        self.payload["selection"]["merge_base_sha"] = self.base
        with self.assertRaisesRegex(MODULE.Reject, "merge parents differ from signed proof"):
            self.prepare()

    def test_schema_v2_rejects_coverage_path_absent_from_signed_merge(self):
        self.bind_v2_merge(base_changes=True)
        self.add_coverage("unknown.go")
        with self.assertRaisesRegex(MODULE.Reject, "Go coverage source not in signed merge tree"):
            self.prepare()

    def test_schema_v2_requires_the_event_revision_even_if_sources_match(self):
        self.bind_v2_merge(base_changes=True)
        self.verified["claims"].pop("event_sha")
        with (patch.object(MODULE, "prepare_git", side_effect=AssertionError("Git accessed without event binding")),
              self.assertRaisesRegex(MODULE.Reject, "Go coverage requires the caller event revision")):
            self.prepare()

    def test_schema_v2_rejects_caller_event_mismatch_and_moved_merge(self):
        signed = self.bind_v2_merge()
        self.verified["claims"]["event_sha"] = self.head
        with (patch.object(MODULE, "prepare_git", side_effect=AssertionError("Git accessed before event validation")),
              self.assertRaisesRegex(MODULE.Reject, "merge revision differs from caller event")):
            self.prepare()
        self.verified["claims"]["event_sha"] = signed
        run(self.upstream, "update-ref", "refs/pull/7/merge", self.head)
        with self.assertRaisesRegex(MODULE.Reject, "Go coverage merge revision moved"):
            self.prepare()

    def test_schema_v2_rejects_missing_malformed_or_extra_merge_base_fields(self):
        mutations = (
            lambda selection: selection.pop("merge_base_sha"),
            lambda selection: selection.__setitem__("merge_base_sha", "not-a-sha"),
            lambda selection: selection.__setitem__("unexpected", True),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.payload["selection"] = self.v2_selection()
                mutation(self.payload["selection"])
                with self.assertRaisesRegex(MODULE.Reject, "signed scan selection or verdict invalid"):
                    self.prepare()

    def test_schema_v1_rejects_a_merge_base_downgrade_shape(self):
        self.payload["selection"]["merge_base_sha"] = self.base
        with self.assertRaisesRegex(MODULE.Reject, "signed scan selection or verdict invalid"):
            self.prepare()

    def test_invalid_proof_blocks_pr_fetch(self):
        with patch.object(MODULE, "verify_proof", side_effect=MODULE.Reject("invalid")):
            with self.assertRaises(MODULE.Reject):
                MODULE.prepare(self.candidate, self.root / "analysis", self.api)
        self.assertNotIn("/pulls/7", self.requests)
        self.assertFalse((self.root / "analysis").exists())

    def test_moved_pr_or_non_main_workflow_is_rejected(self):
        self.pr_data["head"]["sha"] = self.base
        with self.assertRaisesRegex(MODULE.Reject, "current PR revision moved"):
            self.prepare()
        self.pr_data["head"]["sha"] = self.head
        self.verified["claims"]["workflow_sha"] = self.head
        with self.assertRaisesRegex(MODULE.Reject, "first-parent history"):
            self.prepare()

    def test_protected_workflow_path_accepts_only_main_qualifiers(self):
        path = ".github/workflows/required-pr-build.yml"
        jobs = {"total_count": len(self.jobs_data), "jobs": self.jobs_data}
        for value in (path, f"{path}@main", f"{path}@refs/heads/main",
                      f"{MODULE.REPO}/{path}@main", f"{MODULE.REPO}/{path}@refs/heads/main"):
            with self.subTest(path=value):
                self.run_data["path"] = value
                MODULE.validate_evidence(self.candidate, self.verified, self.run_data, self.pr_data, jobs)
        self.run_data["path"] = f"{path}@feature/untrusted"
        with self.assertRaisesRegex(MODULE.Reject, "caller run identity or state invalid: path$"):
            MODULE.validate_evidence(self.candidate, self.verified, self.run_data, self.pr_data, jobs)

    def test_caller_run_rejection_names_every_failed_field(self):
        jobs = {"total_count": len(self.jobs_data), "jobs": self.jobs_data}
        self.run_data.update(status="completed", conclusion="success", pull_requests=[])
        with self.assertRaisesRegex(MODULE.Reject, "invalid: status,conclusion,pull_requests$"):
            MODULE.validate_evidence(self.candidate, self.verified, self.run_data, self.pr_data, jobs)
        with self.assertRaisesRegex(MODULE.Reject, "invalid: run$"):
            MODULE.validate_evidence(self.candidate, self.verified, [], self.pr_data, jobs)

    def test_api_requests_the_version_that_returns_merge_commit_sha(self):
        calls = []

        class Response(io.BytesIO):
            def __init__(self, url):
                super().__init__(b'{"merge_commit_sha": "' + b"a" * 40 + b'"}')
                self.url = url

            def __exit__(self, *exc):
                self.close()

        def open_mock(request, timeout):
            calls.append(request)
            return Response(request.full_url)

        with patch.object(MODULE, "OPEN", open_mock):
            pr = MODULE.GitHub("token").request("/pulls/7")
        self.assertEqual(pr["merge_commit_sha"], "a" * 40)
        self.assertEqual(calls[0].get_header("X-github-api-version"), "2022-11-28")

    def test_caller_run_accepts_every_live_status(self):
        # A downstream job waiting on the canary can report the live run as queued.
        jobs = {"total_count": len(self.jobs_data), "jobs": self.jobs_data}
        for status in MODULE.LIVE_RUN_STATUSES:
            with self.subTest(status=status):
                self.run_data["status"] = status
                MODULE.validate_evidence(self.candidate, self.verified, self.run_data, self.pr_data, jobs)
        self.run_data["status"] = "unknown"
        with self.assertRaisesRegex(MODULE.Reject, "invalid: status$"):
            MODULE.validate_evidence(self.candidate, self.verified, self.run_data, self.pr_data, jobs)

    def test_signed_workflow_ref_accepts_only_ruleset_main_form(self):
        jobs = {"total_count": len(self.jobs_data), "jobs": self.jobs_data}
        ref = f"{MODULE.REPO}/.github/workflows/required-pr-build.yml"
        for value in (f"{ref}@main", f"{ref}@refs/pull/7/merge", f"{ref}@feature/untrusted"):
            with self.subTest(workflow_ref=value):
                self.verified["claims"]["workflow_ref"] = value
                with self.assertRaisesRegex(MODULE.Reject, "verified claims inconsistent"):
                    MODULE.validate_evidence(self.candidate, self.verified, self.run_data, self.pr_data, jobs)

    def test_selected_report_must_be_present_and_well_formed(self):
        self.metadata.pop(4)
        with self.assertRaisesRegex(MODULE.Reject, "artifact missing"):
            self.prepare()
        self.metadata.append(self.artifact_meta(5, "admin-coverage", self.zips[5]))
        self.zips[5] = zipped("lcov.info", b"SF:../../other/secrets.ts\n")
        with self.assertRaisesRegex(MODULE.Reject, "unsafe path"):
            self.prepare()

    def test_lagging_job_inventory_is_polled_until_settled(self):
        settled = [dict(job) for job in self.jobs_data]
        self.jobs_data[3].update(status="in_progress", conclusion=None)
        polls, pause = [], object()

        def settle(delay):
            if delay is pause:
                polls.append(1)
                if len(polls) == 2:
                    self.jobs_data[:] = settled
        with patch.object(MODULE, "JOB_SETTLE_DELAY", pause), patch.object(MODULE.time, "sleep", side_effect=settle):
            self.prepare()
        self.assertEqual(len(polls), 2)
        self.assertEqual(self.requests.count("/actions/runs/42/attempts/2/jobs?per_page=100"), 3)

    def test_job_inventory_that_never_settles_is_rejected_after_bounded_poll(self):
        self.jobs_data[3].update(status="completed", conclusion=None)
        pause = object()
        with patch.object(MODULE, "JOB_SETTLE_DELAY", pause), patch.object(MODULE.time, "sleep") as sleep:
            with self.assertRaisesRegex(MODULE.Reject, "signed job verdict differs"):
                self.prepare()
        self.assertEqual([c.args for c in sleep.call_args_list].count((pause,)), MODULE.JOB_SETTLE_ATTEMPTS - 1)
        self.jobs_data[3]["status"] = "queued"
        with patch.object(MODULE.time, "sleep"):
            with self.assertRaisesRegex(MODULE.Reject, "protected caller jobs incomplete"):
                self.prepare()

    def test_api_verdict_and_duplicate_proof_are_rejected(self):
        self.jobs_data[3]["conclusion"] = "failure"
        with self.assertRaisesRegex(MODULE.Reject, "signed job verdict differs"):
            self.prepare()
        self.jobs_data[3]["conclusion"] = "success"
        self.metadata.append(dict(self.metadata[0]))
        with patch.object(MODULE.time, "sleep") as sleep:
            with self.assertRaisesRegex(MODULE.Reject, "artifact missing or duplicate"):
                self.prepare()
        sleep.assert_not_called()

    def test_artifact_waits_for_exact_attempt_inventory_visibility(self):
        name = "protected-sonar-caller-proof-42-2"
        started = MODULE.timestamp(self.run_data["run_started_at"])
        old = dict(self.metadata[0], id=7, name="protected-sonar-caller-proof-42-1")
        with patch.object(self.api, "artifacts", side_effect=[[old], [old, self.metadata[0]]]) as inventory, \
                patch.object(MODULE.time, "sleep") as sleep:
            found = MODULE.settled_proof_inventory(self.api, 42, name)
            proof = self.api.artifact(found, name, 42, started, MODULE.MAX_PROOF_ZIP)
        self.assertEqual(proof, self.zips[1])
        self.assertEqual(inventory.call_count, 2)
        self.assertEqual(sleep.call_count, 1)

    def test_missing_artifact_rejects_after_bounded_inventory_wait(self):
        name = "protected-sonar-caller-proof-42-2"
        started = MODULE.timestamp(self.run_data["run_started_at"])
        with patch.object(self.api, "artifacts", return_value=[]) as inventory, \
                patch.object(MODULE.time, "sleep") as sleep:
            found = MODULE.settled_proof_inventory(self.api, 42, name)
            with self.assertRaisesRegex(MODULE.Reject, "artifact missing or duplicate"):
                self.api.artifact(found, name, 42, started, MODULE.MAX_PROOF_ZIP)
        self.assertEqual(inventory.call_count, MODULE.ARTIFACT_SETTLE_ATTEMPTS)
        self.assertEqual(sleep.call_count, MODULE.ARTIFACT_SETTLE_ATTEMPTS - 1)

    def test_stale_exact_name_rejects_without_waiting(self):
        name = "protected-sonar-caller-proof-42-2"
        started = MODULE.timestamp(self.run_data["run_started_at"])
        stale = dict(self.metadata[0], name=name, created_at="2000-01-01T00:00:00Z")
        with patch.object(self.api, "artifacts", return_value=[stale]) as inventory, \
                patch.object(MODULE.time, "sleep") as sleep:
            found = MODULE.settled_proof_inventory(self.api, 42, name)
            with self.assertRaisesRegex(MODULE.Reject, "artifact missing or duplicate"):
                self.api.artifact(found, name, 42, started, MODULE.MAX_PROOF_ZIP)
        self.assertEqual(inventory.call_count, 1)
        sleep.assert_not_called()

    def test_old_attempt_coverage_artifact_does_not_duplicate_current_attempt(self):
        old = dict(self.metadata[1], id=7, created_at="2026-10-16T23:59:00Z")
        self.metadata.append(old)
        self.prepare()
        self.assertNotIn("/actions/artifacts/7/zip", self.requests)

    def test_source_size_bound_rejects_tree(self):
        with patch.object(MODULE, "MAX_SOURCE_TOTAL", 1):
            with self.assertRaisesRegex(MODULE.Reject, "source size or count"):
                self.prepare()

    def test_pr_coverage_path_is_not_materialized_when_report_was_not_uploaded(self):
        self.payload["coverage"]["control_plane"] = False
        self.payload["selection"]["coverage_required"]["control_plane"] = False
        self.prepare()
        self.assertFalse((self.root / "analysis/services/control-plane/coverage.out").exists())

    def test_go_coverage_accepts_module_path_prefix(self):
        self.assertEqual(MODULE.GO_MODULE_PREFIXES, ("github.com/Concord-Voice/Self-Hosted/",))
        for module in MODULE.GO_MODULE_PREFIXES:
            with self.subTest(module=module):
                self.zips[3] = zipped("coverage.out", (
                    "mode: atomic\n" + module + "services/control-plane/internal/x.go:1.1,2.1 1 1\n").encode())
                self.prepare()
                report = (self.root / "analysis/services/control-plane/coverage.out").read_text()
                self.assertEqual(report, "mode: atomic\nservices/control-plane/internal/x.go:1.1,2.1 1 1\n")
                shutil.rmtree(self.root / "analysis")

    def test_go_coverage_rejects_lookalike_module_prefix(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic\ngithub.com/Concord-Voice/Self-Hosted-evil/services/control-plane/internal/x.go:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "^Go coverage source outside component$"):
            self.prepare()

    def test_go_coverage_rejects_traversal_after_module_prefix(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic\ngithub.com/Concord-Voice/Self-Hosted/services/control-plane/../../x.go:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "unsafe path"):
            self.prepare()

    def test_go_coverage_rejects_colon_in_file_name(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic\nservices/control-plane/internal/x.go:../../etc/passwd:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "record malformed"):
            self.prepare()

    def test_go_coverage_rejects_non_go_subpath_target(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic\nservices/control-plane/packages/e2ee-client/src/foo.ts:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "^Go coverage source outside component$"):
            self.prepare()

    def test_go_coverage_rejects_file_missing_from_pr_tree(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic\nservices/control-plane/internal/missing.go:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "not in PR tree"):
            self.prepare()

    def test_go_coverage_rejects_lone_carriage_return(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic\rpackages/x.ts:1.1,2.1 1 1\nservices/control-plane/internal/x.go:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "^Go coverage record malformed$"):
            self.prepare()

    def test_go_coverage_rejects_unknown_header(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic extra\nservices/control-plane/internal/x.go:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "^Go coverage header missing$"):
            self.prepare()

    def test_go_coverage_rejects_other_module_prefix(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic\ngithub.com/example/other/services/control-plane/internal/x.go:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "^Go coverage source outside component$"):
            self.prepare()

    def test_go_coverage_rejects_parent_traversal(self):
        self.zips[3] = zipped("coverage.out",
                              b"mode: atomic\nservices/control-plane/../../../../tmp/fictional-secret:1.1,2.1 1 1\n")
        with self.assertRaisesRegex(MODULE.Reject, "unsafe path"):
            self.prepare()

    def test_zip_rejects_extra_symlink_and_expansion_bounds(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("proof.json", "a")
            archive.writestr("extra", "b")
        with self.assertRaises(MODULE.Reject):
            MODULE.one_zip(output.getvalue(), "proof.json", 100)
        with self.assertRaises(MODULE.Reject):
            MODULE.one_zip(zipped("proof.json", "a", stat.S_IFLNK | 0o777), "proof.json", 100)
        with self.assertRaises(MODULE.Reject):
            MODULE.one_zip(zipped("proof.json", "x" * 101), "proof.json", 100)

    def test_git_symlink_and_executable_modes(self):
        target = self.upstream / "packages/protocol/src/link.ts"
        target.symlink_to("app.ts")
        run(self.upstream, "add", ".")
        run(self.upstream, "commit", "-qm", "link")
        self.head = run(self.upstream, "rev-parse", "HEAD")
        run(self.upstream, "update-ref", "refs/pull/7/head", self.head)
        self.candidate["expected_head_sha"] = self.head
        self.payload["expected_head_sha"] = self.head
        self.payload["selection"]["head_sha"] = self.head
        self.payload["selection"]["merge_sha"] = self.head
        self.run_data["head_sha"] = self.head
        self.jobs_data = [{**job, "head_sha": self.head} for job in self.jobs_data]
        self.pr_data["head"]["sha"] = self.head
        self.pr_data["merge_commit_sha"] = self.head
        with self.assertRaisesRegex(MODULE.Reject, "non-regular Git source"):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
