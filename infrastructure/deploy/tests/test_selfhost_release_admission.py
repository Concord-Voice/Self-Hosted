#!/usr/bin/env python3
"""Exercise the trusted v2 release admission without network or runner credentials."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile


VERIFIER = Path(__file__).resolve().parents[3] / "scripts/release/admit-selfhost-acceptance.py"
SPEC = importlib.util.spec_from_file_location("release_admission", VERIFIER)
admission = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(admission)

TAG = "v0.4.0"
SOURCE = "a" * 40
DIGEST = "b" * 64
RUN_ID = 45
ATTEMPT = 2
ARTIFACT_ID = 321


class ReleaseAdmissionTests(unittest.TestCase):
    def test_guest_preparation_reserves_service_udp_ports(self):
        launcher = (VERIFIER.parent / "run-selfhost-acceptance-guest.sh").read_text()
        guest = launcher.split('if ! timeout 9m ', 1)[1].split("<<'GUEST'; then\n", 1)[1].split("\nGUEST\n", 1)[0]
        marker = "python3 -I - <<'PORT_RESERVATIONS'\n"
        self.assertIn(marker, guest, "guest preparation must reserve service UDP ports before apt")
        self.assertLess(guest.index('$(dpkg --print-architecture) == amd64'), guest.index(marker))
        self.assertLess(guest.index(marker), guest.index("apt-get "))
        script = guest.split(marker, 1)[1].split("\nPORT_RESERVATIONS", 1)[0]
        # Execute only the extracted Python against an in-memory Path. Any
        # path other than the expected proc setting is an error; no actual
        # proc file or root operation is involved in these fixtures.
        harness = '''
import json, pathlib, sys
case = json.loads(sys.stdin.read())
class FakePath:
    def __init__(self, value):
        if value != "/proc/sys/net/ipv4/ip_local_reserved_ports":
            raise AssertionError("unexpected path")
        self.value = case["initial"]
        self.writes = 0
    def read_text(self, *args, **kwargs):
        if case.get("read_error"):
            raise OSError("owned read failure")
        if self.writes and case.get("mismatch"):
            return "1234"
        return self.value
    def write_text(self, value, *args, **kwargs):
        if case.get("write_error"):
            raise OSError("owned write failure")
        self.value = value
        self.writes += 1
        return len(value)
obj = None
def fake_path(value):
    global obj
    if obj is not None:
        raise AssertionError("unexpected second Path")
    obj = FakePath(value)
    return obj
pathlib.Path = fake_path
try:
    exec(compile(case["script"], "<guest-reservations>", "exec"), {})
except BaseException as exc:
    print(json.dumps({"ok": False, "error": type(exc).__name__, "writes": obj.writes if obj else 0}))
else:
    print(json.dumps({"ok": True, "value": obj.value, "writes": obj.writes}))
'''

        def run(initial, **changes):
            result = subprocess.run([sys.executable, "-I", "-c", harness],
                                    input=json.dumps({"script": script, "initial": initial, **changes}),
                                    text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout.splitlines()[-1])

        def ports(value):
            result = set()
            for token in value.strip().split(","):
                bounds = [int(part) for part in token.split("-")]
                result.update(range(bounds[0], bounds[-1] + 1))
            return result

        required = set(range(40000, 42000)) | set(range(49152, 49253))
        for initial, prior in (("", set()), ("100,40001-40005,60000-60002\n", {100, 60000, 60001, 60002})):
            with self.subTest(initial=initial):
                result = run(initial)
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["writes"], 1)
                self.assertEqual(ports(result["value"]), required | prior)
        complete = "100,39999-42000,49152-49252,60000\n"
        result = run(complete)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["writes"], 0, "complete reservation must not be rewritten")
        for initial in ("0", "65536", "9-3", "4,,5", "-2", "4-", "3-x", "１２", "1 2"):
            with self.subTest(malformed=initial):
                result = run(initial)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["writes"], 0)
        for changes in ({"read_error": True}, {"write_error": True}, {"mismatch": True}):
            with self.subTest(failure=changes):
                self.assertFalse(run("", **changes)["ok"])

    def test_guest_harness_prologue_normalizes_inherited_umask(self):
        launcher = (VERIFIER.parent / "run-selfhost-acceptance-guest.sh").read_text()
        harness_block = launcher.split('if ! timeout 152m ', 1)[1].split("<<'GUEST'; then\n", 1)[1]
        prologue = harness_block.split('cd "/home/qa/release-run/$1"', 1)[0]
        self.assertIn("set -euo pipefail", prologue)
        for inherited_mask, mode in (("0002", 0o644), ("0077", 0o600)):
            with self.subTest(inherited_mask=inherited_mask), tempfile.TemporaryDirectory() as temporary:
                lock = Path(temporary) / "fallback.lock"
                result = subprocess.run(
                    ["bash", "-c", 'umask "$1"; exec bash -s -- "$2"', "guest-test",
                     inherited_mask, str(lock)],
                    input=prologue + '\ntouch -- "$1"\n', text=True, capture_output=True,
                    timeout=5, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(lock.stat().st_mode & 0o777, mode,
                                 "guest harness must prevent group/other writes and preserve stricter masks")

    def test_only_successful_official_tag_run_is_admitted(self):
        identity = {
            "id": RUN_ID, "run_attempt": ATTEMPT, "head_branch": TAG,
            "head_sha": SOURCE, "event": "push", "status": "completed",
            "conclusion": "success", "workflow_id": 789, "path": admission.RELEASE_WORKFLOW,
            "repository": {"full_name": admission.REPO},
            "head_repository": {"full_name": admission.REPO},
        }
        workflow = {"id": 789, "path": admission.RELEASE_WORKFLOW}
        self.assertEqual(admission.build_identity(RUN_ID, identity, workflow), (TAG, SOURCE, ATTEMPT))
        beta = "v0.4.1-beta.1"
        self.assertEqual(admission.build_identity(RUN_ID, {**identity, "head_branch": beta}, workflow),
                         (beta, SOURCE, ATTEMPT))
        for changes in (
            {"event": "workflow_dispatch"}, {"conclusion": "failure"},
            {"head_branch": "main"}, {"head_sha": "a" * 39}, {"run_attempt": True},
            {"head_branch": "v0.4.1-beta.0"}, {"head_branch": "v0.4.1-rc.1"},
            {"head_branch": "v0.4.1-beta." + "1" * 22},
            {"workflow_id": 798}, {"head_repository": {"full_name": "other/Self-Hosted"}},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                admission.build_identity(RUN_ID, {**identity, **changes}, workflow)

    def test_artifact_is_unique_live_and_bound_to_the_build(self):
        artifact = {
            "id": ARTIFACT_ID, "name": f"concord-selfhost-{TAG}", "expired": False,
            "size_in_bytes": 1024, "digest": f"sha256:{DIGEST}",
            "workflow_run": {"id": RUN_ID, "head_branch": TAG, "head_sha": SOURCE},
        }
        self.assertEqual(
            admission.select_artifact({"total_count": 1, "artifacts": [artifact]}, RUN_ID, TAG, SOURCE),
            artifact,
        )
        for entries in (
            [artifact, artifact], [{**artifact, "expired": True}],
            [{**artifact, "workflow_run": {**artifact["workflow_run"], "id": RUN_ID + 1}}],
            [{**artifact, "digest": "absent"}],
        ):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                admission.select_artifact({"total_count": len(entries), "artifacts": entries},
                                          RUN_ID, TAG, SOURCE)

    def test_verified_statement_binds_subject_and_build_attempt(self):
        file = Path("SHA256SUMS")
        statement = {
            "subject": [{"name": file.name, "digest": {"sha256": DIGEST}}],
            "predicate": {
                "runDetails": {"metadata": {"invocationId": f"{admission.REPO_URL}/actions/runs/{RUN_ID}/attempts/{ATTEMPT}"}},
                "buildDefinition": {"externalParameters": {"workflow": {
                    "repository": admission.REPO_URL, "path": admission.RELEASE_WORKFLOW, "ref": f"refs/tags/{TAG}",
                }}},
            },
        }
        results = [{"verificationResult": {"statement": statement}}]
        admission.verify_statement(results, file, DIGEST, TAG, RUN_ID, ATTEMPT)
        for path, digest, tag, run, attempt in (
            (Path("selfhost-manifest.json"), DIGEST, TAG, RUN_ID, ATTEMPT),
            (file, "c" * 64, TAG, RUN_ID, ATTEMPT),
            (file, DIGEST, "v0.4.1", RUN_ID, ATTEMPT),
            (file, DIGEST, TAG, RUN_ID + 1, ATTEMPT),
            (file, DIGEST, TAG, RUN_ID, ATTEMPT + 1),
        ):
            with self.subTest(path=path, digest=digest, tag=tag, run=run, attempt=attempt), self.assertRaises(ValueError):
                admission.verify_statement(results, path, digest, tag, run, attempt)

    def test_artifact_members_must_match_the_explicit_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            assets = temporary / "assets"
            assets.mkdir()
            archive = temporary / "artifact.zip"
            with zipfile.ZipFile(archive, "w") as handle:
                handle.writestr("SHA256SUMS", "expected receipt")
            with self.assertRaisesRegex(ValueError, "inventory"):
                admission.unpack_artifact(archive, assets, {"selfhost-manifest.json"})
            self.assertEqual(list(assets.iterdir()), [])
            admission.unpack_artifact(archive, assets, {"SHA256SUMS"})
            self.assertEqual((assets / "SHA256SUMS").read_text(), "expected receipt")

    def test_main_writes_receipt_only_for_a_verified_download(self):
        command = admission.command
        self.addCleanup(os.umask, os.umask(0o077))
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            source = command("git", "rev-parse", "HEAD").decode().strip()
            tree = workspace / "tree"
            tree.mkdir()
            with (workspace / "source.tar").open("w+b") as stream:
                command("git", "archive", "--format=tar", source, stdout=stream)
                stream.seek(0)
                with tarfile.open(fileobj=stream) as archive:
                    archive.extractall(tree, filter="data")
            version = (tree / "VERSION").read_text().strip()
            tag = f"v{version}"
            assets = workspace / "release"
            builder = (sys.executable, "-I", "scripts/release/selfhost-bundle.py")
            command(*builder, "build", "--public-tree", str(tree), "--version", version,
                    "--source-sha", source, "--source-epoch", "0", "--out", str(assets))
            sbom = assets / f"concord-selfhost-{tag}.cdx.json"
            sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}\n')
            names = {
                "archive": f"concord-selfhost-{version}.tar.gz",
                "manifest": "selfhost-manifest.json",
                "sums": "SHA256SUMS",
                "sbom": sbom.name,
            }
            digests = {name: hashlib.sha256((assets / name).read_bytes()).hexdigest() for name in names.values()}
            zipped = workspace / "release.zip"
            with zipfile.ZipFile(zipped, "w") as archive:
                for name in names.values():
                    archive.write(assets / name, name)
            run = {
                "id": RUN_ID, "run_attempt": ATTEMPT, "head_branch": tag, "head_sha": source,
                "event": "push", "status": "completed", "conclusion": "success", "workflow_id": 789,
                "path": admission.RELEASE_WORKFLOW, "repository": {"full_name": admission.REPO},
                "head_repository": {"full_name": admission.REPO},
            }
            artifact = {
                "id": ARTIFACT_ID, "name": f"concord-selfhost-{tag}", "expired": False,
                "size_in_bytes": zipped.stat().st_size,
                "digest": f"sha256:{hashlib.sha256(zipped.read_bytes()).hexdigest()}",
                "workflow_run": {"id": RUN_ID, "head_branch": tag, "head_sha": source},
            }
            api = f"repos/{admission.REPO}"
            ref = f"refs/tags/{tag}"
            responses = {
                f"{api}/actions/runs/{RUN_ID}": run,
                f"{api}/actions/workflows/release.yml": {"id": 789, "path": admission.RELEASE_WORKFLOW},
                f"{api}/actions/runs/{RUN_ID}/artifacts?per_page=100": {"total_count": 1, "artifacts": [artifact]},
            }
            seen_attestations = []

            def offline_command(*args, **options):
                if args == ("git", "ls-remote", f"{admission.REPO_URL}.git", ref, ref + "^{}"):
                    return f"{SOURCE}\t{ref}\n{source}\t{ref}^{{}}\n".encode()
                if args[:2] == ("gh", "api"):
                    if args[2] == f"{api}/actions/artifacts/{ARTIFACT_ID}/zip":
                        with zipped.open("rb") as stream:
                            shutil.copyfileobj(stream, options["stdout"])
                        return None
                    return json.dumps(responses[args[2]]).encode()
                if args[:3] == ("gh", "attestation", "verify"):
                    self.assertEqual(args[4:], (
                        "--repo", admission.REPO, "--signer-workflow",
                        f"{admission.REPO}/{admission.RELEASE_WORKFLOW}", "--source-ref", ref,
                        "--source-digest", source, "--format", "json",
                    ))
                    name = Path(args[3]).name
                    seen_attestations.append(name)
                    statement = {
                        "subject": [{"name": name, "digest": {"sha256": digests[name]}}],
                        "predicate": {
                            "runDetails": {"metadata": {
                                "invocationId": f"{admission.REPO_URL}/actions/runs/{RUN_ID}/attempts/{ATTEMPT}",
                            }},
                            "buildDefinition": {"externalParameters": {"workflow": {
                                "repository": admission.REPO_URL, "path": admission.RELEASE_WORKFLOW, "ref": ref,
                            }}},
                        },
                    }
                    return json.dumps([{"verificationResult": {"statement": statement}}]).encode()
                if args in (
                    ("git", "rev-parse", "HEAD"), ("git", "merge-base", "--is-ancestor", source, "HEAD"),
                    ("git", "archive", "--format=tar", source),
                ) or args[:4] == (*builder, "verify"):
                    return command(*args, **options)
                self.fail(f"Unexpected admission command: {args}")

            env = {
                "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": admission.REPO,
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                "GITHUB_REF_PROTECTED": "true",
                "GITHUB_WORKFLOW_REF": f"{admission.REPO}/{admission.ACCEPTANCE_WORKFLOW}@refs/heads/main",
                "GITHUB_SHA": source, "GITHUB_WORKFLOW_SHA": source,
                "GITHUB_RUN_ID": str(RUN_ID + 1), "GITHUB_RUN_ATTEMPT": str(ATTEMPT + 1),
            }

            def invoke(output):
                args = [VERIFIER.name, "--build-run-id", str(RUN_ID), "--output", str(output)]
                with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as error:
                    return admission.main(), error.getvalue()

            with patch.object(admission, "command", side_effect=offline_command) as boundary, patch.dict(os.environ, env):
                output = workspace / "accepted"
                self.assertEqual(invoke(output), (0, ""))
                recorded = (output / "receipt.json").read_bytes()
                self.assertEqual(json.loads(recorded), {
                    "schema": "selfhost-bundle-identity/v2", "tag": tag, "version": version,
                    "source_sha": source, "build_run_id": RUN_ID, "build_run_attempt": ATTEMPT,
                    "artifact_id": ARTIFACT_ID, "acceptance_sha": source,
                    "acceptance_run_id": RUN_ID + 1, "acceptance_run_attempt": ATTEMPT + 1,
                    **{f"{kind}_path": str(admission.GUEST_ASSETS / name) for kind, name in names.items()},
                    **{f"{kind}_sha256": digests[name] for kind, name in names.items() if kind != "archive"},
                    "bundle_sha256": digests[names["archive"]],
                })
                self.assertCountEqual(seen_attestations, names.values())
                self.assertEqual(sorted(p.name for p in (output / "assets").iterdir()), sorted(names.values()))

                boundary.reset_mock()
                self.assertEqual(invoke(output), (1, "selfhost release admission refused: FileExistsError\n"))
                boundary.assert_called_once_with("git", "rev-parse", "HEAD")
                self.assertEqual((output / "receipt.json").read_bytes(), recorded)

                artifact["digest"] = f"sha256:{DIGEST}"
                rejected = workspace / "rejected"
                self.assertEqual(invoke(rejected), (1, "selfhost release admission refused: downloaded release artifact changed\n"))
                self.assertEqual(list(rejected.iterdir()), [])
                self.assertCountEqual(seen_attestations, names.values())

    @patch.object(admission, "command")
    def test_acceptance_is_bound_to_the_protected_workflow_checkout(self, command):
        command.return_value = (SOURCE + "\n").encode()
        env = {
            "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": admission.REPO,
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_PROTECTED": "true",
            "GITHUB_WORKFLOW_REF": f"{admission.REPO}/{admission.ACCEPTANCE_WORKFLOW}@refs/heads/main",
            "GITHUB_SHA": SOURCE, "GITHUB_WORKFLOW_SHA": SOURCE,
            "GITHUB_RUN_ID": str(RUN_ID), "GITHUB_RUN_ATTEMPT": str(ATTEMPT),
        }
        expected = {"acceptance_sha": SOURCE, "acceptance_run_id": RUN_ID,
                    "acceptance_run_attempt": ATTEMPT}
        self.assertEqual(admission.acceptance_identity(env), expected)
        for changes in ({"GITHUB_REF_PROTECTED": "false"}, {"GITHUB_WORKFLOW_SHA": "c" * 40},
                        {"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_WORKFLOW_REF": "other"},
                        {"GITHUB_RUN_ATTEMPT": "0"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                admission.acceptance_identity({**env, **changes})
        command.return_value = b"other\n"
        with self.assertRaises(ValueError):
            admission.acceptance_identity(env)


if __name__ == "__main__":
    unittest.main()
