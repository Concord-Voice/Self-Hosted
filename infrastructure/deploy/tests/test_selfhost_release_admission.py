#!/usr/bin/env python3
"""Exercise the trusted v2 release admission without network or runner credentials."""

import importlib.util
from pathlib import Path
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
        for changes in (
            {"event": "workflow_dispatch"}, {"conclusion": "failure"},
            {"head_branch": "main"}, {"head_sha": "a" * 39}, {"run_attempt": True},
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
