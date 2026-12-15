#!/usr/bin/env python3
"""Admit the exact official v2 release artifact before a disposable install."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile


REPO = "Concord-Voice/Self-Hosted"
REPO_URL = f"https://github.com/{REPO}"
RELEASE_WORKFLOW = ".github/workflows/release.yml"
ACCEPTANCE_WORKFLOW = ".github/workflows/selfhost-release-acceptance.yml"
GUEST_ASSETS = Path("/home/qa/release-assets")
# The upgrade lane's previous release travels beside the candidate, never over it.
PREVIOUS_GUEST_ASSETS = Path("/home/qa/previous-assets")
SIZE_LIMIT = 256 * 1024 * 1024
ROOT = Path(__file__).resolve().parents[2]
RELEASE_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-beta\.[1-9][0-9]*)?")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def release_key(tag):
    """Order release tags: a beta sorts below its release."""
    match = re.fullmatch(r"v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
                         r"(?:-beta\.([1-9][0-9]{0,8}))?", tag) if isinstance(tag, str) else None
    require(match is not None, "invalid release tag")
    beta = match[4]
    return (int(match[1]), int(match[2]), int(match[3]), 0 if beta else 1, int(beta or 0))


def guest_assets(previous_of):
    return GUEST_ASSETS if previous_of is None else PREVIOUS_GUEST_ASSETS


def positive(value):
    return type(value) is int and value > 0


def sha(value, length):
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None


def command(*args, stdout=subprocess.PIPE):
    return subprocess.run(
        args, cwd=ROOT, stdout=stdout, stderr=subprocess.PIPE, check=True, timeout=120,
    ).stdout


def github(path):
    return json.loads(command("gh", "api", f"repos/{REPO}/{path}"))


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_identity(run_id, run, workflow):
    tag, source = run.get("head_branch"), run.get("head_sha")
    attempt = run.get("run_attempt")
    require(
        run.get("id") == run_id and positive(attempt)
        and positive(workflow.get("id")) and run.get("workflow_id") == workflow["id"]
        and workflow.get("path") == RELEASE_WORKFLOW and run.get("path") == RELEASE_WORKFLOW
        and run.get("repository", {}).get("full_name") == REPO
        and run.get("head_repository", {}).get("full_name") == REPO
        and run.get("event") == "push" and run.get("status") == "completed"
        and run.get("conclusion") == "success" and sha(source, 40)
        and isinstance(tag, str) and len(tag) <= 33 and RELEASE_TAG.fullmatch(tag),
        "official release run identity refused",
    )
    return tag, source, attempt


def verify_source(tag, source):
    ref = f"refs/tags/{tag}"
    refs = command("git", "ls-remote", f"{REPO_URL}.git", ref, ref + "^{}").decode()
    pairs = [line.split("\t") for line in refs.splitlines()]
    require(all(len(pair) == 2 for pair in pairs), "release tag lookup refused")
    targets = {name: digest for digest, name in pairs}
    require(
        len(targets) == len(pairs) and ref in targets and set(targets) <= {ref, ref + "^{}"}
        and all(sha(value, 40) for value in targets.values())
        and targets.get(ref + "^{}", targets[ref]) == source,
        "release tag and build source disagree",
    )
    command("git", "merge-base", "--is-ancestor", source, "HEAD")


def select_artifact(response, run_id, tag, source):
    artifacts = response["artifacts"]
    require(isinstance(artifacts, list) and response["total_count"] == len(artifacts),
            "release artifact list incomplete")
    candidates = [entry for entry in artifacts if entry.get("name") == f"concord-selfhost-{tag}"]
    require(len(candidates) == 1, "expected one exact release artifact")
    artifact = candidates[0]
    run = artifact.get("workflow_run", {})
    digest = artifact.get("digest")
    size = artifact.get("size_in_bytes")
    require(
        positive(artifact.get("id")) and artifact.get("expired") is False
        and positive(size) and size <= SIZE_LIMIT
        and isinstance(digest, str) and digest.startswith("sha256:") and sha(digest[7:], 64)
        and run.get("id") == run_id and run.get("head_branch") == tag
        and run.get("head_sha") == source,
        "release artifact metadata refused",
    )
    return artifact


def unpack_artifact(archive, assets, expected_names):
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        require(len(members) == len(expected_names)
                and {entry.filename for entry in members} == expected_names,
                "release artifact inventory refused")
        require(sum(entry.file_size for entry in members) <= SIZE_LIMIT,
                "release artifact expands beyond size limit")
        for entry in members:
            mode = entry.external_attr >> 16
            require(not entry.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG),
                    "release artifact contains a nonregular file")
            with bundle.open(entry) as source, (assets / entry.filename).open("xb") as destination:
                shutil.copyfileobj(source, destination)


def verify_statement(results, path, digest, tag, run_id, attempt):
    invocation = f"{REPO_URL}/actions/runs/{run_id}/attempts/{attempt}"
    workflow = {"repository": REPO_URL, "path": RELEASE_WORKFLOW, "ref": f"refs/tags/{tag}"}
    for result in results:
        statement = result["verificationResult"]["statement"]
        predicate = statement["predicate"]
        if (predicate.get("runDetails", {}).get("metadata", {}).get("invocationId") == invocation
                and predicate.get("buildDefinition", {}).get("externalParameters", {}).get("workflow") == workflow
                and any(subject.get("name") == path.name and subject.get("digest", {}).get("sha256") == digest
                        for subject in statement["subject"])):
            return
    raise ValueError("verified attestation did not bind the release asset and build attempt")


def admit(run_id, assets, previous_of=None):
    run = github(f"actions/runs/{run_id}")
    workflow = github("actions/workflows/release.yml")
    tag, source, attempt = build_identity(run_id, run, workflow)
    if previous_of is not None:
        # The upgrade lane starts from an earlier release, before any download.
        require(release_key(tag) < release_key(previous_of),
                "previous release does not sort below the candidate")
    verify_source(tag, source)
    artifacts = github(f"actions/runs/{run_id}/artifacts?per_page=100")
    artifact = select_artifact(artifacts, run_id, tag, source)
    version = tag[1:]
    names = {
        "bundle": f"concord-selfhost-{version}.tar.gz",
        "manifest": "selfhost-manifest.json",
        "sums": "SHA256SUMS",
        "sbom": f"concord-selfhost-{tag}.cdx.json",
    }
    with tempfile.TemporaryDirectory(prefix="selfhost-release-admission-") as temporary:
        temporary = Path(temporary)
        download = temporary / "release.zip"
        with download.open("xb") as stream:
            command("gh", "api", f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip", stdout=stream)
        require(download.stat().st_size == artifact["size_in_bytes"]
                and file_digest(download) == artifact["digest"][7:], "downloaded release artifact changed")
        assets.mkdir(mode=0o700)
        unpack_artifact(download, assets, set(names.values()))
        digests = {}
        for kind, name in names.items():
            path = assets / name
            digests[f"{kind}_sha256"] = file_digest(path)
            results = json.loads(command(
                "gh", "attestation", "verify", str(path), "--repo", REPO,
                "--signer-workflow", f"{REPO}/{RELEASE_WORKFLOW}",
                "--source-ref", f"refs/tags/{tag}", "--source-digest", source,
                "--format", "json",
            ))
            verify_statement(results, path, digests[f"{kind}_sha256"], tag, run_id, attempt)
        tree = temporary / "tree"
        tree.mkdir()
        with (temporary / "tree.tar").open("w+b") as stream:
            command("git", "archive", "--format=tar", source, stdout=stream)
            stream.seek(0)
            with tarfile.open(fileobj=stream) as archive:
                archive.extractall(tree, filter="data")
        manifest = json.loads((assets / names["manifest"]).read_bytes())
        require(manifest.get("tag") == tag and manifest.get("source_sha") == source
                and (tree / "VERSION").read_text().strip() == version, "release version or manifest identity drift")
        command(
            sys.executable, "-I", "scripts/release/selfhost-bundle.py", "verify",
            "--public-tree", str(tree), "--archive", str(assets / names["bundle"]),
            "--manifest", str(assets / names["manifest"]), "--sums", str(assets / names["sums"]),
        )
    return {
        "schema": "selfhost-bundle-identity/v2", "tag": tag, "version": version,
        "source_sha": source, **digests,
        "build_run_id": run_id, "build_run_attempt": attempt, "artifact_id": artifact["id"],
        "archive_path": str(guest_assets(previous_of) / names["bundle"]),
        "manifest_path": str(guest_assets(previous_of) / names["manifest"]),
        "sums_path": str(guest_assets(previous_of) / names["sums"]),
        "sbom_path": str(guest_assets(previous_of) / names["sbom"]),
    }


def acceptance_identity(env):
    source = env.get("GITHUB_SHA")
    run = env.get("GITHUB_RUN_ID", "")
    attempt = env.get("GITHUB_RUN_ATTEMPT", "")
    require(
        env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == REPO
        and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
        and env.get("GITHUB_REF") == "refs/heads/main" and env.get("GITHUB_REF_PROTECTED") == "true"
        and env.get("GITHUB_WORKFLOW_REF") == f"{REPO}/{ACCEPTANCE_WORKFLOW}@refs/heads/main"
        and sha(source, 40) and env.get("GITHUB_WORKFLOW_SHA") == source
        and re.fullmatch(r"[1-9][0-9]{0,19}", run)
        and re.fullmatch(r"[1-9][0-9]{0,9}", attempt),
        "protected acceptance workflow identity refused",
    )
    require(command("git", "rev-parse", "HEAD").decode().strip() == source,
            "acceptance checkout does not match workflow SHA")
    return {"acceptance_sha": source, "acceptance_run_id": int(run), "acceptance_run_attempt": int(attempt)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-run-id", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--previous-of", help="candidate tag; admit this build as the earlier upgrade source")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(re.fullmatch(r"[1-9][0-9]{0,19}", args.build_run_id), "invalid build run ID")
        if args.previous_of is not None:
            require(isinstance(args.previous_of, str) and len(args.previous_of) <= 33
                    and RELEASE_TAG.fullmatch(args.previous_of)
                    and re.fullmatch(r"v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-beta\.[0-9]{1,9})?",
                                     args.previous_of), "invalid candidate tag")
        acceptance = acceptance_identity(os.environ)
        output = args.output.absolute()
        output.mkdir(mode=0o700)
        receipt = admit(int(args.build_run_id), output / "assets", args.previous_of)
        with (output / "receipt.json").open("x") as stream:
            json.dump({**receipt, **acceptance}, stream, sort_keys=True)
            stream.write("\n")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError,
            tarfile.TarError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        # Command output and remote object strings are deliberately omitted.
        message = str(error) if type(error) is ValueError else type(error).__name__
        print(f"selfhost release admission refused: {message}", file=sys.stderr)
        return 1
    print("Verified the exact release archive and recorded its acceptance identity.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
