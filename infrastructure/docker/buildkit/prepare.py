#!/usr/bin/env python3
"""Prepare a verified native BuildKit image build context."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


RECIPE = Path(__file__).resolve().parent
ARCHITECTURES = {"amd64": "x86_64", "arm64": "aarch64"}
PACKAGE_WORD = re.compile(r"[a-zA-Z0-9_.+-]+")
SHA256 = re.compile(r"sha256:([0-9a-f]{64})")
GIT_ID = re.compile(r"git:([0-9a-f]{40})")
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.24"


def read_lock(name):
    return json.loads((RECIPE / "locks" / name).read_text())


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def hex_digest(value, pattern):
    match = pattern.fullmatch(value)
    if match is None:
        raise ValueError(f"Expected public digest matching {pattern.pattern}")
    return match.group(1)


def git(directory, *args):
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "https",
        }
    )
    result = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "credential.helper=",
            "-c",
            "init.templateDir=",
            "-C",
            directory,
            *args,
        ],
        env=environment,
        stdout=subprocess.PIPE,
        text=True,
        check=True,
        timeout=300,
    )
    return result.stdout.strip()


def checkout_source(directory, entry):
    repository = entry["repository"]
    if not re.fullmatch(r"https://github\.com/[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", repository):
        raise ValueError(f"Unexpected source repository {repository}")
    tag = f"refs/tags/{entry['tag']}"
    commit = hex_digest(entry["commit"], GIT_ID)
    tag_object = hex_digest(entry["tag_object"], GIT_ID)
    build_tree = hex_digest(entry["build_tree"], GIT_ID)
    directory.mkdir()
    git(directory, "init", "--quiet")
    git(directory, "fetch", "--quiet", "--no-tags", "--depth=1", repository, f"{tag}:{tag}")
    if git(directory, "rev-parse", tag) != tag_object:
        raise ValueError(f"{repository} {tag} tag object did not match the lock")
    if git(directory, "rev-parse", f"{tag}^{{commit}}") != commit:
        raise ValueError(f"{repository} {tag} commit did not match the lock")
    git(directory, "checkout", "--quiet", "--detach", commit)
    patch_name = entry.get("patch")
    if patch_name:
        if not PACKAGE_WORD.fullmatch(patch_name):
            raise ValueError(f"Invalid patch name {patch_name}")
        patch = RECIPE / "patches" / patch_name
        if sha256(patch) != hex_digest(entry["patch_sha256"], SHA256):
            raise ValueError(f"Patch content did not match the lock for {patch_name}")
        git(directory, "apply", "--index", "--whitespace=error", str(patch))
    if git(directory, "write-tree") != build_tree:
        raise ValueError(f"{repository} {tag} build tree did not match the lock")


def package_filename(entry, architecture):
    name, version = entry["name"], entry["version"]
    if not PACKAGE_WORD.fullmatch(name) or not PACKAGE_WORD.fullmatch(version):
        raise ValueError("Invalid locked APK name or version")
    filename = f"{name}-{version}.apk"
    if entry["architecture"] != architecture or entry["url"] not in {
        f"{ALPINE}/{repository}/{architecture}/{filename}"
        for repository in ("main", "community")
    }:
        raise ValueError(f"Unexpected architecture or origin for {filename}")
    if not SHA256.fullmatch(entry["sha256"]):
        raise ValueError(f"Invalid digest for {filename}")
    return filename


def fetch_package(directory, filename, entry):
    package = directory / filename
    subprocess.run(
        [
            "curl",
            "--disable",
            "--fail",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--max-time",
            "90",
            "--retry",
            "2",
            "--max-filesize",
            "100000000",
            "--output",
            package,
            entry["url"],
        ],
        check=True,
        timeout=290,
    )
    if sha256(package) != hex_digest(entry["sha256"], SHA256):
        raise ValueError(f"Package content did not match the lock for {filename}")


def prepare_apks(context, architecture):
    apk_path = context / "apk"
    apk_path.mkdir()
    (apk_path / "files").mkdir()
    shutil.copyfile(RECIPE / "install-apks.sh", apk_path / "install-apks.sh")
    package_sets = {"build": read_lock("build-apks.json")[architecture]}
    runtime = read_lock("runtime-apks.json")
    for variant in ("buildkit", "rootless"):
        locked = runtime[f"{variant}-{architecture}"]
        package_sets[variant] = locked["apks"]
        (apk_path / f"{variant}.inventory").write_text(
            "".join(f"{name}\t{version}\n" for name, version in sorted(locked["installed"].items()))
        )

    packages = {}
    for variant, entries in package_sets.items():
        lines = {}
        for entry in entries:
            filename = package_filename(entry, ARCHITECTURES[architecture])
            if filename in lines or (filename in packages and packages[filename] != entry):
                raise ValueError(f"Conflicting locked APK {filename}")
            packages[filename] = entry
            lines[filename] = f"{hex_digest(entry['sha256'], SHA256)}  {filename}\n"
        (apk_path / f"{variant}.sha256").write_text(
            "".join(lines[filename] for filename in sorted(lines))
        )
    return packages


def prepare(context, architecture):
    source_lock = read_lock("sources.json")
    recipe = (RECIPE / "Dockerfile").read_text()
    if any(image not in recipe for image in source_lock["images"].values()):
        raise ValueError("Dockerfile image failed source lock check")
    for source in ("buildkit", "runc", "rootlesskit", "cni"):
        if source not in source_lock["sources"]:
            raise ValueError(f"Missing source lock for {source}")
    buildkit = source_lock["sources"]["buildkit"]
    if any(value not in recipe for value in (source_lock["release"], buildkit["commit"])):
        raise ValueError("Dockerfile BuildKit version or revision failed source lock check")
    packages = prepare_apks(context, architecture)
    sources = context / "source"
    sources.mkdir()
    with ThreadPoolExecutor(max_workers=8) as executor:
        work = [
            executor.submit(checkout_source, sources / project, locked)
            for project, locked in source_lock["sources"].items()
        ]
        work.extend(
            executor.submit(fetch_package, context / "apk" / "files", filename, entry)
            for filename, entry in packages.items()
        )
        for job in work:
            job.result()

    (context / "Dockerfile").write_text(recipe)
    (context / ".dockerignore").write_text("source/*/.git/FETCH_HEAD\n")
    shutil.copytree(RECIPE / "locks", context / "locks")
    notice_path = context / "notices"
    notice_path.mkdir()
    for project in source_lock["sources"]:
        shutil.copyfile(sources / project / "LICENSE", notice_path / f"{project}.LICENSE")
        notice = sources / project / "NOTICE"
        if notice.is_file():
            shutil.copyfile(notice, notice_path / f"{project}.NOTICE")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--platform", required=True, choices=[f"linux/{arch}" for arch in ARCHITECTURES]
    )
    parser.add_argument(
        "--output", required=True, type=Path, help="path to a new context directory"
    )
    args = parser.parse_args()
    output = args.output.absolute()
    if os.path.lexists(output):
        parser.error("--output must not already exist")
    try:
        with tempfile.TemporaryDirectory(prefix=".buildkit-context-", dir=output.parent) as tmp:
            staging = Path(tmp)
            prepare(staging, args.platform.split("/")[1])
            output.mkdir(mode=0o700)
            for path in staging.iterdir():
                path.rename(output / path.name)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"BuildKit context preparation failed: {error}\n")


if __name__ == "__main__":
    main()
