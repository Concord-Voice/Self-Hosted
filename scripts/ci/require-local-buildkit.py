#!/usr/bin/env python3
"""Require the digest-pinned local BuildKit container selected by CI."""

import os
import re
import subprocess
import sys
import tempfile


EXPECTED_IMAGE = (
    "ghcr.io/concord-voice/buildkit:v0.35.1-concord.1@"
    "sha256:cb7314c09eb36f3d0ad18e8a264e49f2c0b6a9d9d8b9fc2cbca8f452ee3df664"
)
BUILDER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
VERSION = re.compile(
    r"v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?"
    r"(?:\+[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?\Z"
)


def parse_inspect(raw: bytes, expected_builder: str) -> str:
    """Return the ready local builder's version from bounded Buildx output."""
    if (not raw or len(raw) > 65536
            or any(char not in (9, 10) and not 32 <= char <= 126 for char in raw)):
        raise ValueError("invalid inspect response")
    sections = [{}, {}]
    section = 0
    for line in raw.decode("ascii").splitlines():
        if not line or line[0] in " \t":
            continue
        key, separator, value = line.partition(":")
        if not separator:
            continue
        value = value.strip()
        if key == "Error":
            raise ValueError("builder error")
        if key == "Nodes":
            if section or value:
                raise ValueError("ambiguous nodes")
            section = 1
        elif key in {"Name", "Driver", "Status", "BuildKit version"}:
            if key in sections[section]:
                raise ValueError("duplicate identity")
            sections[section][key] = value
    top, node = sections
    if (section != 1 or top != {"Name": expected_builder, "Driver": "docker-container"}
            or set(node) != {"Name", "Status", "BuildKit version"}
            or not node["Name"] or node["Status"] != "running"):
        raise ValueError("unready selected local builder")
    version = node["BuildKit version"]
    if len(version) > 96 or not VERSION.fullmatch(version):
        raise ValueError("invalid version")
    return version.removeprefix("v")


def run(*args: str) -> bytes:
    with tempfile.TemporaryFile() as capture:
        subprocess.run(args, check=True, stdout=capture, stderr=subprocess.DEVNULL,
                       env={**os.environ, "LC_ALL": "C"}, timeout=20)
        capture.seek(0)
        return capture.read(65537)


def main() -> int:
    builder = os.environ.get("BUILDX_BUILDER", "")
    try:
        if not BUILDER.fullmatch(builder):
            raise ValueError("invalid builder name")
        version = parse_inspect(run("docker", "buildx", "inspect", "--bootstrap", "--builder", builder), builder)
        image_id = run("docker", "image", "inspect", "--format", "{{.Id}}", EXPECTED_IMAGE).strip()
        actual = run("docker", "inspect", "--format", "{{.Config.Image}} {{.Image}}",
                     f"buildx_buildkit_{builder}0").strip()
        if not image_id or actual != EXPECTED_IMAGE.encode("ascii") + b" " + image_id:
            raise ValueError("unexpected BuildKit image")
    except (OSError, ValueError, subprocess.SubprocessError):
        print("error: selected BuildKit must be one ready local digest-pinned docker-container node",
              file=sys.stderr)
        return 1
    print(f"BuildKit selected driver docker-container; status running; version {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
