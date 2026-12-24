#!/usr/bin/env python3
"""Fail when OSV's own inventory omits a tracked npm lockfile."""
import argparse
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys


def tracked_lockfiles(workspace: Path) -> set[str]:
    result = subprocess.run(
        ["git", "-C", str(workspace), "ls-files", "-z", "--", ":(glob)**/package-lock.json"],
        check=True,
        capture_output=True,
    )
    paths = {path.decode("utf-8") for path in result.stdout.split(b"\0") if path}
    if not paths:
        raise ValueError("repository has no tracked npm package-lock.json files")
    return paths


def discovered_lockfiles(results: Path, source_root: PurePosixPath) -> set[str]:
    try:
        document = json.loads(results.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read OSV inventory {results}: {error}") from error
    entries = document.get("results") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise ValueError("OSV inventory has no results array")

    paths: set[str] = set()
    for entry in entries:
        source = entry.get("source") if isinstance(entry, dict) else None
        value = source.get("path") if isinstance(source, dict) else None
        if not isinstance(value, str):
            continue
        path = PurePosixPath(value)
        try:
            relative = path.relative_to(source_root)
        except ValueError:
            continue
        if relative.name == "package-lock.json" and ".." not in relative.parts:
            paths.add(relative.as_posix())
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--source-root", required=True, type=PurePosixPath)
    args = parser.parse_args()

    try:
        expected = tracked_lockfiles(args.workspace)
        actual = discovered_lockfiles(args.results, args.source_root)
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(f"OSV lockfile inventory invalid: {error}", file=sys.stderr)
        return 1

    missing = sorted(expected - actual)
    if missing:
        print("OSV inventory omitted tracked npm lockfile(s): " + json.dumps(missing), file=sys.stderr)
        return 1
    print(f"OSV inventory covers {len(expected)} tracked npm lockfile(s).")
    print(json.dumps(sorted(expected)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
