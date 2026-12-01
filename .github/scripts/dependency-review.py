#!/usr/bin/env python3
"""Render the Go and npm rows of a GitHub dependency graph comparison."""

import html
import json
from pathlib import PurePosixPath
import sys


MANIFESTS = {
    "gomod": {"go.mod", "go.sum"},
    "npm": {"package.json", "package-lock.json"},
}
MARKDOWN_ENTITIES = str.maketrans({char: f"&#{ord(char)};" for char in "\\|[]`*_!~"})


def cell(value: str) -> str:
    printable = "".join(char if char.isprintable() else " " for char in value)
    return html.escape(printable).translate(MARKDOWN_ENTITIES)


def render(changes: list) -> str:
    if not isinstance(changes, list):
        raise ValueError("expected an array of dependency changes")

    packages = {}
    for change in changes:
        if not isinstance(change, dict):
            raise ValueError("expected each dependency change to be an object")
        ecosystem = change.get("ecosystem")
        if ecosystem not in MANIFESTS:
            continue
        manifest = change.get("manifest")
        if not isinstance(manifest, str):
            raise ValueError("dependency change has no manifest")
        if PurePosixPath(manifest).name not in MANIFESTS[ecosystem]:
            continue

        direction = change.get("change_type")
        name = change.get("name")
        version = change.get("version")
        scope = change.get("scope") or "unknown"
        license_name = change.get("license") or "unknown"
        if direction not in ("added", "removed"):
            raise ValueError("unrecognized dependency change type")
        if not all(isinstance(value, str) and value for value in (name, version, scope, license_name)):
            raise ValueError("dependency change has an invalid name, version, scope, or license")
        sides = packages.setdefault((manifest, name, scope), {"added": set(), "removed": set(), "advisories": set()})
        sides[direction].add(f"{version} ({license_name})")
        if direction == "added":
            for advisory in change.get("vulnerabilities", []):
                if not isinstance(advisory, dict):
                    raise ValueError("expected an advisory object")
                advisory_id = advisory.get("advisory_ghsa_id") or advisory.get("advisory_id")
                severity = advisory.get("severity")
                if not isinstance(advisory_id, str) or not isinstance(severity, str):
                    raise ValueError("advisory has no ID or severity")
                sides["advisories"].add(f"{advisory_id} ({severity})")

    lines = ["## Go and npm dependency review", ""]
    if not packages:
        lines.append("GitHub's dependency graph returned no resolved Go or npm changes.")
        return "\n".join(lines) + "\n"
    lines.extend((
        "| Manifest | Package | Scope | Previous version (license) | New version (license) | New-version advisories |",
        "| --- | --- | --- | --- | --- | --- |",
    ))
    for (manifest, name, scope), sides in sorted(packages.items()):
        fields = [manifest, name, scope]
        fields.extend(", ".join(sorted(sides[key])) or "—" for key in ("removed", "added", "advisories"))
        lines.append("| " + " | ".join(map(cell, fields)) + " |")
    return "\n".join(lines) + "\n"


def main() -> int:
    try:
        report = render(json.load(sys.stdin))
    except (TypeError, ValueError) as error:
        print(f"Dependency review data could not be read: {error}", file=sys.stderr)
        return 1
    print(report, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
