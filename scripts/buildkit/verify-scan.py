#!/usr/bin/env python3
"""Bind native Trivy evidence to the tested OCI image and immutable baseline."""

import argparse
import hashlib
import json
import re
import shutil
import tarfile
from pathlib import Path

LOCK = Path(__file__).with_name("scanner.lock.json")
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYERS = {
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
}
HEX = re.compile(r"[0-9a-f]{64}")
CNI = ("bridge", "firewall", "host-local", "loopback")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def digest_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def checked_blob(layout, descriptor, allowed_types):
    digest = descriptor["digest"]
    algorithm, separator, hex_value = digest.partition(":")
    if (algorithm != "sha256" or not separator or not HEX.fullmatch(hex_value)
            or descriptor["mediaType"] not in allowed_types):
        raise ValueError("invalid OCI descriptor")
    path = layout / "blobs" / "sha256" / hex_value
    if path.stat().st_size != descriptor["size"] or digest_file(path) != hex_value:
        raise ValueError(f"OCI descriptor failed verification: {digest}")
    return path


def unpack_layout(archive, layout):
    layout.mkdir()
    seen = set()
    total = 0
    with tarfile.open(archive, "r:*") as tar:
        for member in tar:
            name = member.name.removeprefix("./").rstrip("/")
            if member.isdir() and name in ("", ".", "blobs", "blobs/sha256"):
                continue
            allowed = name in ("index.json", "oci-layout", "manifest.json", "repositories") or re.fullmatch(
                r"blobs/sha256/[0-9a-f]{64}", name
            )
            if not member.isfile() or not allowed or name in seen:
                raise ValueError(f"unexpected OCI archive member: {member.name!r}")
            total += member.size
            if total > 2 * 1024**3:
                raise ValueError("OCI archive exceeds the BuildKit artifact limit")
            seen.add(name)
            output = layout / name
            output.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as source, output.open("xb") as target:
                shutil.copyfileobj(source, target, length=1024 * 1024)


def read_oci(arch, archive, layout, identity_path):
    archive_sha = digest_file(archive)
    unpack_layout(archive, layout)
    if read_json(layout / "oci-layout") != {"imageLayoutVersion": "1.0.0"}:
        raise ValueError("unsupported OCI layout")
    index = read_json(layout / "index.json")
    if index["schemaVersion"] != 2 or len(index["manifests"]) != 1:
        raise ValueError("expected one native image in the OCI layout")
    image = index["manifests"][0]
    manifest = read_json(checked_blob(layout, image, {OCI_MANIFEST}))
    if manifest["schemaVersion"] != 2 or not manifest["layers"]:
        raise ValueError("invalid OCI image manifest")
    config = read_json(checked_blob(layout, manifest["config"], {OCI_CONFIG}))
    for layer in manifest["layers"]:
        checked_blob(layout, layer, OCI_LAYERS)
    if (config["os"], config["architecture"]) != ("linux", arch):
        raise ValueError("native OCI config architecture mismatch")
    if digest_file(archive) != archive_sha:
        raise ValueError("OCI archive changed during evidence extraction")
    write_json(identity_path, {
        "archive_sha256": archive_sha,
        "manifest": image["digest"],
        "config": manifest["config"]["digest"],
        "platform": f"linux/{arch}",
    })


def scan_identity(report, arch, config):
    metadata = report["Metadata"]
    if (metadata["ImageID"], metadata["ImageConfig"]["architecture"],
            metadata["ImageConfig"]["os"]) != (config, arch, "linux"):
        raise ValueError("Trivy report does not identify the expected OCI config")


def inventory(report):
    components = {}
    findings = set()
    for result in report["Results"]:
        target = result["Type"] if result["Class"] == "os-pkgs" else result["Target"]
        packages = components.setdefault(target, {})
        for package in result.get("Packages", []):
            packages.setdefault(package["Name"], set()).add(package["Version"])
        for finding in result.get("Vulnerabilities", []):
            findings.add((target, finding["VulnerabilityID"], finding["PkgName"]))
    return components, findings


def require_components(actual, variant):
    expected = {
        "alpine": {"brotli-libs": "1.2.1-r0", "libcurl": "8.23.0-r0"},
        "usr/bin/buildctl": {"stdlib": "v1.26.11", "golang.org/x/net": "v0.62.0"},
        "usr/bin/buildkitd": {"stdlib": "v1.26.11", "golang.org/x/net": "v0.62.0",
                              "github.com/moby/go-archive": "v0.3.3"},
        "usr/bin/buildkit-runc": {"stdlib": "v1.27.4", "golang.org/x/net": "v0.62.0"},
        **{f"usr/bin/buildkit-cni-{name}": {"stdlib": "v1.27.4"} for name in CNI},
    }
    if variant == "rootless":
        expected["alpine"]["fuse-overlayfs"] = "1.18-r0"
        expected["usr/bin/rootlesskit"] = {"stdlib": "v1.27.4", "golang.org/x/net": "v0.62.0"}
    for target, packages in expected.items():
        for package, version in packages.items():
            if actual.get(target, {}).get(package) != {version}:
                raise ValueError(f"missing or mismatched component {target} {package} {version}")
    return expected


def compare(arch, variant, directory):
    lock = read_json(LOCK)
    baseline = lock["baseline"][variant][arch]
    source = read_json(directory / "baseline.trivy.json")
    candidate = read_json(directory / "candidate.trivy.json")
    identity = read_json(directory / "image-identity.json")
    scan_identity(source, arch, baseline["config"])
    scan_identity(candidate, arch, identity["config"])
    baseline_reference = "docker.io/moby/buildkit@" + baseline["manifest"]
    if (source["ArtifactName"] != baseline_reference
            or not any(ref.endswith("@" + baseline["manifest"])
                       for ref in source["Metadata"]["RepoDigests"])):
        raise ValueError("Trivy baseline did not resolve to the locked image manifest")
    old_components, old_findings = inventory(source)
    new_components, new_findings = inventory(candidate)
    expected = require_components(new_components, variant)
    if set(expected) - set(old_components):
        raise ValueError("incomplete baseline component coverage")
    tracked = {row for row in new_findings if row[1] in lock["tracked_advisories"]}
    introduced = new_findings - old_findings
    sbom = read_json(directory / "candidate.cdx.json")
    if sbom["bomFormat"] != "CycloneDX" or not sbom["components"]:
        raise ValueError("missing candidate SBOM inventory")
    write_json(directory / "comparison.json", {
        "baseline": baseline,
        "image": identity,
        "platform": f"linux/{arch}",
        "variant": variant,
        "database": lock["trivy"]["database"],
        "database_file_sha256": lock["trivy"]["database_file_sha256"],
        "baseline_findings": len(old_findings),
        "candidate_findings": len(new_findings),
        "remaining": sorted(new_findings),
        "introduced": sorted(introduced),
        "tracked": sorted(tracked),
        "verified_components": expected,
        "sbom_sha256": digest_file(directory / "candidate.cdx.json"),
        "baseline_report_sha256": digest_file(directory / "baseline.trivy.json"),
        "candidate_report_sha256": digest_file(directory / "candidate.trivy.json"),
    })
    if tracked or introduced:
        raise ValueError(f"{len(tracked)} tracked and {len(introduced)} introduced findings remain")
    print(f"{variant} linux/{arch}: {len(old_findings)} → {len(new_findings)} findings;"
          " zero tracked or introduced")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="operation", required=True)
    unpack = commands.add_parser("unpack")
    unpack.add_argument("arch", choices=("amd64", "arm64"))
    for name in ("archive", "layout", "identity_path"):
        unpack.add_argument(name, type=Path)
    validate = commands.add_parser("compare")
    validate.add_argument("arch", choices=("amd64", "arm64"))
    validate.add_argument("variant", choices=("buildkit", "rootless"))
    validate.add_argument("directory", type=Path)
    args = vars(cli.parse_args())
    operation = args.pop("operation")
    try:
        (read_oci if operation == "unpack" else compare)(**args)
    except (KeyError, OSError, ValueError, tarfile.TarError) as error:
        cli.exit(1, f"BuildKit scan validation: {error}\n")


if __name__ == "__main__":
    main()
