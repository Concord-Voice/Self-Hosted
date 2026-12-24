#!/usr/bin/env python3
"""Record native OCI proof and assemble indices from this run's tested leaves."""

import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile

ARCHITECTURES = ("amd64", "arm64")
VARIANTS = ("buildkit", "rootless")
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar"
SOURCE = "https://github.com/Concord-Voice/Self-Hosted"
SCAN_FILES = {
    "baseline.trivy.json",
    "candidate.trivy.json",
    "candidate.cdx.json",
    "comparison.json",
    "image-identity.json",
}


def require(ok, problem):
    if not ok:
        raise ValueError(problem)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def hash_file(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    with path.open("x", encoding="utf-8") as out:
        json.dump(value, out, separators=(",", ":"), sort_keys=True)
        out.write("\n")


def scan_hashes(folder, image, archive_sha, architecture, variant):
    files = {path.name: path for path in folder.iterdir()}
    require(SCAN_FILES <= set(files), "native scan outputs are missing")
    require(all(path.is_file() and not path.is_symlink() for path in files.values()),
            "unexpected object in native scan evidence")
    sbom = json.loads(files["candidate.cdx.json"].read_text(encoding="utf-8"))
    require(sbom["bomFormat"] == "CycloneDX" and bool(sbom["components"]), "native SBOM is invalid")
    identity = json.loads(files["image-identity.json"].read_text(encoding="utf-8"))
    require(identity == {
        "archive_sha256": archive_sha.removeprefix("sha256:"),
        "manifest": image["manifest"]["digest"],
        "config": image["config"],
        "platform": "linux/" + architecture,
    }, "native scan did not identify the archived image")
    comparison = json.loads(files["comparison.json"].read_text(encoding="utf-8"))
    require(
        comparison["image"] == identity and comparison["variant"] == variant
        and comparison["tracked"] == [] and comparison["introduced"] == [],
        "native comparison does not clear release gate for the archived image",
    )
    return {name: hash_file(path) for name, path in sorted(files.items())}


def inspect(archive, architecture, revision):
    with tarfile.open(archive, "r:") as layout:
        files = {}
        for member in layout:
            name = member.name.removeprefix("./")
            if member.isdir() and name in ("", ".", "blobs", "blobs/sha256"):
                continue
            require(
                member.isfile()
                and (name in ("index.json", "oci-layout") or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", name))
                and name not in files,
                f"unexpected OCI archive member in {archive.name}",
            )
            files[name] = member

        def metadata(name):
            member = files[name]
            require(0 < member.size <= 1024 * 1024, f"invalid OCI metadata size: {name}")
            with layout.extractfile(member) as stream:
                return json.load(stream)

        referenced = {"index.json", "oci-layout"}

        def verify_blob(descriptor, media):
            value = descriptor["digest"]
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", value), "invalid OCI descriptor digest")
            require(descriptor["mediaType"] in media, "unexpected OCI descriptor media type")
            name = "blobs/sha256/" + value.removeprefix("sha256:")
            member = files[name]
            require(0 < member.size == descriptor["size"], "OCI blob size mismatch")
            with layout.extractfile(member) as stream:
                observed = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
            require(observed == value, "OCI blob digest mismatch")
            referenced.add(name)
            return name

        require(metadata("oci-layout") == {"imageLayoutVersion": "1.0.0"}, "wrong OCI layout version")
        index = metadata("index.json")
        require(index["schemaVersion"] == 2 and index["mediaType"] == INDEX, "wrong OCI index type")
        require(len(index["manifests"]) == 1, "each archive must contain one image manifest")
        manifest_descriptor = index["manifests"][0]
        platform = {"os": "linux", "architecture": architecture}
        recorded_platform = manifest_descriptor.get("platform", platform)
        allowed_variant = ("", "v8") if architecture == "arm64" else ("",)
        require(
            all(recorded_platform.get(key) == value for key, value in platform.items())
            and recorded_platform.get("variant", "") in allowed_variant,
            "OCI manifest platform mismatch",
        )
        manifest = metadata(verify_blob(manifest_descriptor, {MANIFEST}))
        require(manifest["schemaVersion"] == 2 and manifest["mediaType"] == MANIFEST,
                "wrong OCI image manifest type")
        config_descriptor = manifest["config"]
        config = metadata(verify_blob(config_descriptor, {CONFIG}))
        require(
            all(config.get(key) == value for key, value in platform.items())
            and config.get("variant", "") in allowed_variant,
            "OCI config platform mismatch",
        )
        labels = config["config"]["Labels"]
        require(labels["org.opencontainers.image.source"] == SOURCE, "OCI source label mismatch")
        require(labels["org.opencontainers.image.revision"] == revision, "OCI source revision mismatch")

        layers = manifest["layers"]
        require(bool(layers) and len(layers) == len(config["rootfs"]["diff_ids"]), "OCI layer count mismatch")
        for layer in layers:
            verify_blob(layer, {LAYER, LAYER + "+gzip", LAYER + "+zstd"})
        require(referenced == set(files), "OCI archive contains unreferenced files")
        return {
            "manifest": {
                "mediaType": MANIFEST,
                "digest": manifest_descriptor["digest"],
                "size": manifest_descriptor["size"],
                "platform": platform,
            },
            "config": config_descriptor["digest"],
        }


def prepare(artifacts, out, run_id, run_attempt, revision):
    expected = {f"buildkit-native-{run_attempt}-{architecture}" for architecture in ARCHITECTURES}
    require({path.name for path in artifacts.iterdir()} == expected, "expected exactly two native artifacts")
    out.mkdir()
    for variant in VARIANTS:
        manifests = []
        for architecture in ARCHITECTURES:
            folder = artifacts / f"buildkit-native-{run_attempt}-{architecture}"
            candidate = folder / f"{variant}.tar"
            receipt = json.loads((folder / "receipt.json").read_text(encoding="utf-8"))
            require(
                (receipt["run_id"], receipt["run_attempt"], receipt["revision"], receipt["platform"])
                == (run_id, run_attempt, revision, "linux/" + architecture),
                "native validation receipt belongs to a different run or revision",
            )
            observed = inspect(candidate, architecture, revision)
            result = receipt["images"][variant]
            require(observed == result["oci"], "native OCI proof mismatch")
            archive_sha = hash_file(candidate)
            require(archive_sha == result["archive"], "validated OCI archive digest mismatch")
            require(scan_hashes(folder / variant, observed, archive_sha, architecture, variant) == result["scan"],
                    "native scan evidence digest mismatch")
            require(hash_file(folder / "native.log") == receipt["native_log"], "native fixture evidence mismatch")
            require(hash_file(folder / "minio.log") == receipt["minio_log"], "MinIO fixture evidence mismatch")
            manifests.append(observed["manifest"])
        write_json(out / (variant + ".json"), {"schemaVersion": 2, "mediaType": INDEX, "manifests": manifests})


def inventory(artifacts, out, run_attempt):
    out.mkdir()
    for variant in VARIANTS:
        for architecture in ARCHITECTURES:
            folder = artifacts / f"buildkit-native-{run_attempt}-{architecture}"
            evidence = folder / variant / "candidate.trivy.json"
            receipt = json.loads((folder / "receipt.json").read_text(encoding="utf-8"))
            require(hash_file(evidence) == receipt["images"][variant]["scan"][evidence.name],
                    "candidate inventory does not match validation receipt")
            shutil.copyfile(evidence, out / f"{variant}-{architecture}.json")


def main():
    command, *args = sys.argv[1:]
    if command == "inspect":
        archive, architecture, revision = args
        print(json.dumps(inspect(Path(archive), architecture, revision)))
    elif command == "receipt":
        folder, architecture, revision, run_id, run_attempt = args
        folder = Path(folder)
        images = {}
        for variant in VARIANTS:
            candidate = folder / f"{variant}.tar"
            image = inspect(candidate, architecture, revision)
            archive_sha = hash_file(candidate)
            images[variant] = {
                "oci": image,
                "archive": archive_sha,
                "scan": scan_hashes(folder / variant, image, archive_sha, architecture, variant),
            }
        write_json(folder / "receipt.json", {
            "run_id": run_id,
            "run_attempt": run_attempt,
            "revision": revision,
            "platform": "linux/" + architecture,
            "images": images,
            "native_log": hash_file(folder / "native.log"),
            "minio_log": hash_file(folder / "minio.log"),
        })
    elif command == "prepare":
        artifacts, out, run_id, run_attempt, revision = args
        prepare(Path(artifacts), Path(out), run_id, run_attempt, revision)
    elif command == "inventory":
        artifacts, out, run_attempt = args
        inventory(Path(artifacts), Path(out), run_attempt)
    else:
        raise ValueError("unknown OCI validation command")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, TypeError, ValueError, tarfile.TarError) as error:
        sys.exit(f"BuildKit release verification: {error}")
