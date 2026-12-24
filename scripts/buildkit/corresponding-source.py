#!/usr/bin/env python3
"""Collect and verify the source archive for four exact BuildKit image inventories."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile
import urllib.parse
import urllib.request


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RECIPE = ROOT / "infrastructure/docker/buildkit"
ARCHIVE = "buildkit-source.tar.gz"
MANIFEST = "SOURCE-MANIFEST.json"
STAGED = {ARCHIVE, "SHA256SUMS"}
REPORTS = ("buildkit-amd64", "buildkit-arm64", "rootless-amd64", "rootless-arm64")
MAX_ARTIFACT_BYTES = 1_000_000_000
STATIC_INPUTS = {"libgcc-static", "libseccomp-static", "linux-headers", "musl-dev"}


def read_json(path):
    return json.loads(path.read_text())


def digest(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def locked_identifier(value, kind):
    widths = {"git": 40, "sha256": 64, "sha512": 128}
    if not re.fullmatch(rf"{kind}:[a-f0-9]{{{widths[kind]}}}", value):
        raise ValueError(f"Invalid locked {kind} identifier")
    return value.split(":", 1)[1]


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def runtime_inventory(directory, source_lock):
    runtime = read_json(RECIPE / "locks/runtime-apks.json")
    alpine = source_lock["alpine_packages"]
    if set(alpine) != {name for slot in REPORTS for name in runtime[slot]["installed"]}:
        raise ValueError("source lock and runtime APK lock package coverage differ")
    evidence = {}
    for slot in REPORTS:
        path = directory / f"{slot}.json"
        report = read_json(path)
        arch = slot.rsplit("-", 1)[1]
        metadata = report["Metadata"]
        config = metadata["ImageID"]
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", config):
            raise ValueError(f"Missing OCI image config digest for {slot}")
        if metadata["ImageConfig"].get("architecture") != arch:
            raise ValueError(f"Unexpected report architecture for {slot}")
        os_rows = [row for row in report["Results"] if row["Class"] == "os-pkgs"]
        if len(os_rows) != 1 or os_rows[0]["Type"] != "alpine":
            raise ValueError(f"Expected a single Alpine package inventory for {slot}")
        apks = {}
        for pkg in os_rows[0]["Packages"]:
            name, version = pkg["Name"], pkg["Version"]
            candidate = alpine.get(name)
            if name in apks or not candidate or candidate["version"] != version:
                raise ValueError(f"Unexpected APK {name} {version} for {slot}")
            if (pkg["SrcName"], pkg["SrcVersion"]) != (candidate["origin"], version):
                raise ValueError(f"Unexpected APK source origin for {name} in {slot}")
            apks[name] = version
        if apks != runtime[slot]["installed"]:
            raise ValueError(f"Incomplete runtime package coverage for {slot}")
        evidence[slot] = apks
    return evidence


def recipe_inputs():
    paths = [RECIPE / name for name in ("Dockerfile", "prepare.py", "install-apks.sh")]
    paths.extend(sorted((RECIPE / "locks").glob("*.json")))
    paths.extend(sorted((RECIPE / "patches").glob("*.patch")))
    paths.extend(HERE / name for name in (
        "corresponding-source.md", "corresponding-source.json", "corresponding-source.py"
    ))
    return {path.relative_to(ROOT).as_posix(): path for path in paths}


def verify_lock(lock):
    if lock["schema"] != 1:
        raise ValueError("Unsupported corresponding-source lock version")
    source = read_json(RECIPE / "locks/sources.json")
    if lock["release"] != source["release"] or lock["alpine_index"] != source["images"]["runtime"].split("@")[1]:
        raise ValueError("Corresponding-source lock does not describe the runtime recipe")
    for project, details in source["sources"].items():
        source_path = f"upstream/{project}-{locked_identifier(details['commit'], 'git')}.tar.gz"
        if source_path not in lock["artifacts"]:
            raise ValueError(f"Source archive missing for {project}")
    if "binfmt" in source["images"] or "buildkit-qemu-" in (RECIPE / "Dockerfile").read_text():
        raise ValueError("Source lock does not cover bundled QEMU emulators")
    if lock["toolchain_images"] != {
        name: image for name, image in source["images"].items() if name.endswith("_toolchain")
    }:
        raise ValueError("Corresponding-source lock does not describe the compiler images")
    build_packages = lock["build_packages"]
    if set(build_packages) != STATIC_INPUTS:
        raise ValueError("Missing static build-input source coverage")
    for packages in read_json(RECIPE / "locks/build-apks.json").values():
        actual = {apk["name"]: apk["version"] for apk in packages if apk["name"] in STATIC_INPUTS}
        if actual != {name: package["version"] for name, package in build_packages.items()}:
            raise ValueError("Static build inputs do not match the compiled APK lock")
    for package in list(lock["alpine_packages"].values()) + list(build_packages.values()):
        recipe = lock["aports"][package["origin"]]
        locked_identifier(recipe["commit"], "git")
        if recipe["version"] != package["version"] or recipe["archive"] not in lock["artifacts"]:
            raise ValueError("Incomplete Alpine source recipe definition")
        if not all(name in lock["artifacts"] for name in recipe["distfiles"]):
            raise ValueError("Missing Alpine distfile")
    rootlesskit = lock["rootlesskit_modules"]
    if rootlesskit["patch_sha256"] != source["sources"]["rootlesskit"]["patch_sha256"] or not rootlesskit["modules"]:
        raise ValueError("RootlessKit source modules do not match the locked patch")
    for module in rootlesskit["modules"].values():
        if module["archive"] not in lock["artifacts"] or not module["go_sum"].startswith("h1:"):
            raise ValueError("Missing or invalid RootlessKit source module")
    for name, record in lock["artifacts"].items():
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or str(path) != name or len(path.parts) < 2:
            raise ValueError(f"Invalid artifact path {name}")
        parsed = urllib.parse.urlsplit(record["url"])
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError(f"Invalid artifact source for {name}")
        locked_identifier(record["sha256"], "sha256")
        if "sha512" in record:
            locked_identifier(record["sha512"], "sha512")


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise ValueError(f"Refused insecure HTTPS redirect from {req.host}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(name, record, workspace, cache):
    target = workspace / name
    local = cache / name if cache is not None else None
    target.parent.mkdir(parents=True, exist_ok=True)
    if local is not None and local.is_file():
        shutil.copyfile(local, target)
    else:
        # An explicit opener avoids environment proxy credentials and refuses HTTP redirects.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), HTTPSRedirect())
        digested_size = 0
        with opener.open(record["url"], timeout=90) as response, target.open("wb") as stream:
            while block := response.read(1024 * 1024):
                digested_size += len(block)
                if digested_size > MAX_ARTIFACT_BYTES:
                    raise ValueError(f"Source archive too large for {name}")
                stream.write(block)
    if target.stat().st_size > MAX_ARTIFACT_BYTES or digest(target) != locked_identifier(record["sha256"], "sha256"):
        raise ValueError(f"Source SHA-256 or size mismatch for {name}")
    if "sha512" in record and digest(target, "sha512") != locked_identifier(record["sha512"], "sha512"):
        raise ValueError(f"Alpine APKBUILD SHA-512 mismatch for {name}")
    return target


def write_archive(archive, files, manifest):
    with archive.open("wb") as output, gzip.GzipFile(
        filename="", mode="wb", fileobj=output, mtime=0, compresslevel=1
    ) as compressed, tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as bundle:
        entry = tarfile.TarInfo(MANIFEST)
        entry.size = len(manifest)
        bundle.addfile(entry, io.BytesIO(manifest))
        for name, path in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.size = path.stat().st_size
            with path.open("rb") as stream:
                bundle.addfile(entry, stream)


def collect(output, cache, lock, inputs, manifest):
    if output.exists() or output.is_symlink():
        raise ValueError("collection output directory must not already exist")
    with tempfile.TemporaryDirectory(prefix=".buildkit-source-", dir=output.parent) as tmp:
        workspace = Path(tmp)
        sources = lock["artifacts"]
        with ThreadPoolExecutor(max_workers=8) as executor:
            jobs = {
                name: executor.submit(download, name, record, workspace, cache)
                for name, record in sources.items()
            }
            files = {name: job.result() for name, job in jobs.items()}
        files.update(inputs)
        staging = workspace / "stage"
        staging.mkdir()
        archive = staging / ARCHIVE
        write_archive(archive, files, manifest)
        (staging / "SHA256SUMS").write_text(f"{digest(archive)}  {ARCHIVE}\n")
        staging.rename(output)


def verify(output, expected, manifest):
    if {path.name for path in output.iterdir()} != STAGED:
        raise ValueError("Unexpected staged source bundle contents")
    archive = output / ARCHIVE
    if (output / "SHA256SUMS").read_text() != f"{digest(archive)}  {ARCHIVE}\n":
        raise ValueError("Source archive checksum mismatch")
    with tarfile.open(archive, "r|gz") as bundle:
        entry = bundle.next()
        if entry is None or entry.name != MANIFEST or not entry.isfile() or entry.size != len(manifest):
            raise ValueError("Missing exact source manifest")
        if bundle.extractfile(entry).read() != manifest:
            raise ValueError("Source manifest does not match the four image inventories")
        for name, checksum in sorted(expected.items()):
            entry = bundle.next()
            if entry is None or entry.name != name or not entry.isfile() or entry.size > MAX_ARTIFACT_BYTES:
                raise ValueError(f"Missing or malformed source archive entry {name}")
            if hashlib.file_digest(bundle.extractfile(entry), "sha256").hexdigest() != locked_identifier(checksum, "sha256"):
                raise ValueError(f"Incorrect source checksum for {name}")
        if bundle.next() is not None:
            raise ValueError("Unexpected content in source archive")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("collect", "verify"))
    parser.add_argument("--inventory-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path, help="optional local copies keyed by artifact path")
    args = parser.parse_args()
    try:
        lock = read_json(HERE / "corresponding-source.json")
        verify_lock(lock)
        inventories = runtime_inventory(args.inventory_dir, lock)
        inputs = recipe_inputs()
        expected = {name: source["sha256"] for name, source in lock["artifacts"].items()}
        expected.update({name: f"sha256:{digest(path)}" for name, path in inputs.items()})
        manifest = json_bytes({"release": lock["release"], "installed": inventories, "files": expected})
        if args.operation == "collect":
            collect(args.output_dir, args.cache_dir, lock, inputs, manifest)
        verify(args.output_dir, expected, manifest)
    except (KeyError, OSError, TypeError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"BuildKit corresponding-source validation failed: {error}\n")


if __name__ == "__main__":
    main()
