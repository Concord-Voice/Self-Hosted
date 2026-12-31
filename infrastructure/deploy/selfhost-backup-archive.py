#!/usr/bin/env python3
"""Sealed backup archives and their expiry (#868). Called by selfhost-backup.sh.

A sealed archive is one header line pair, the header tag, the `openssl enc`
output of the .tar.gz, and a tag over everything before it:

  CONCORD-BACKUP-1
  {"captured_at":...,"expires_at":...,"key_id":...,"wrapped_key":...}
  <HMAC-SHA-384 of the two lines above, hex>
  <AES-256-CTR body>
  <48-byte HMAC-SHA-384 of every byte above>

The random archive key is wrapped with the operator's RSA-4096 public key and is
never an argument, a file or output. Anyone with the public key can make a valid
archive: the seal protects the contents, not the author.
"""

import base64
import contextlib
import fcntl
import getpass
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zlib
from datetime import datetime, timezone
from types import SimpleNamespace

MAGIC = b"CONCORD-BACKUP-1\n"
TAG = hashlib.sha384().digest_size
CHUNK = 1 << 20
DAY = 86400
MAX_AGE = 30 * DAY
MARGIN = 2 * 3600  # delete before the limit, so that an hourly pass is never late
QUARANTINE = 7 * DAY
WARN_COVERAGE = 7 * DAY
CLOCK_SLACK = 300
MAX_ARCHIVES = 24
KEEP = 7
MIN_PASSPHRASE = 12
SALTED = 16  # `openssl enc` writes "Salted__" and 8 bytes of salt before a CTR body
PARTS = ("postgres.dump", "minio.tar", "env")
ENV_COPY_AGE = DAY  # a restore that still runs may need its .env.restore copy
SEALED_NAME = re.compile(r"concord-backup-([0-9]{8}T[0-9]{6}Z)\.tar\.gz\.sealed")
PLAIN_NAME = re.compile(r"concord-backup-([0-9]{8}T[0-9]{6}Z)\.tar\.gz")
STAGING_NAME = re.compile(r"\.staging\.[A-Za-z0-9]{6}|\.concord-backup-[0-9TZ]+\.tar\.gz(\.sealed)?\.partial")
OAEP = ["-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256"]


class Refused(Exception):
    """A message that is safe to print: no key, name or path."""


class Closed(Refused):
    """The reader of an opened backup stopped first."""


def parse_time(text, form="%Y-%m-%dT%H:%M:%SZ"):
    return int(datetime.strptime(text, form).replace(tzinfo=timezone.utc).timestamp())


def format_time(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def subkey(archive_key, label):
    return hmac.new(archive_key, b"concord-backup-1 " + label, hashlib.sha384).digest()


def public_key_id(path):
    """SHA-256 of the DER public key, after a check that it is RSA with 4096 bits or more."""
    text = subprocess.run(["openssl", "pkey", "-pubin", "-in", path, "-noout", "-text"], capture_output=True, text=True)
    size = re.match(r"(?:RSA )?Public-Key: \(([0-9]+) bit\)", text.stdout)
    if text.returncode or not size or "Modulus:" not in text.stdout or int(size[1]) < 4096:
        raise Refused("the backup key must be an RSA public key of at least 4096 bits")
    der = subprocess.run(["openssl", "pkey", "-pubin", "-in", path, "-outform", "DER"], capture_output=True, check=True)
    return hashlib.sha256(der.stdout).hexdigest()


def key_file(key_id):
    """The private file of one key. A new key never has the name of an old one."""
    return f"concord-backup-{key_id[:8]}.pem"


def cipher(decrypt, password, stdin, stdout):
    """Start openssl with the password on its own descriptor."""
    read, write = os.pipe()
    os.write(write, password.hex().encode() + b"\n")
    os.close(write)
    try:
        return subprocess.Popen(
            ["openssl", "enc", *(["-d"] if decrypt else []), "-aes-256-ctr", "-pbkdf2", "-md", "sha384", "-pass", f"fd:{read}"],
            stdin=stdin, stdout=stdout, pass_fds=(read,))
    finally:
        os.close(read)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def wrap(pub, secret):
    wrapped = subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", pub, *OAEP], input=secret, capture_output=True)
    if wrapped.returncode:
        raise Refused("cannot wrap the archive key")
    return base64.b64encode(wrapped.stdout).decode()


def seal(source, out_fd, pub, captured, expires):
    """Seal the bytes of the file object `source` into out_fd. Return the archive key."""
    if not captured < expires <= captured + MAX_AGE:
        raise Refused("the archive limit must be within 30 days of the capture")
    archive_key = secrets.token_hex(32).encode()
    head = MAGIC + json.dumps({
        "captured_at": format_time(captured), "expires_at": format_time(expires),
        "key_id": public_key_id(pub), "wrapped_key": wrap(pub, archive_key),
    }, separators=(",", ":")).encode() + b"\n"
    head += hmac.new(subkey(archive_key, b"header"), head, hashlib.sha384).hexdigest().encode() + b"\n"
    tag = hmac.new(subkey(archive_key, b"archive"), head, hashlib.sha384)
    write_all(out_fd, head)
    process = cipher(False, subkey(archive_key, b"encrypt"), source, subprocess.PIPE)
    with process.stdout as body:
        while chunk := body.read(CHUNK):
            tag.update(chunk)
            write_all(out_fd, chunk)
    if process.wait():
        raise Refused("encryption failed")
    write_all(out_fd, tag.digest())
    os.fsync(out_fd)
    return archive_key


def read_header(f):
    """Return (header, raw bytes, header tag). The content is not authenticated yet."""
    f.seek(0)
    if f.readline(len(MAGIC)) != MAGIC:
        raise Refused("not a sealed backup")
    line, tag = f.readline(4096), f.readline(TAG * 2 + 1)
    try:
        head = json.loads(line)
        if not isinstance(head, dict) or set(head) != {"captured_at", "expires_at", "key_id", "wrapped_key"}:
            raise ValueError
        captured, expires = parse_time(head["captured_at"]), parse_time(head["expires_at"])
        base64.b64decode(head["wrapped_key"], validate=True)
        if not re.fullmatch(r"[0-9a-f]{64}", head["key_id"]) or not re.fullmatch(rb"[0-9a-f]{96}\n", tag):
            raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise Refused("the backup header is damaged") from None
    if not captured < expires <= captured + MAX_AGE:
        raise Refused("the backup header is damaged")
    return head, MAGIC + line, tag[:-1]


def unseal(f, archive_key, now, out_fd=None):
    """Check both tags, then decrypt into out_fd. Nothing is decrypted before the check."""
    head, raw, header_tag = read_header(f)
    if not hmac.compare_digest(hmac.new(subkey(archive_key, b"header"), raw, hashlib.sha384).hexdigest().encode(), header_tag):
        raise Refused("wrong archive key, or an edited header")
    if now >= parse_time(head["expires_at"]):
        raise Refused("this backup is past its limit")
    start = f.tell()
    length = os.fstat(f.fileno()).st_size - TAG - start

    def walk(consume):
        tag = hmac.new(subkey(archive_key, b"archive"), raw + header_tag + b"\n", hashlib.sha384)
        f.seek(start)
        left = length
        while left > 0 and (chunk := f.read(min(CHUNK, left))):
            left -= len(chunk)
            tag.update(chunk)
            consume(chunk)
        if left or not hmac.compare_digest(tag.digest(), f.read(TAG)):
            raise Refused("the backup is damaged or incomplete")

    walk(lambda chunk: None)
    if out_fd is None:
        return head
    process = cipher(True, subkey(archive_key, b"encrypt"), subprocess.PIPE, out_fd)
    try:
        with process.stdin as feed:
            # The second walk refuses a file that changed after the first one.
            walk(feed.write)
    except BrokenPipeError:
        pass  # openssl stopped; its exit status below says so
    except BaseException:
        process.kill()
        process.wait()
        raise
    if process.wait():
        raise Closed("cannot write the opened backup")
    return head


def load(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            value = json.load(f)
    except FileNotFoundError:
        return default
    except ValueError:
        raise Refused("a backup state file is damaged") from None
    if not isinstance(value, type(default)):
        raise Refused("a backup state file is damaged")
    return value


def save(path, value):
    fd, temporary = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(value, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, path)


def binding_cutoff(limits, captured):
    """The earliest limit that the operator set for an archive captured at that time."""
    dates = [captured + limits["max_age_days"] * DAY] if "max_age_days" in limits else []
    dates += [parse_time(rule["gone_by"]) for rule in limits.get("captured_before", [])
              if captured < parse_time(rule["time"])]
    return min(dates, default=captured + MAX_AGE)


def inspect(entry, now, limits):
    """Return (kind, cutoff or None, identity, key_id) for one directory entry."""
    fd = os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    captures, cutoffs, identity, key_id, kind = [], [], None, None, None
    with os.fdopen(fd, "rb") as f:
        if f.read(len(MAGIC)) == MAGIC:
            kind = "sealed"
            try:
                head, raw, tag = read_header(f)
                captures.append(parse_time(head["captured_at"]))
                cutoffs.append(parse_time(head["expires_at"]))
                # The key bytes, not their text: base64 has more than one spelling for them.
                identity = hashlib.sha256(base64.b64decode(head["wrapped_key"])).hexdigest(), hashlib.sha256(raw + tag).hexdigest()
                key_id = head["key_id"]
            except Refused:
                pass  # a damaged header: the name and the file times still limit it
    named = SEALED_NAME.fullmatch(entry.name) or PLAIN_NAME.fullmatch(entry.name)
    if named:
        kind = kind or ("sealed" if entry.name.endswith(".sealed") else "plain")
        try:
            captures.append(parse_time(named[1], "%Y%m%dT%H%M%SZ"))
        except ValueError:
            pass  # not a real date: the other times still limit it

    def until(captured):
        return min([captured + MAX_AGE, binding_cutoff(limits, captured), *cutoffs])
    known = [min(date, now) for date in captures if date <= now + DAY]  # a fast clock is not a damaged date
    if identity:  # the first date is the header's
        identity = (*identity, until(min(captures[0], now)) if captures[0] <= now + DAY else None)
    return kind, until(min(known)) if known else None, identity, key_id


def recorded(seen, identity, now):
    """The limit on record for these key bytes. Only the header that was seen first can set it."""
    key, header, own = identity
    if own is not None and seen.setdefault(key, [header, own])[0] == header:
        seen[key][1] = min(seen[key][1], own)
    if key not in seen:
        return None
    seen[key][1] = min(seen[key][1], now + MAX_AGE)  # a clock that was fast cannot give an archive more time
    return seen[key][1]


def ours(meta):
    """Only this account made the directory and can change it."""
    return meta.st_uid == os.geteuid() and not meta.st_mode & 0o022


def clock_behind(state, now):
    last = load(f"{state}/status.json", {}).get("last_success")
    return bool(last) and parse_time(last) > now + CLOCK_SLACK


def expire(state, limits, key_id, now):
    """One pass over every recorded directory. Return the record; it names nothing."""
    locations, seen = load(f"{state}/locations.json", {}), load(f"{state}/seen.json", {})
    last = load(f"{state}/status.json", {})
    record = dict.fromkeys(("archives", "plaintext", "past_cutoff", "oldest_overdue_seconds", "removed", "max_removal_lag_seconds",
                            "quarantined", "unrecognized", "stale_staging", "missing_locations", "failures"), 0)
    if clock_behind(state, now):
        # A clock that went back would keep every archive for longer.
        return {"schema": 1, "ok": False, "last_success": last["last_success"], "clock": "behind", **record, "failures": 1}
    coverage = 0

    def overdue(cutoff):
        record["past_cutoff"] += 1
        record["oldest_overdue_seconds"] = max(record["oldest_overdue_seconds"], now - cutoff)

    def remove(path, cutoff):
        try:
            os.unlink(path)
            record["removed"] += 1
            record["max_removal_lag_seconds"] = max(record["max_removal_lag_seconds"], now - cutoff)
            return True
        except OSError:
            record["failures"] += 1
            if now >= cutoff:
                overdue(cutoff)
            return False

    for directory, held in list(locations.items()):
        try:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            # Copies that cannot be accounted for are a failure, until the last limit in that directory.
            # It stays listed, because a disk can come back.
            if held > now:
                record["missing_locations"] += 1
                record["failures"] += 1
            continue
        try:
            meta = os.fstat(fd)
            if not ours(meta):
                # Another account made or can change this directory: act on nothing in it.
                record["missing_locations"] += 1
                record["failures"] += 1
                continue
            here = f"/proc/self/fd/{fd}"  # what was checked, whatever the path names by now
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                idle = True
            except BlockingIOError:
                idle = False  # a backup is running and owns the staging
            latest = 0
            with os.scandir(here) as entries:
                listing = list(entries)
            for entry in listing:
                try:
                    if STAGING_NAME.fullmatch(entry.name) and not idle:
                        continue
                    if is_staging(entry):
                        remove_staging(entry)
                        record["stale_staging"] += 1
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        record["unrecognized"] += entry.name != "quarantine"
                        continue
                    try:
                        kind, cutoff, identity, sealed_to = inspect(entry, now, limits)
                    except PermissionError:
                        if SEALED_NAME.fullmatch(entry.name) or PLAIN_NAME.fullmatch(entry.name):
                            raise
                        kind = None
                    if kind is None:
                        record["unrecognized"] += 1
                        continue
                    if identity:
                        cutoff = min(filter(None, (cutoff, recorded(seen, identity, now))), default=None)
                    if cutoff is None:
                        quarantine(here, entry, now)
                        continue
                    if now >= cutoff - MARGIN and remove(entry.path, cutoff):
                        continue
                    latest = max(latest, cutoff)
                    record["archives"] += 1
                    record["plaintext"] += kind == "plain"
                    if sealed_to is not None and sealed_to == key_id:
                        coverage = max(coverage, cutoff)
                except (OSError, RecursionError):
                    record["failures"] += 1
            locations[directory] = max(latest, expire_quarantine(here, now, record, remove))
        except OSError:
            record["failures"] += 1
        finally:
            os.close(fd)

    # Keep a date for as long as a copy could still turn up from elsewhere.
    save(f"{state}/seen.json", {name: entry for name, entry in seen.items() if entry[1] + 2 * MAX_AGE > now})
    save(f"{state}/locations.json", locations)
    ok = not record["failures"]
    result = {"schema": 1, "ok": ok, "last_success": format_time(now) if ok else last.get("last_success"), **record,
              "coverage_ending": coverage < now + min(WARN_COVERAGE, limits.get("max_age_days", 30) * DAY // 2)}
    save(f"{state}/status.json", result)
    return result


def is_staging(entry):
    """Ours by name, and holding nothing but the parts that backup writes."""
    if not STAGING_NAME.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
        return bool(STAGING_NAME.fullmatch(entry.name))
    try:
        return set(os.listdir(entry.path)) <= {*PARTS, "manifest.json"}
    except PermissionError:
        return False


def remove_staging(entry):
    if entry.is_dir(follow_symlinks=False):
        for name in os.listdir(entry.path):
            os.unlink(f"{entry.path}/{name}")
        os.rmdir(entry.path)
    else:
        os.unlink(entry.path)


def quarantine(directory, entry, now):
    """Move an archive without a usable date. The new name keeps the time it was first seen."""
    target = f"{directory}/quarantine"
    with contextlib.suppress(FileExistsError):
        os.mkdir(target, 0o700)
    if not stat.S_ISDIR(os.lstat(target).st_mode):
        raise NotADirectoryError(target)
    os.rename(entry.path, f"{target}/{now}-{secrets.token_hex(8)}")


def expire_quarantine(directory, now, record, remove):
    latest = 0
    if os.path.islink(f"{directory}/quarantine"):
        return 0
    try:
        with os.scandir(f"{directory}/quarantine") as entries:
            listing = list(entries)
    except FileNotFoundError:
        return 0
    for entry in listing:
        first = re.fullmatch(r"([0-9]{1,12})-[0-9a-f]{16}", entry.name)
        if not first:
            record["unrecognized"] += 1
        elif now < int(first[1]) + QUARANTINE or not remove(entry.path, int(first[1]) + QUARANTINE):
            record["quarantined"] += 1
            latest = max(latest, int(first[1]) + QUARANTINE)
    return latest


# ── command line ────────────────────────────────────────────────────────


@contextlib.contextmanager
def state_lock(state):
    """One writer of the state files. A backup already holds the lock of its directory."""
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            raise Refused("run this as the account that owns infrastructure/deploy. If that owner changed, run backup-key confirm again")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def read_limits(keys):
    limits = load(f"{keys}/cutoffs", {})
    try:
        if set(limits) - {"max_age_days", "captured_before"} or type(limits.get("max_age_days", 1)) is not int \
                or limits.get("max_age_days", 1) < 1:
            raise ValueError
        binding_cutoff(limits, 0)
    except (AttributeError, KeyError, TypeError, ValueError):
        raise Refused("the cutoffs file is not valid") from None
    return limits


def read_secret(prompt):
    """A hidden prompt on a terminal, or one line of standard input."""
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return sys.stdin.readline(4096).rstrip("\r\n")


def unwrap_command(wrapped, key_id):
    return (f"  echo '{wrapped}' | openssl base64 -d -A | openssl pkeyutl -decrypt -inkey {key_file(key_id)} \\\n"
            "    -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256\n\n"
            "This needs OpenSSL 3. The openssl that comes with macOS cannot open the key file. There, first run:\n"
            '  brew install openssl@3 && export PATH="$(brew --prefix openssl@3)/bin:$PATH"')


def say(text):
    with contextlib.suppress(OSError):  # a closed or full log must not turn a finished backup into a failure
        print(text, file=sys.stderr, flush=True)


def stage_key():
    """The memory-only staging key, from descriptor 3."""
    with os.fdopen(3, "rb") as f:
        return bytes.fromhex(f.read().decode().strip())


def record_location(state, directory, held):
    with state_lock(state):
        locations = load(f"{state}/locations.json", {})
        locations[directory] = max(held, locations.get(directory, 0))
        save(f"{state}/locations.json", locations)


def archives(directory, limits, now):
    """Yield (entry, kind, cutoff, key_id) for every Concord archive in a directory."""
    with os.scandir(directory) as entries:
        for entry in list(entries):
            if entry.is_file(follow_symlinks=False) and not STAGING_NAME.fullmatch(entry.name):
                try:
                    kind, cutoff, _, key_id = inspect(entry, now, limits)
                except OSError:
                    continue
                if kind:
                    yield entry, kind, cutoff, key_id


def begin(state, keys, directory):
    """Admit a backup. The caller holds the directory lock. Print its capture time."""
    if not os.path.exists(f"{keys}/current.pub"):
        return 4 if os.path.exists(f"{keys}/pending.pub") else 3
    now, limits = int(time.time()), read_limits(keys)
    public_key_id(f"{keys}/current.pub")
    directory = os.path.realpath(directory)
    record_location(state, directory, 0)
    if clock_behind(state, now):
        raise Refused(f"the clock is behind the last expiry pass. Correct it. If it is right now, delete {state}/status.json")
    with os.scandir(directory) as entries:
        for entry in list(entries):
            if is_staging(entry):
                remove_staging(entry)
    if sum(cutoff is None or cutoff > now for _, _, cutoff, _ in archives(directory, limits, now)) >= MAX_ARCHIVES:
        raise Refused("backup archive limit reached")
    print(format_time(now))
    return 0


def piped(produce, consume):
    """Run produce(fd) in a thread and consume(file) here. Report the error that came first."""
    read, write = os.pipe()
    errors = []

    def run():
        try:
            produce(write)
        except Exception as error:  # raised again below
            errors.append(error)
        finally:
            os.close(write)

    thread = threading.Thread(target=run)
    failure = result = None
    with os.fdopen(read, "rb") as stream:
        thread.start()
        try:
            result = consume(stream)
        except Exception as error:
            failure = error
    thread.join()
    if errors and (failure is None or not isinstance(errors[0], (Closed, BrokenPipeError))):
        raise errors[0]
    if failure:
        raise failure
    return result


def copy_hashed(source, write):
    digest = hashlib.sha256()
    while chunk := source.read(CHUNK):
        digest.update(chunk)
        write(chunk)
    return digest.hexdigest()


def check_manifest(raw, parts, release, mode):
    try:
        manifest = json.loads(raw)
        listed = manifest["parts"]
        schema, made_by, made_with = manifest["schema"], manifest["release"], manifest["storage_mode"]
    except (ValueError, KeyError, TypeError):
        raise Refused("manifest missing or unreadable") from None
    if schema != 1:
        raise Refused("unknown backup schema")
    if made_by != release:
        raise Refused("backup release does not match this install")
    if made_with != mode:
        raise Refused("backup storage mode does not match this install")
    if set(parts) != {"postgres.dump", "env"} | ({"minio.tar"} if mode == "bundled" else set()):
        raise Refused("archive contents do not fit the storage mode")
    if listed != parts:
        raise Refused("archive contents do not match the manifest")


def open_parts(f, archive_key, now, release, mode, store):
    """Open a sealed archive, give every part to store(name) and check the manifest. Return its digest."""
    def consume(stream):
        parts, raw = {}, None
        try:
            with tarfile.open(fileobj=stream, mode="r|gz") as tar:
                for member in tar:
                    name = member.name.removeprefix("./")
                    if member.isdir() and name in ("", "."):
                        continue
                    if not member.isreg() or name in parts or name not in (*PARTS, "manifest.json"):
                        raise Refused("archive is not a Concord backup")
                    if name == "manifest.json":
                        if raw is not None or member.size > 1 << 16:
                            raise Refused("archive is not a Concord backup")
                        raw = tar.extractfile(member).read()
                        continue
                    with store(name) as write:
                        parts[name] = copy_hashed(tar.extractfile(member), write)
        except (tarfile.TarError, EOFError, zlib.error):
            raise Refused("archive is not a Concord backup") from None
        while stream.read(CHUNK):
            pass  # the second tag check runs when the last byte has been read
        check_manifest(raw or b"", parts, release, mode)
        return hashlib.sha256(raw).hexdigest()
    return piped(lambda fd: unseal(f, archive_key, now, fd), consume)


@contextlib.contextmanager
def discard(_name):
    yield lambda chunk: None


def publish(directory, name, fill):
    """Write a new 0600 file through fill(fd), then give it its name. Never replace a file."""
    partial, target = f"{directory}/.{name}.partial", f"{directory}/{name}"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(partial)  # a killed run left it; the caller holds the directory lock
    fd = os.open(partial, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "r+b") as f:
            fill(f)
        os.link(partial, target)
    except FileExistsError:
        raise Refused("a file with the name of the new archive already exists") from None
    finally:
        os.unlink(partial)
    sync = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(sync)
    finally:
        os.close(sync)


def limit(limits, captured):
    return min(captured + MAX_AGE, binding_cutoff(limits, captured))


def create(state, keys, directory, stage, captured, release, mode):
    """Seal the staged parts, read the result back, then thin out older archives."""
    key, pub, limits, captured = stage_key(), f"{keys}/current.pub", read_limits(keys), parse_time(captured)
    directory = os.path.realpath(directory)

    def add(tar, name, size, source):
        member = tarfile.TarInfo(name)
        member.size, member.mode, member.mtime = size, 0o600, captured
        tar.addfile(member, source)

    def pack(fd):
        parts = {}
        with open(fd, "wb", closefd=False) as sink, tarfile.open(fileobj=sink, mode="w|gz") as tar:
            for name in PARTS:
                if not os.path.exists(f"{stage}/{name}"):
                    continue
                with open(f"{stage}/{name}", "rb") as part:
                    process = cipher(True, key, part, subprocess.PIPE)
                    digest = hashlib.sha256()
                    with process.stdout as body:
                        def read(size, body=body, digest=digest):
                            chunk = body.read(size)
                            digest.update(chunk)
                            return chunk
                        add(tar, name, os.fstat(part.fileno()).st_size - SALTED, SimpleNamespace(read=read))
                    if process.wait():
                        raise Refused("cannot read the staged backup")
                parts[name] = digest.hexdigest()
            raw = json.dumps({"schema": 1, "release": release, "storage_mode": mode,
                              "created": format_time(captured), "parts": parts}).encode()
            add(tar, "manifest.json", len(raw), io.BytesIO(raw))

    def fill(f):
        archive_key = piped(pack, lambda stream: seal(stream, f.fileno(), pub, captured, limit(limits, captured)))
        say("Reading the archive back...")
        open_parts(f, archive_key, captured, release, mode, discard)

    name = f"concord-backup-{datetime.fromtimestamp(captured, timezone.utc):%Y%m%dT%H%M%SZ}.tar.gz.sealed"
    publish(directory, name, fill)
    record_location(state, directory, limit(limits, captured))
    print(name)
    # The new archive is complete. A problem from here on must not hide that.
    now = int(time.time())
    try:
        if not seal_plain(directory, pub, limits, now):
            say("selfhost-backup: an older unencrypted archive could not be sealed. It stays readable until its limit")
        thin(directory, limits, public_key_id(pub), name, now)
    except (OSError, Refused):
        say("selfhost-backup: the new backup is complete, but the older ones could not be checked")
    return 0


def thin(directory, limits, current, newest, now):
    """Keep the newest archives of the current key. The timer can remove one at any moment."""
    dated, removed = [], 0
    for entry, _, cutoff, key_id in archives(directory, limits, now):
        if cutoff and key_id == current and entry.name != newest:
            with contextlib.suppress(FileNotFoundError):
                dated.append((captured_at(entry.path), entry.path))
    for _, path in sorted(dated, reverse=True)[KEEP - 1:]:
        try:
            os.unlink(path)
            removed += 1
        except FileNotFoundError:
            pass  # the timer removed it first
        except OSError:
            say("selfhost-backup: an older backup could not be deleted. It stays until its limit")
    if removed:
        say(f"Kept the newest {KEEP} backups in this directory and deleted {removed} older.")


def captured_at(path):
    with open(path, "rb") as f:
        return parse_time(read_header(f)[0]["captured_at"])


def seal_plain(directory, pub, limits, now):
    """Replace each unencrypted archive with a sealed one that keeps its capture time."""
    complete = True
    for entry, kind, cutoff, _ in archives(directory, limits, now):
        named = PLAIN_NAME.fullmatch(entry.name)
        if kind != "plain" or not named or cutoff is None or cutoff <= now:
            continue
        if os.path.lexists(f"{directory}/{entry.name}.sealed"):
            continue  # a copy that backup-open wrote: health asks the operator to delete it
        captured = parse_time(named[1], "%Y%m%dT%H%M%SZ")
        try:
            with os.fdopen(os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
                def fill(f, source=source, captured=captured):
                    archive_key = seal(source, f.fileno(), pub, captured, limit(limits, captured))
                    source.seek(0)
                    before = copy_hashed(source, lambda chunk: None)
                    after = piped(lambda fd: unseal(f, archive_key, captured, fd),
                                  lambda stream: copy_hashed(stream, lambda chunk: None))
                    if before != after:
                        raise Refused("the sealed copy differs")
                publish(directory, entry.name + ".sealed", fill)
            os.unlink(entry.path)
        except (OSError, Refused):
            complete = False
    return complete


def admit(state, keys, path, now):
    """Refuse an archive that is past its limit by any date this host knows."""
    if clock_behind(state, now):
        raise Refused(f"the clock is behind the last expiry pass. Correct it. If it is right now, delete {state}/status.json")
    kind, cutoff, identity, _ = inspect(SimpleNamespace(path=path, name=os.path.basename(path)), now, read_limits(keys))
    if kind == "plain":
        raise Refused("this backup is not sealed. Only the release that made it can restore it")
    if kind is None:
        raise Refused("archive is not a Concord backup")
    if identity:
        cutoff = min(filter(None, (cutoff, recorded(load(f"{state}/seen.json", {}), identity, now))), default=None)
    if cutoff is None and identity:
        return  # a clock was wrong. The archive key proves this date, and unseal checks the limit in the header
    if cutoff is None or now >= cutoff:
        raise Refused("this backup is past its limit, or it has no valid date")


def ask_archive_key(f):
    head, _, _ = read_header(f)
    say(f"This backup was captured at {format_time(parse_time(head['captured_at']))}.")
    say("This backup is encrypted. On the machine that holds the private backup key, run:\n")
    say(unwrap_command(head["wrapped_key"], head["key_id"]))
    say("")
    key = read_secret("Archive key: ").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise Refused("that is not an archive key (64 characters, 0-9 and a-f)")
    return key.encode()


def restore_open(state, keys, path, stage, release, mode):
    """Open an archive into a staging directory that is encrypted with the key from descriptor 3."""
    key, path = stage_key(), os.path.realpath(path)
    admit(state, keys, path, int(time.time()))

    @contextlib.contextmanager
    def store(name):
        fd = os.open(f"{stage}/{name}", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            process = cipher(False, key, subprocess.PIPE, out)
            try:
                with process.stdin as feed:
                    yield feed.write
            except BrokenPipeError:
                pass  # openssl stopped; its exit status below says so
            if process.wait():
                raise Refused("cannot write the restore staging")

    with open(path, "rb") as f:
        print(open_parts(f, ask_archive_key(f), int(time.time()), release, mode, store))
    return 0


def export(state, keys, path):
    """Write the original .tar.gz beside a sealed archive, for a return to an older release."""
    path = os.path.realpath(path)
    if not path.endswith(".sealed"):
        raise Refused("backup-open needs a .sealed file")
    now = int(time.time())
    admit(state, keys, path, now)
    with open(path, "rb") as f:
        key = ask_archive_key(f)
        # The older release reads the date from the name, so take it from the header.
        captured = parse_time(read_header(f)[0]["captured_at"])
        name = f"concord-backup-{datetime.fromtimestamp(captured, timezone.utc):%Y%m%dT%H%M%SZ}.tar.gz"

        def fill(out):
            unseal(f, key, now, out.fileno())
            os.fchown(out.fileno(), meta.st_uid, meta.st_gid)
            os.fsync(out.fileno())
        directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
        meta = os.fstat(directory)
        try:
            if not ours(meta):
                raise Refused("another account can change this directory")
            record_location(state, os.path.dirname(path), captured + MAX_AGE)
        except (OSError, Refused):
            say("The timer does not cover this directory. Delete the opened copy yourself")
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)  # an expiry pass would remove the partial file
            publish(os.path.dirname(path), name, fill)
        finally:
            os.close(directory)
    print(name)
    return 0


def run_expiry(state, keys, root):
    pub, now = f"{keys}/current.pub", int(time.time())
    with state_lock(state):
        record = expire(state, read_limits(keys), public_key_id(pub) if os.path.exists(pub) else None, now)
    with os.scandir(root) as entries:
        for entry in list(entries):
            if re.fullmatch(r"\.env\.restore\.tmp-[A-Za-z0-9]{6}", entry.name) and entry.is_file(follow_symlinks=False) \
                    and entry.stat(follow_symlinks=False).st_mtime < now - ENV_COPY_AGE:
                os.unlink(entry.path)
    print(json.dumps(record, separators=(",", ":")))
    return int(bool(warnings(record, now)))


def warnings(record, now):
    found = []
    last = record.get("last_success")
    if not record.get("ok") or not last or not now - 3 * 3600 <= parse_time(last) <= now + CLOCK_SLACK:
        found.append("backup_expiry_failed")
    if record.get("quarantined") or record.get("plaintext") or record.get("missing_locations"):
        found.append("backup_review_needed")
    if record.get("coverage_ending", True):
        found.append("backup_coverage_ending")
    return found


def health(state, keys):
    """Print warning names. Never fail: update and restore run health at their end."""
    if not os.path.exists(f"{keys}/current.pub"):
        print("backup_key_missing")
        return 0
    try:
        found = warnings(load(f"{state}/status.json", {}), int(time.time()))
    except (OSError, Refused, ValueError):
        found = ["backup_expiry_failed"]
    print("\n".join(found))
    return 0


def key_init(keys, export_dir):
    """Create a key pair. The private half goes only to export_dir, encrypted; it is never written in the clear."""
    meta = os.lstat(export_dir)
    if not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o022:
        raise Refused("the export directory must be a real directory that only its owner can write")
    passphrase = read_secret("Passphrase for the private backup key: ")
    if len(passphrase) < MIN_PASSPHRASE:
        raise Refused(f"the passphrase needs at least {MIN_PASSPHRASE} characters")
    if read_secret("Again: ") != passphrase:
        raise Refused("the passphrases differ")

    def with_passphrase(arguments, **options):
        read, write = os.pipe()
        os.write(write, passphrase.encode() + b"\n")
        os.close(write)
        try:
            return subprocess.run([*arguments, f"fd:{read}"], pass_fds=(read,), capture_output=True, **options)
        finally:
            os.close(read)

    say("Creating an RSA-4096 key...")
    private = subprocess.Popen(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    with private.stdout as clear:
        sealed = with_passphrase(["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-scrypt", "-scrypt_N", "16384",
                                  "-scrypt_r", "8", "-scrypt_p", "16", "-passout"], stdin=clear)
    if private.wait() or sealed.returncode:
        raise Refused("cannot create the backup key")
    # Take the public half from the encrypted copy, so that the passphrase is known to open it. Do not read
    # the exported file: the owner of that directory could have replaced it.
    public = with_passphrase(["openssl", "pkey", "-pubout", "-passin"], input=sealed.stdout)
    if public.returncode:
        raise Refused("the exported key does not open with the passphrase")
    mask = os.umask(0o022)  # the owner must read the public half, whatever root's umask is
    os.makedirs(keys, exist_ok=True)
    os.umask(mask)
    fd, temporary = tempfile.mkstemp(dir=keys)
    with os.fdopen(fd, "wb") as f:
        f.write(public.stdout)
        os.fchmod(f.fileno(), 0o644)
    exported = f"{os.path.realpath(export_dir)}/{key_file(public_key_id(temporary))}"
    with os.fdopen(os.open(exported, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
        f.write(sealed.stdout)
        f.flush()
        os.fsync(f.fileno())
    save(f"{keys}/pending.json", {"exported": exported})
    os.replace(temporary, f"{keys}/pending.pub")
    print(os.path.basename(exported))
    return 0


def key_confirm(state, keys, owner):
    """Accept the pending key once the operator proves that they hold it elsewhere."""
    pending = f"{keys}/pending.pub"
    if os.path.exists(pending):
        exported = load(f"{keys}/pending.json", {}).get("exported")
        if not exported or os.path.lexists(exported):
            raise Refused(f"move {os.path.basename(exported or 'the key file')} from the export directory to another machine first, then delete it here")
        code = secrets.token_hex(16)
        say("On the machine that holds the private backup key, run:\n")
        say(unwrap_command(wrap(pending, code.encode()), public_key_id(pending)))
        say("")
        if not hmac.compare_digest(read_secret("Code: ").strip().encode(), code.encode()):
            raise Refused("wrong code; the new key is not in use")
        os.replace(pending, f"{keys}/current.pub")
        os.unlink(f"{keys}/pending.json")
    elif not os.path.exists(f"{keys}/current.pub"):
        return 3
    os.makedirs(state, mode=0o700, exist_ok=True)
    give(state, int(owner))
    return 0


def give(state, owner):
    """Hand the state to the owner. Act on open files, and on the directory last: its old owner can still change names."""
    top = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = os.fstat(top).st_uid
        for name in os.listdir(top):
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=top)
            except OSError:
                continue
            try:
                meta = os.fstat(fd)
                if stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == before:
                    os.fchown(fd, owner, -1)
            finally:
                os.close(fd)
        os.fchown(top, owner, -1)
    finally:
        os.close(top)


COMMANDS = {"begin": begin, "create": create, "open": restore_open, "export": export, "expire": run_expiry, "health": health}


def main(state, keys, command, *arguments):
    try:
        if command == "key-init":
            return key_init(keys, *arguments)
        if command == "key-confirm":
            return key_confirm(state, keys, *arguments)
        return COMMANDS[command](state, keys, *arguments)
    except Refused as error:
        say(f"selfhost-backup: {error}")
    except OSError as error:
        say(f"selfhost-backup: {error.strerror or 'input or output error'}")
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
