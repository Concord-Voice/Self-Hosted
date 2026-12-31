#!/usr/bin/env python3
"""Provision or validate the restart identity for a root-owned installation."""

from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile

CONFIG = Path("/etc/concord-voice/restore-user")
STATE = Path("/var/lib/concord")
LOCK = STATE / "deploy-transaction.lock"
ASSOCIATIONS = STATE / "voice-restart-associations"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def trusted_directory(directory):
    for path in (directory, *directory.parents):
        meta = path.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022,
                f"{path} must be a root-controlled directory")


def regular(path):
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, f"unsafe file at {path}")
    return meta


def check_tree(root):
    require(root.is_absolute() and root == root.resolve(strict=True), "invalid installation path")
    deploy = root / "infrastructure/deploy"
    trusted_directory(deploy)
    for path in deploy.iterdir():
        meta = path.lstat()
        # CheckTrusted treats regular siblings as potential CLI sources.
        # No deployment script is loaded from a nested directory.
        if stat.S_ISDIR(meta.st_mode):
            trusted_directory(path)
            continue
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022,
                f"{path} must be a root-controlled file")
    for name in ("concord-selfhost", "concord-ctl.sh"):
        require(regular(deploy / name).st_mode & 0o111, f"{name} must be executable")
    return deploy


def check_user(name, deploy):
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        raise ValueError("deployment user does not exist") from None
    require(user.pw_uid != 0 and name == user.pw_name and not name.startswith("-"),
            "select a named non-root account")
    home = Path(user.pw_dir)
    require(home.is_absolute() and home.is_dir() and home.stat().st_uid == user.pw_uid,
            "deployment user needs an accessible home directory")
    prefix = ["runuser", "-u", name, "--", "env", "-i", f"HOME={home}", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
    for probe in (["test", "-x", str(home)], ["test", "-x", str(deploy / "concord-selfhost")],
                  ["test", "-x", str(deploy / "concord-ctl.sh")], ["docker", "info"], ["docker", "compose", "version"]):
        result = subprocess.run(prefix + probe, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=15, check=False)
        require(result.returncode == 0, "deployment user needs access to the CLI, home, Docker and Compose")
    return user


@contextmanager
def lock_file(path, owners):
    # Keep this descriptor open through admission. Never unlink a lock.
    meta = regular(path)
    require(meta.st_uid in owners and stat.S_IMODE(meta.st_mode) == 0o600,
            f"unexpected lock owner or mode at {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        require(os.path.samestat(meta, os.fstat(fd)), "deployment lock changed")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("deployment lock is busy") from None
        yield fd
    finally:
        os.close(fd)


def prepare_state(locks, deploy, user, configure):
    uid, gid = user.pw_uid, user.pw_gid
    fallback = deploy / ".deploy-transaction.lock"
    if os.path.lexists(fallback):
        locks.enter_context(lock_file(fallback, {0}))
    old = deploy / ".voice-restart-associations"
    if os.path.lexists(old):
        trusted_directory(old)
        require(not any(old.iterdir()), "finish pending restart work before adoption")

    if configure and not os.path.lexists(STATE):
        trusted_directory(STATE.parent)
        STATE.mkdir(mode=0o755)
        STATE.chmod(0o755)
    trusted_directory(STATE)
    require(STATE.stat().st_mode & stat.S_IXOTH, "deployment user must be able to traverse the state directory")
    if configure and not os.path.lexists(LOCK):
        os.close(os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    fd = locks.enter_context(lock_file(LOCK, {0, uid} if configure else {uid}))
    if configure and not os.path.lexists(ASSOCIATIONS):
        ASSOCIATIONS.mkdir(mode=0o700)
    meta = ASSOCIATIONS.lstat()
    require(stat.S_ISDIR(meta.st_mode) and stat.S_IMODE(meta.st_mode) == 0o700,
            "invalid restart association directory")
    if configure:
        require((meta.st_uid, meta.st_gid) == (uid, gid) or
                (meta.st_uid == 0 and not any(ASSOCIATIONS.iterdir())),
                "cannot adopt existing restart associations")
        os.fchown(fd, uid, gid)
        os.chown(ASSOCIATIONS, uid, gid, follow_symlinks=False)
    for path in (LOCK, ASSOCIATIONS):
        info = path.lstat()
        require((info.st_uid, info.st_gid) == (uid, gid), f"unexpected owner at {path}")


def main(root, name=None):
    require(os.geteuid() == 0, "run as root")
    deploy = check_tree(root)
    configure = name is not None
    if configure and not os.path.lexists(CONFIG.parent):
        trusted_directory(CONFIG.parent.parent)
        CONFIG.parent.mkdir(mode=0o755)
    require(configure or os.path.lexists(CONFIG), "configure the restore user before restoring")
    trusted_directory(CONFIG.parent)
    existing = None
    if os.path.lexists(CONFIG):
        meta = regular(CONFIG)
        require(meta.st_uid == 0 and stat.S_IMODE(meta.st_mode) == 0o600 and meta.st_size <= 8192,
                "invalid restore-user configuration")
        existing = json.loads(CONFIG.read_text(encoding="utf-8"))
        require(isinstance(existing, dict) and isinstance(existing.get("name"), str), "invalid restore user")
        if not configure:
            name = existing["name"]
    require(name, "invalid restore user")
    user = check_user(name, deploy)
    record = {"project": str(root), "name": name, "uid": user.pw_uid, "gid": user.pw_gid, "home": user.pw_dir}
    require(existing is None or existing == record, "configuration does not match the installation or account")
    with ExitStack() as locks:
        prepare_state(locks, deploy, user, configure)
        if configure and existing is None:
            with tempfile.NamedTemporaryFile(mode="w", dir=CONFIG.parent, delete=False) as tmp:
                json.dump(record, tmp)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, CONFIG)
    print(f"{name}:{user.pw_dir}")


if __name__ == "__main__":
    try:
        require(len(sys.argv) in (2, 3), "expected PROJECT_ROOT and optionally USER")
        main(Path(sys.argv[1]), *sys.argv[2:])
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"selfhost-restore-user: {exc}", file=sys.stderr)
        sys.exit(1)
