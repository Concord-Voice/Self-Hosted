#!/usr/bin/env python3
"""Build or check a PostgreSQL SCRAM-SHA-256 verifier (RFC 5802, RFC 7677).

The password is read from stdin and never taken from argv. The self-host
ensure step sends the verifier, not the password, in ALTER ROLE ... PASSWORD,
so the password never reaches the server or a statement log.

  selfhost-scram-verifier.py [--salt <base64>] [--iterations N]  < password
      prints SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>
  selfhost-scram-verifier.py --check <stored verifier>          < password
      exits 0 when the password matches the stored verifier, 1 otherwise
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import re
import secrets
import sys

DEFAULT_ITERATIONS = 4096
VERIFIER = re.compile(
    r"SCRAM-SHA-256\$([1-9][0-9]{0,8}):([A-Za-z0-9+/]+={0,2})\$([A-Za-z0-9+/]+={0,2}):([A-Za-z0-9+/]+={0,2})"
)


def build(password: bytes, salt: bytes, iterations: int) -> str:
    salted = hashlib.pbkdf2_hmac("sha256", password, salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()

    def b64(raw: bytes) -> str:
        return base64.b64encode(raw).decode("ascii")

    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


def read_password() -> bytes:
    data = sys.stdin.buffer.read()
    if data.endswith(b"\n"):
        data = data[:-1]
    if not data or b"\n" in data or b"\0" in data:
        print("selfhost-scram-verifier: password on stdin is empty or not one line", file=sys.stderr)
        sys.exit(2)
    return data


def main() -> int:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--salt")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    parser.add_argument("--check")
    args = parser.parse_args()

    if args.check is not None:
        if args.salt is not None:
            print("selfhost-scram-verifier: --check takes no --salt", file=sys.stderr)
            return 2
        password = read_password()
        match = VERIFIER.fullmatch(args.check)
        if not match:
            return 1
        try:
            salt = base64.b64decode(match.group(2), validate=True)
        except binascii.Error:
            return 1
        expected = build(password, salt, int(match.group(1)))
        return 0 if hmac.compare_digest(expected.encode(), args.check.encode()) else 1

    if not 4096 <= args.iterations <= 10_000_000:
        print("selfhost-scram-verifier: iterations out of range", file=sys.stderr)
        return 2
    if args.salt is None:
        salt = secrets.token_bytes(16)
    else:
        try:
            salt = base64.b64decode(args.salt, validate=True)
        except binascii.Error:
            print("selfhost-scram-verifier: salt is not base64", file=sys.stderr)
            return 2
        if len(salt) < 8:
            print("selfhost-scram-verifier: salt is too short", file=sys.stderr)
            return 2
    print(build(read_password(), salt, args.iterations))
    return 0


if __name__ == "__main__":
    sys.exit(main())
