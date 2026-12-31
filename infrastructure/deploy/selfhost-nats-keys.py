#!/usr/bin/env python3
"""Generate user NKeys and derive their public keys with OpenSSL (RFC 8410)."""

import base64
import binascii
import os
import subprocess
import sys

# NATS encodes the two-byte seed prefix and the user prefix in base32.
USER = 20 << 3
SEED_PREFIX = bytes(((18 << 3) | (USER >> 5), (USER & 31) << 3))
USER_PREFIX = bytes((USER,))
# PKCS#8 and SubjectPublicKeyInfo headers for Ed25519, OID 1.3.101.112.
PRIVATE_HEADER = bytes.fromhex("302e020100300506032b657004220420")
PUBLIC_HEADER = bytes.fromhex("302a300506032b6570032100")


def encode(payload):
    checksum = binascii.crc_hqx(payload, 0).to_bytes(2, "little")
    return base64.b32encode(payload + checksum).decode("ascii").rstrip("=")


def public(seed):
    if len(seed) != 58:
        raise ValueError
    payload = base64.b32decode(seed + "======")[:-2]
    if not payload.startswith(SEED_PREFIX) or encode(payload) != seed:
        raise ValueError

    # Never place key material in command arguments or temporary files.
    result = subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=PRIVATE_HEADER + payload[len(SEED_PREFIX):],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
    )
    if not result.stdout.startswith(PUBLIC_HEADER) or len(result.stdout) != len(PUBLIC_HEADER) + 32:
        raise ValueError
    return encode(USER_PREFIX + result.stdout[len(PUBLIC_HEADER):])


def main():
    if sys.argv[1:] == ["generate"]:
        print(encode(SEED_PREFIX + os.urandom(32)))
    elif sys.argv[1:] == ["public"]:
        print(public(sys.stdin.read(60).rstrip("\n")))
    else:
        raise ValueError


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError):
        sys.exit("NATS NKey operation failed")
