#!/usr/bin/env python3
"""Sealed backup format and expiry (#868), on synthetic data and an injected clock."""

import fcntl
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("archive", Path(__file__).parents[1] / "selfhost-backup-archive.py")
archive = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(archive)

mock = unittest.mock
DAY = archive.DAY
T0 = archive.parse_time("2026-01-01T00:00:00Z")
CONTENT = b"synthetic-content-marker " * 5000


def rsa(directory, name, bits=4096):
    private, public = f"{directory}/{name}.pem", f"{directory}/{name}.pub"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", private],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True)
    return private, public


class ArchiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.keys.cleanup)
        cls.private, cls.public = rsa(cls.keys.name, "current")
        cls.key_id = archive.public_key_id(cls.public)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.backups, self.state = self.root / "backups", self.root / "state"
        self.backups.mkdir(0o700)
        self.state.mkdir(0o700)
        self.locations({str(self.backups): 0})
        self.limits = {}

    def locations(self, value):
        (self.state / "locations.json").write_text(json.dumps(value))

    def seal(self, captured=T0, expires=None, name=None, body=CONTENT):
        name = name or f"concord-backup-{archive.datetime.fromtimestamp(captured, archive.timezone.utc):%Y%m%dT%H%M%SZ}.tar.gz.sealed"
        source = self.root / "source"
        source.write_bytes(body)
        path = self.backups / name
        with open(source, "rb") as f, open(path, "wb") as out:
            self.key = archive.seal(f, out.fileno(), self.public, captured, expires or captured + archive.MAX_AGE)
        return path

    def unseal(self, path, key=None, now=T0):
        out = self.root / "opened"
        with open(path, "rb") as f, open(out, "wb") as sink:
            archive.unseal(f, key or self.key, now, sink.fileno())
        return out.read_bytes()

    def expire(self, now, key_id=None):
        return archive.expire(str(self.state), self.limits, key_id or self.key_id, now)

    # ── format ──────────────────────────────────────────────────────────

    def test_round_trip_and_no_plaintext(self):
        for body in (b"", b"x", CONTENT, os.urandom(archive.CHUNK * 2 + 7)):
            with self.subTest(size=len(body)):
                path = self.seal(body=body)
                self.assertEqual(self.unseal(path), body)
                if len(body) > 1:
                    self.assertNotIn(body[:20], path.read_bytes())
                self.assertNotIn(self.key, path.read_bytes())

    def test_the_documented_command_unwraps_the_key_away_from_the_server(self):
        with open(self.seal(), "rb") as f:
            wrapped = archive.read_header(f)[0]["wrapped_key"]
        plain = subprocess.run(["openssl", "base64", "-d", "-A"], input=wrapped.encode(), check=True, capture_output=True)
        opened = subprocess.run(["openssl", "pkeyutl", "-decrypt", "-inkey", self.private, "-pkeyopt", "rsa_padding_mode:oaep",
                                 "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256"],
                                input=plain.stdout, check=True, capture_output=True)
        self.assertEqual(opened.stdout, self.key)

    def test_a_changed_archive_opens_nothing(self):
        path = self.seal(body=os.urandom(3 * archive.CHUNK))
        good = path.read_bytes()
        body = good.index(b"\n", good.index(b"\n", len(archive.MAGIC)) + 1) + 1
        half = body + archive.CHUNK
        cases = {
            "cut": good[:-1], "cut to the header": good[:body], "extended": good + b"\0",
            "flipped body": good[:half] + bytes([good[half] ^ 1]) + good[half + 1:],
            "reordered": good[:body] + good[half:half + archive.CHUNK] + good[body:half] + good[half + archive.CHUNK:],
            "later limit": good.replace(b'"expires_at":"2026-01-31', b'"expires_at":"2026-01-30'),
            "flipped tag": good[:-1] + bytes([good[-1] ^ 1]),
        }
        for name, data in cases.items():
            with self.subTest(name):
                self.assertNotEqual(data, good)
                path.write_bytes(data)
                with self.assertRaises(archive.Refused):
                    self.unseal(path)
                self.assertEqual((self.root / "opened").read_bytes(), b"")

    def test_an_archive_that_changes_between_the_two_reads_is_refused(self):
        path = self.seal(body=os.urandom(3 * archive.CHUNK))
        real = archive.cipher

        def swap(*args):
            with open(path, "r+b") as f:
                f.seek(-100, os.SEEK_END)
                f.write(b"\0" * 10)
            return real(*args)
        with mock.patch.object(archive, "cipher", swap), self.assertRaises(archive.Refused):
            self.unseal(path)

    def test_wrong_key_and_past_limit_are_refused(self):
        path = self.seal()
        with self.assertRaisesRegex(archive.Refused, "wrong archive key"):
            self.unseal(path, key=b"0" * 64)
        self.unseal(path, now=T0 + 30 * DAY - 1)
        with self.assertRaisesRegex(archive.Refused, "past its limit"):
            self.unseal(path, now=T0 + 30 * DAY)

    def test_a_failed_write_is_reported(self):
        path = self.seal()
        with open("/dev/full", "wb") as full, open(path, "rb") as f, self.assertRaises(archive.Refused):
            archive.unseal(f, self.key, T0, full.fileno())
        with open("/dev/full", "wb", 0) as full, open(path, "rb") as f, self.assertRaises(OSError):
            archive.seal(f, full.fileno(), self.public, T0, T0 + DAY)

    def test_weak_or_wrong_keys_and_long_limits_are_refused(self):
        _, small = rsa(self.root, "small", 3072)
        curve = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
                               check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-pubout", "-out", f"{self.root}/ec.pub"], input=curve.stdout, check=True)
        for public in (small, f"{self.root}/ec.pub", self.private, "/dev/null"):
            with self.subTest(public), self.assertRaises(archive.Refused):
                archive.public_key_id(public)
        with self.assertRaises(archive.Refused):
            self.seal(expires=T0 + 30 * DAY + 1)

    # ── expiry ──────────────────────────────────────────────────────────

    def test_a_lone_archive_goes_by_day_30_under_any_name(self):
        def renamed(path):
            path.rename(self.backups / "keep-me.bin")

        def relabelled(path):
            path.rename(self.backups / "concord-backup-20260125T000000Z.tar.gz.sealed")

        def copied(path):
            shutil.copy(path, self.backups / "copy.tar.gz.sealed")

        def touched(path):
            os.utime(path, (T0 + 29 * DAY,) * 2)
        for change in (lambda path: None, renamed, relabelled, copied, touched):
            with self.subTest(change.__name__):
                change(self.seal())
                count = len(list(self.backups.iterdir()))
                day29 = self.expire(T0 + 29 * DAY)
                self.assertEqual((day29["archives"], day29["removed"], day29["ok"]), (count, 0, True))
                day30 = self.expire(T0 + 30 * DAY)
                self.assertEqual((day30["archives"], day30["removed"], day30["ok"]), (0, count, True))
                self.assertEqual(list(self.backups.iterdir()), [])
                (self.state / "status.json").unlink()
                (self.state / "seen.json").unlink()

    def test_an_hourly_pass_is_never_late(self):
        self.seal()
        self.assertEqual(self.expire(T0 + 30 * DAY - 2 * 3600 - 1)["removed"], 0)
        record = self.expire(T0 + 30 * DAY - 3600)
        self.assertEqual((record["removed"], record["max_removal_lag_seconds"]), (1, 0))

    def test_the_earliest_limit_holds(self):
        self.seal(expires=T0 + 5 * DAY)
        self.assertEqual(self.expire(T0 + 4 * DAY)["removed"], 0)
        self.assertEqual(self.expire(T0 + 5 * DAY)["removed"], 1)
        (self.state / "status.json").unlink()
        for limits in ({"max_age_days": 10}, {"captured_before": [{"time": "2026-01-02T00:00:00Z", "gone_by": "2026-01-11T00:00:00Z"}]}):
            with self.subTest(limits):
                self.limits = limits
                self.seal()
                self.assertEqual(self.expire(T0 + 9 * DAY)["removed"], 0)
                self.assertEqual(self.expire(T0 + 10 * DAY)["removed"], 1)
                (self.state / "status.json").unlink()

    def test_an_edited_date_does_not_move_a_limit_that_was_seen(self):
        path = self.seal()
        self.expire(T0 + DAY)
        moved = path.read_bytes().replace(b"2026-01-01T", b"2026-01-20T").replace(b"2026-01-31T", b"2026-02-19T")
        path.unlink()
        (self.backups / "other").write_bytes(moved)
        self.assertEqual(self.expire(T0 + 30 * DAY)["removed"], 1)

    def test_the_name_limits_an_edited_date_that_was_never_seen(self):
        path = self.seal()
        path.write_bytes(path.read_bytes().replace(b"2026-01-01T", b"2026-01-20T").replace(b"2026-01-31T", b"2026-02-19T"))
        self.assertEqual(self.expire(T0 + 30 * DAY)["removed"], 1)

    def test_an_archive_without_a_usable_date_is_quarantined_for_a_week(self):
        damaged = self.seal().read_bytes().replace(b'"captured_at"', b'"captured_xx"')
        shutil.rmtree(self.backups)
        self.backups.mkdir(0o700)
        (self.backups / "unknown").write_bytes(damaged)
        future = self.seal(captured=T0 + 90 * DAY)
        now = T0 + DAY
        self.assertEqual(self.expire(now)["quarantined"], 2)
        self.assertFalse(future.exists())
        for day in range(1, 7):  # a repeated pass does not reset the week
            self.assertEqual(self.expire(now + day * DAY)["quarantined"], 2)
        record = self.expire(now + 7 * DAY)
        self.assertEqual((record["quarantined"], record["removed"]), (0, 2))

    def test_a_damaged_header_falls_back_to_the_name(self):
        path = self.seal()
        path.write_bytes(path.read_bytes().replace(b'"captured_at"', b'"captured_xx"'))
        self.assertEqual(self.expire(T0 + 29 * DAY)["archives"], 1)
        self.assertEqual(self.expire(T0 + 30 * DAY)["removed"], 1)

    def test_plain_archives_expire_too_and_other_files_stay(self):
        (self.backups / "concord-backup-20260101T000000Z.tar.gz").write_bytes(b"old")
        (self.backups / "nats-data.tar").write_bytes(b"theirs")
        (self.backups / "concord-backup-20260101T000000Z.tar.gz.sealed").symlink_to("nats-data.tar")
        os.mkfifo(self.backups / "pipe")
        record = self.expire(T0 + 29 * DAY)
        self.assertEqual((record["plaintext"], record["unrecognized"]), (1, 3))
        self.assertEqual(self.expire(T0 + 30 * DAY)["removed"], 1)
        self.assertEqual(len(list(self.backups.iterdir())), 3)

    def test_a_failed_removal_is_counted_and_retried_without_a_new_limit(self):
        path = self.seal()
        self.expire(T0 + 29 * DAY)
        with mock.patch.object(archive.os, "unlink", side_effect=PermissionError):
            for hours in (0, 5):
                record = self.expire(T0 + 30 * DAY + hours * 3600)
        self.assertEqual((record["ok"], record["failures"], record["past_cutoff"], record["oldest_overdue_seconds"]),
                         (False, 1, 1, 5 * 3600))
        self.assertEqual(record["last_success"], archive.format_time(T0 + 29 * DAY))
        self.assertTrue(path.exists())
        record = self.expire(T0 + 30 * DAY + 6 * 3600)
        self.assertEqual((record["ok"], record["removed"], record["max_removal_lag_seconds"]), (True, 1, 6 * 3600))

    def test_stale_staging_goes_unless_a_backup_runs(self):
        (self.backups / ".staging.abc123").mkdir()
        (self.backups / ".staging.abc123" / "env").write_bytes(CONTENT)
        (self.backups / ".concord-backup-20260101T000000Z.tar.gz.partial").write_bytes(CONTENT)
        fd = os.open(self.backups, os.O_RDONLY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.assertEqual(self.expire(T0)["stale_staging"], 0)
        self.assertEqual(len(list(self.backups.iterdir())), 2)
        os.close(fd)
        self.assertEqual(self.expire(T0)["stale_staging"], 2)
        self.assertEqual(list(self.backups.iterdir()), [])

    def test_missing_directory_and_a_clock_that_went_back(self):
        self.seal()
        self.assertTrue(self.expire(T0 + 2 * DAY)["ok"])
        behind = self.expire(T0 + DAY)
        self.assertEqual((behind["ok"], behind.get("clock")), (False, "behind"))
        shutil.rmtree(self.backups)
        gone = self.expire(T0 + 3 * DAY)
        self.assertEqual((gone["ok"], gone["missing_locations"]), (False, 1))
        self.locations({str(self.root / "never-used"): 0})
        self.assertTrue(self.expire(T0 + 3 * DAY)["ok"])

    def test_a_deleted_directory_stops_failing_once_nothing_in_it_may_exist(self):
        self.seal()
        self.expire(T0 + DAY)
        shutil.rmtree(self.backups)
        self.assertFalse(self.expire(T0 + 2 * DAY)["ok"])
        self.backups.mkdir(0o700)
        self.assertTrue(self.expire(T0 + 2 * DAY)["ok"])
        self.backups.rmdir()
        gone = self.expire(T0 + 2 * DAY)
        self.assertEqual((gone["ok"], gone["missing_locations"]), (True, 0))
        self.backups.mkdir(0o700)
        self.seal()
        self.expire(T0 + 3 * DAY)
        shutil.rmtree(self.backups)
        self.assertFalse(self.expire(T0 + 29 * DAY)["ok"])
        self.assertTrue(self.expire(T0 + 31 * DAY)["ok"])

    def test_a_clock_that_was_a_year_fast_gives_no_archive_more_than_30_days(self):
        self.seal(captured=T0 + 365 * DAY)
        self.expire(T0 + 365 * DAY)
        (self.state / "status.json").unlink()
        self.expire(T0 + DAY)
        self.assertEqual(self.expire(T0 + 31 * DAY)["archives"], 0)

    def test_a_short_limit_does_not_warn_about_every_new_backup(self):
        self.limits = {"max_age_days": 6}
        self.seal()
        self.assertFalse(self.expire(T0)["coverage_ending"])
        self.assertTrue(self.expire(T0 + 4 * DAY)["coverage_ending"])

    def test_coverage_warning_counts_only_the_current_key(self):
        self.seal()
        self.assertFalse(self.expire(T0 + 22 * DAY)["coverage_ending"])
        self.assertTrue(self.expire(T0 + 22 * DAY, key_id="0" * 64)["coverage_ending"])
        self.assertTrue(self.expire(T0 + 24 * DAY)["coverage_ending"])

    def test_the_record_and_state_name_nothing(self):
        path = self.seal()
        record = json.dumps(self.expire(T0 + DAY))
        for private in (path.name, str(self.root), self.key_id, self.key.decode()):
            self.assertNotIn(private, record)
        self.assertEqual((self.state / "status.json").stat().st_mode & 0o777, 0o600)

    def test_damaged_state_stops_the_pass(self):
        self.seal()
        (self.state / "seen.json").write_text("{")
        with self.assertRaises(archive.Refused):
            self.expire(T0 + 30 * DAY)

    def test_a_directory_that_another_account_controls_is_left_alone(self):
        self.seal()
        with mock.patch.object(archive.os, "geteuid", return_value=os.geteuid() + 1):
            record = self.expire(T0 + 30 * DAY)
        self.assertEqual((record["ok"], record["removed"], record["missing_locations"]), (False, 0, 1))
        self.backups.chmod(0o770)
        self.assertEqual(self.expire(T0 + 30 * DAY)["removed"], 0)

    def test_a_linked_quarantine_moves_and_deletes_nothing(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "1-old").write_bytes(b"theirs")
        (self.backups / "quarantine").symlink_to(elsewhere)
        path = self.seal(captured=T0 + 90 * DAY)
        self.assertFalse(self.expire(T0 + 30 * DAY)["ok"])
        self.assertTrue(path.exists())
        self.assertEqual(os.listdir(elsewhere), ["1-old"])

    def test_a_copy_under_an_old_name_does_not_shorten_the_others(self):
        path = self.seal(captured=T0 + 20 * DAY)
        shutil.copy(path, self.backups / "concord-backup-20260101T000000Z.tar.gz.sealed")
        self.assertEqual(self.expire(T0 + 30 * DAY)["removed"], 1)
        self.assertEqual((path.exists(), self.expire(T0 + 31 * DAY)["archives"]), (True, 1))

    def test_another_spelling_of_the_key_keeps_the_recorded_limit(self):
        path = self.seal()
        self.expire(T0 + DAY)
        data = path.read_bytes().replace(b"2026-01-01T", b"2026-01-20T").replace(b"2026-01-31T", b"2026-02-19T")
        at = data.index(b'="', data.index(b'"wrapped_key"'))  # the last digit before the padding has two unused bits
        path.unlink()
        (self.backups / "other").write_bytes(data[:at - 1] + bytes([data[at - 1] + 1]) + data[at:])
        self.assertEqual(self.expire(T0 + 30 * DAY)["removed"], 1)

    def test_a_deep_header_or_a_foreign_staging_directory_does_not_stop_the_pass(self):
        self.seal()
        (self.backups / "deep").write_bytes(archive.MAGIC + b"[" * 8000 + b"\n" + b"0" * 96 + b"\n")
        (self.backups / ".staging.config").mkdir()
        (self.backups / ".staging.config" / "notes").write_bytes(b"theirs")
        self.assertEqual(self.expire(T0 + 30 * DAY)["removed"], 1)
        self.assertTrue((self.backups / ".staging.config" / "notes").exists())

    def test_a_clock_that_was_fast_shows_in_health_and_costs_no_archive(self):
        now = int(time.time())
        self.seal(captured=now + 600)
        self.assertEqual(self.expire(now)["archives"], 1)
        self.assertIn("backup_expiry_failed", archive.warnings({"ok": True, "last_success": archive.format_time(now + 3 * DAY)}, now))

    # ── backup, with the staging that selfhost-backup.sh writes ─────────

    def call(self, *arguments, line=""):
        """Run a command in-process. Return (exit code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch.object(archive.sys, "stdin", io.StringIO(line)):
            code = archive.main(str(self.state), str(self.keydir()), *map(str, arguments))
        return code, out.getvalue().strip(), err.getvalue()

    def keydir(self):
        path = self.root / "keys"
        if not path.exists():
            path.mkdir()
            shutil.copy(self.public, path / "current.pub")
        return path

    def backup(self, captured, release="r1"):
        stage, key = self.root / "stage", archive.secrets.token_hex(32)
        shutil.rmtree(stage, ignore_errors=True)
        stage.mkdir()
        for name, data in (("postgres.dump", CONTENT), ("env", b"JWT_SECRET=x\n")):
            subprocess.run(["openssl", "enc", "-aes-256-ctr", "-pbkdf2", "-md", "sha384", "-pass", f"pass:{key}", "-out", stage / name],
                           input=data, check=True)
        with mock.patch.object(archive, "stage_key", lambda: bytes.fromhex(key)):
            return self.call("create", self.backups, stage, archive.format_time(captured), release, "byo-s3")

    def unwrap(self, path):
        with open(path, "rb") as f:
            wrapped = archive.base64.b64decode(archive.read_header(f)[0]["wrapped_key"])
        return subprocess.run(["openssl", "pkeyutl", "-decrypt", "-inkey", self.private, *archive.OAEP],
                              input=wrapped, capture_output=True, check=True).stdout.decode()

    def restore(self, path, release="r1", key=None):
        out = self.root / f"restore-{archive.secrets.token_hex(4)}"
        out.mkdir()
        with mock.patch.object(archive, "stage_key", lambda: b"k" * 32):
            return (*self.call("open", path, out, release, "byo-s3", line=(key or self.unwrap(path)) + "\n"), out)

    def names(self):
        return sorted(path.name for path in self.backups.iterdir())

    def test_backup_keeps_seven_and_seals_an_old_archive_with_its_date(self):
        now = int(time.time())
        old = archive.datetime.fromtimestamp(now - 20 * DAY, archive.timezone.utc).strftime("concord-backup-%Y%m%dT%H%M%SZ.tar.gz")
        (self.backups / old).write_bytes(b"an old unencrypted archive")
        self.assertEqual(self.backup(now - 9 * DAY)[0], 0)
        self.assertIn(old + ".sealed", self.names())
        self.assertNotIn(old, self.names())
        with open(self.backups / (old + ".sealed"), "rb") as f:
            self.assertEqual(archive.read_header(f)[0]["captured_at"], archive.format_time(now - 20 * DAY))
        self.assertEqual(self.unseal(self.backups / (old + ".sealed"), self.unwrap(self.backups / (old + ".sealed")).encode(), now),
                         b"an old unencrypted archive")
        for day in range(8, 1, -1):
            self.assertEqual(self.backup(now - day * DAY)[0], 0)
        self.assertEqual(len(self.names()), 7)
        self.assertNotIn(old + ".sealed", self.names())

    def test_the_new_backup_is_never_the_one_that_is_thinned(self):
        now = int(time.time())
        for number in range(7):
            self.seal(captured=now, name=f"zz-{number}")
        code, name, err = self.backup(now)
        self.assertEqual((code, len(self.names())), (0, 7))
        self.assertIn(name, self.names())
        self.assertIn("deleted 1 older", err)

    def test_an_opened_copy_outside_the_usual_directory_is_covered(self):
        self.locations({})
        path = self.seal(captured=int(time.time()) - DAY)
        self.assertEqual(self.call("export", path, line=self.key.decode() + "\n")[0], 0)
        self.assertIn(str(self.backups), json.loads((self.state / "locations.json").read_text()))

    def test_an_opened_copy_where_the_timer_cannot_act_is_named_and_not_recorded(self):
        self.locations({})
        path = self.seal(captured=int(time.time()) - DAY)
        self.backups.chmod(0o775)
        code, _, err = self.call("export", path, line=self.key.decode() + "\n")
        self.assertEqual(code, 0)
        self.assertIn("does not cover this directory", err)
        self.assertEqual(json.loads((self.state / "locations.json").read_text()), {})

    def test_the_next_backup_does_not_seal_an_opened_copy_again(self):
        now = int(time.time())
        name = self.backup(now - DAY)[1]
        path = self.backups / name
        self.assertEqual(self.call("export", path, line=self.unwrap(path) + "\n")[0], 0)
        self.assertEqual(self.backup(now)[0], 0)
        self.assertEqual(len(self.names()), 3)
        self.assertIn(name.removesuffix(".sealed"), self.names())

    def test_trouble_with_an_older_archive_does_not_fail_a_finished_backup(self):
        now, unlink = int(time.time()), os.unlink
        for number in range(8):
            self.seal(captured=now - DAY, name=f"old-{number}")

        def refuse(path, *arguments, **options):
            if "/old-" in str(path):
                raise PermissionError(1, "Operation not permitted")
            return unlink(path, *arguments, **options)
        with mock.patch.object(archive.os, "unlink", refuse):
            code, name, err = self.backup(now)
        self.assertEqual((code, len(self.names())), (0, 9))
        self.assertIn("could not be deleted", err)
        with mock.patch.object(archive, "captured_at", side_effect=FileNotFoundError):
            self.assertEqual(self.backup(now + 1)[0], 0)
        with mock.patch.object(archive, "archives", side_effect=OSError(5, "Input/output error")):
            self.assertEqual(self.backup(now + 2)[0], 0)

    def test_only_plain_state_files_change_owner(self):
        outside = self.root / "outside"
        outside.write_text("x")
        os.link(outside, self.state / "hard")
        (self.state / "soft").symlink_to(outside)
        with mock.patch.object(archive.os, "fchown") as fchown:
            archive.give(str(self.state), 1234)
        self.assertEqual([call.args[1:] for call in fchown.call_args_list], [(1234, -1)] * 2)  # locations.json, then the directory

    def test_a_failed_seal_or_read_back_deletes_nothing(self):
        now = int(time.time())
        for day in range(8, 1, -1):
            self.assertEqual(self.backup(now - day * DAY)[0], 0)
        before = self.names()
        for broken in ("seal", "unseal"):
            with self.subTest(broken), mock.patch.object(archive, broken, side_effect=OSError(28, "No space left on device")):
                code, out, err = self.backup(now)
                self.assertEqual((code, out), (1, ""))
                self.assertIn("No space left", err)
            self.assertEqual(self.names(), before)
        with mock.patch.object(archive, "check_manifest", side_effect=archive.Refused("the copy differs")):
            self.assertEqual(self.backup(now)[0], 1)
        self.assertEqual(self.names(), before)

    def test_backups_to_another_key_do_not_count_and_are_not_thinned(self):
        now = int(time.time())
        for day in range(9, 1, -1):
            self.seal(captured=now - day * DAY)
        _, other = rsa(self.root, "other")
        shutil.copy(other, self.keydir() / "current.pub")
        self.assertEqual(self.backup(now)[0], 0)
        self.assertEqual(len(self.names()), 9)

    def test_restore_opens_into_encrypted_staging_and_refuses_early(self):
        now = int(time.time())
        name = self.backup(now)[1]
        path = self.backups / name
        code, digest, err, out = self.restore(path)
        self.assertEqual((code, len(digest)), (0, 64), err)
        self.assertNotIn(CONTENT[:20], (out / "postgres.dump").read_bytes())
        self.assertEqual((out / "env").stat().st_mode & 0o777, 0o600)
        self.assertNotIn(self.unwrap(path), err)
        self.assertEqual(self.restore(path, release="r2")[0], 1)
        for wrong in ("0" * 64, "nonsense"):
            self.assertEqual(self.restore(path, key=wrong)[0], 1)
        # A shorter limit, or a date that an earlier pass recorded, holds here too.
        (self.keydir() / "cutoffs").write_text(
            '{"captured_before": [{"time": "2100-01-01T00:00:00Z", "gone_by": "2026-01-01T00:00:00Z"}]}')
        self.assertIn("past its limit", self.restore(path)[2])
        (self.keydir() / "cutoffs").unlink()
        with open(path, "rb") as f:
            identity = archive.hashlib.sha256(archive.base64.b64decode(archive.read_header(f)[0]["wrapped_key"])).hexdigest()
        (self.state / "seen.json").write_text(json.dumps({identity: ["first", now - 5]}))
        self.assertIn("past its limit", self.restore(path)[2])

    def test_a_backup_past_the_limit_is_not_restored_under_a_new_name(self):
        path = self.seal(captured=int(time.time()) - 30 * DAY)
        renamed = path.rename(self.backups / "recent.sealed")
        self.assertIn("past its limit", self.restore(renamed)[2])

    def test_a_good_backup_from_a_fast_clock_can_be_restored(self):
        now = int(time.time())
        path = self.backups / self.backup(now + 3 * DAY)[1]
        key = self.unwrap(path)
        self.assertEqual(self.restore(path, key=key)[0], 0)
        self.expire(now)
        path = next((self.backups / "quarantine").iterdir())
        self.assertEqual(self.restore(path, key=key)[0], 0)
        path.write_bytes(path.read_bytes().replace(b'"captured_at":"20', b'"captured_at":"21').replace(b'"expires_at":"20', b'"expires_at":"21'))
        self.assertEqual(self.restore(path, key=key)[0], 1)

    def test_begin_refuses_without_a_key_as_another_owner_or_with_bad_settings(self):
        self.assertEqual(self.call("begin", self.backups)[0], 0)
        for days in ('"ten"', "0", "-1", "true"):
            (self.keydir() / "cutoffs").write_text(f'{{"max_age_days": {days}}}')
            self.assertIn("cutoffs file", self.call("begin", self.backups)[2])
        (self.keydir() / "cutoffs").unlink()
        with mock.patch.object(archive.os, "geteuid", return_value=os.geteuid() + 1):
            self.assertIn("owns infrastructure/deploy", self.call("begin", self.backups)[2])
        (self.state / "status.json").write_text(json.dumps({"last_success": archive.format_time(int(time.time()) + DAY)}))
        self.assertIn("clock", self.call("begin", self.backups)[2])
        (self.keydir() / "current.pub").unlink()
        self.assertEqual(self.call("begin", self.backups)[0], 3)

    def test_the_hourly_command_and_health(self):
        root, now = self.root / "install", int(time.time())
        root.mkdir()
        for name, age in ((".env", 9), (".env.restore.tmp-oldAB1", 2), (".env.restore.tmp-newAB1", 0), (".env.restore.backup", 9)):
            (root / name).write_text("x")
            os.utime(root / name, (now - age * DAY,) * 2)
        self.assertEqual(self.call("health")[1], "backup_expiry_failed\nbackup_coverage_ending")
        self.assertEqual(self.backup(now)[0], 0)
        code, out, _ = self.call("expire", root)
        self.assertEqual((code, json.loads(out)["archives"]), (0, 1))
        self.assertEqual(sorted(path.name for path in root.iterdir()), [".env", ".env.restore.backup", ".env.restore.tmp-newAB1"])
        self.assertEqual(self.call("health")[:2], (0, ""))
        (self.backups / archive.datetime.fromtimestamp(now, archive.timezone.utc).strftime("concord-backup-%Y%m%dT%H%M%SZ.tar.gz")).write_bytes(b"plain")
        self.assertEqual(self.call("expire", root)[0], 1)
        self.assertEqual(self.call("health")[:2], (0, "backup_review_needed"))
        (self.keydir() / "current.pub").unlink()
        self.assertEqual(self.call("health")[:2], (0, "backup_key_missing"))


if __name__ == "__main__":
    unittest.main()
