#!/usr/bin/env python3
"""Exercise the trusted v2 release admission without network or runner credentials."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
import re
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile


VERIFIER = Path(__file__).resolve().parents[3] / "scripts/release/admit-selfhost-acceptance.py"
SPEC = importlib.util.spec_from_file_location("release_admission", VERIFIER)
admission = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(admission)

TAG = "v0.4.0"
SOURCE = "a" * 40
DIGEST = "b" * 64
RUN_ID = 45
ATTEMPT = 2
ARTIFACT_ID = 321


class GuestAcceleratorTests(unittest.TestCase):
    """Run launcher functions with inert device and command fixtures."""

    @staticmethod
    def launcher_function(name):
        launcher = (VERIFIER.parent / "run-selfhost-acceptance-guest.sh").read_text()
        match = re.search(rf"(?ms)^{re.escape(name)}\(\) \{{\n.*?^\}}", launcher)
        if match is None:
            raise AssertionError(f"launcher function missing: {name}")
        return match.group()

    def select_accelerator(self, mode=None, device="/dev/null", metadata="character special file:a:e8:123",
                           group="kvm:x:123:", stat_status=0, group_status=0):
        # /dev/null supplies a real character device. stat/getent are inert
        # fixtures, allowing Linux device metadata to be tested on macOS too.
        function = self.launcher_function("select_guest_accelerator").replace("/dev/kvm", device)
        script = """
set -euo pipefail
fail() { printf 'refused:%s\n' "$1" >&2; exit 1; }
stat() {
    if [[ "$TEST_STAT_STATUS" != 0 || ! -e "$TEST_DEVICE" ]]; then return 1; fi
    if [[ -L "$TEST_DEVICE" ]]; then
        printf '%s\n' 'symbolic link:0:0:123'
        return
    fi
    printf '%s\n' "$TEST_METADATA"
}
getent() {
    if [[ "$TEST_GROUP_STATUS" != 0 ]]; then return "$TEST_GROUP_STATUS"; fi
    printf '%s\n' "$TEST_GROUP"
}
""" + function + """
select_guest_accelerator
printf 'selected=%s\ngid=%s\n' "$guest_accelerator" "$kvm_gid"
"""
        env = os.environ.copy()
        env.pop("SELFHOST_ACCEPTANCE_ACCELERATOR", None)
        if mode is not None:
            env["SELFHOST_ACCEPTANCE_ACCELERATOR"] = mode
        env.update(TEST_METADATA=metadata, TEST_GROUP=group, TEST_STAT_STATUS=str(stat_status),
                   TEST_GROUP_STATUS=str(group_status), TEST_DEVICE=device)
        return subprocess.run(["bash", "-c", script], env=env, text=True, capture_output=True,
                              timeout=5, check=False)

    def test_accelerator_defaults_to_tcg_and_kvm_requires_explicit_choice(self):
        for choice in (None, "tcg"):
            with self.subTest(choice=choice):
                result = self.select_accelerator(choice, device="/path/that/does/not/exist",
                                                 stat_status=1, group_status=1)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("selected=tcg\n", result.stdout)
        result = self.select_accelerator("kvm")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("selected=kvm\ngid=123\n", result.stdout)

    def test_accelerator_rejects_invalid_choices_and_kvm_device_metadata(self):
        for mode in ("", "KVM", "auto", "tcg,kvm"):
            with self.subTest(mode=mode):
                result = self.select_accelerator(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("refused:", result.stderr)
        cases = (
            {"device": "/path/that/does/not/exist"},
            {"metadata": "character special file:a:e9:123"},
            {"metadata": "character special file:a:e8:124"},
            {"metadata": "regular file:a:e8:123"},
            {"stat_status": 1},
            {"group_status": 1},
            {"group": "kvm:x:0:"},
            {"group": "kvm:x:abc:"},
            {"group": "other:x:123:"},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                result = self.select_accelerator("kvm", **changes)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("refused:", result.stderr)
        with tempfile.TemporaryDirectory() as temporary:
            link = Path(temporary) / "device"
            link.symlink_to("/dev/null")
            result = self.select_accelerator("kvm", device=str(link))
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("refused:", result.stderr)


    def test_guest_launch_uses_selected_accelerator_and_sandbox(self):
        function = self.launcher_function("start_guest")
        with tempfile.TemporaryDirectory() as temporary:
            for mode in ("tcg", "kvm"):
                with self.subTest(mode=mode):
                    output = Path(temporary) / f"{mode}.json"
                    script = """
set -euo pipefail
scratch="$TEST_SCRATCH"
machine="$TEST_SCRATCH/machine"
port=22022
guest_user=concordqa_fixture
guest_uid=999
guest_gid=65534
kvm_gid=123
guest_memory_mib=12288
guest_accelerator="$TEST_MODE"
supervise_guest() { printf '%s\n' "$@" > "$TEST_OUTPUT"; }
""" + function + """
start_guest
wait "$guest_pid"
"""
                    env = {**os.environ, "TEST_SCRATCH": temporary, "TEST_MODE": mode,
                           "TEST_OUTPUT": str(output)}
                    result = subprocess.run(["bash", "-c", script], env=env, text=True,
                                            capture_output=True, timeout=5, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    args = output.read_text().splitlines()
                    self.assertIn("Acceptance guest accelerator: " + mode, result.stdout)
                    self.assertEqual(args.count("-accel"), 1)
                    self.assertEqual(args[args.index("-accel") + 1],
                                     "kvm" if mode == "kvm" else "tcg,thread=multi")
                    self.assertIn("on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny", args)
                    self.assertIn("user,model=virtio-net-pci,mac=52:54:00:00:74:01,ipv6=off,hostfwd=tcp:127.0.0.1:22022-:22", args)
                    if mode == "kvm":
                        self.assertEqual(args[:16], [
                            "/usr/bin/setpriv", "--reuid", "999", "--regid", "65534",
                            "--groups", "123", "--inh-caps=-all", "--ambient-caps=-all",
                            "--bounding-set=-all", "--no-new-privs", "--", "env", "-i",
                            "PATH=/usr/bin:/bin", "LANG=C.UTF-8",
                        ])
                        self.assertNotIn("tcg,thread=multi", args)
                    else:
                        self.assertEqual(args[:4], ["sudo", "-n", "-u", "concordqa_fixture"])
                        self.assertNotIn("/usr/bin/setpriv", args)

    def test_kvm_start_failure_never_retries_with_tcg(self):
        function = self.launcher_function("start_guest")
        with tempfile.TemporaryDirectory() as temporary:
            calls = Path(temporary) / "calls"
            script = """
set -euo pipefail
scratch="$TEST_SCRATCH"
machine="$TEST_SCRATCH/machine"
port=22022
guest_user=concordqa_fixture
guest_uid=999
guest_gid=65534
kvm_gid=123
guest_memory_mib=12288
guest_accelerator=kvm
supervise_guest() { printf '%s\n' "$@" >> "$TEST_CALLS"; return 41; }
""" + function + """
start_guest
wait "$guest_pid"
"""
            result = subprocess.run(["bash", "-c", script],
                                    env={**os.environ, "TEST_SCRATCH": temporary, "TEST_CALLS": str(calls)},
                                    text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 41, result.stderr)
            args = calls.read_text().splitlines()
            self.assertEqual(args.count("-accel"), 1)
            self.assertEqual(args[args.index("-accel") + 1], "kvm")
            self.assertNotIn("tcg,thread=multi", args)

    def test_supervisor_writes_reaped_marker_only_after_owned_starter_wait(self):
        launcher = (VERIFIER.parent / "run-selfhost-acceptance-guest.sh").read_text()
        supervisor = launcher.split("<<'SUPERVISOR'\n", 1)[1].split("\nSUPERVISOR\n", 1)[0]
        harness = """
import json, os, pathlib, signal, subprocess, sys, time
case = json.loads(sys.stdin.read())
trace = []
class Starter:
    pid = 12345
    def __init__(self, *args, **kwargs):
        trace.append("spawn")
        self.calls = 0
    def poll(self):
        self.calls += 1
        trace.append("poll")
        return None if case["stop"] or case.get("pidfd_error") else case["returncode"]
    def terminate(self):
        trace.append("terminate")
    def wait(self, timeout):
        trace.append("wait")
        if case.get("wait_timeout"):
            raise subprocess.TimeoutExpired("fixture", timeout)
        return case.get("wait_result", 0)
subprocess.Popen = Starter
def open_pidfd(pid):
    trace.append("pidfd_open")
    if case.get("pidfd_error") == "os":
        raise OSError("fixture failure")
    if case.get("pidfd_error") == "attribute":
        raise AttributeError("fixture missing")
    return 55
os.pidfd_open = open_pidfd
os.close = lambda fd: trace.append("pidfd_close")
signal.pidfd_send_signal = lambda fd, sig: trace.append("signal")
def pause(_seconds):
    pathlib.Path(case["directory"], "stop-guest").touch()
time.sleep = pause
sys.argv = ["supervisor", case["directory"], case["accelerator"], "fixture-command"]
try:
    exec(compile(case["source"], "<supervisor>", "exec"), {})
except BaseException as error:
    print(json.dumps({"error": type(error).__name__, "trace": trace}))
else:
    print(json.dumps({"error": None, "trace": trace}))
"""
        cases = (
            {"accelerator": "kvm", "stop": False, "returncode": 0, "expected": True},
            {"accelerator": "kvm", "stop": True, "returncode": 0, "expected": True},
            {"accelerator": "kvm", "stop": True, "returncode": 0,
             "wait_timeout": True, "expected": False},
            {"accelerator": "tcg", "stop": False, "returncode": -9, "expected": False},
            {"accelerator": "kvm", "stop": False, "returncode": 0,
             "pidfd_error": "os", "expected": True},
            {"accelerator": "kvm", "stop": False, "returncode": 0,
             "pidfd_error": "attribute", "expected": True},
            {"accelerator": "kvm", "stop": False, "returncode": 0,
             "pidfd_error": "os", "wait_timeout": True, "expected": False},
            {"accelerator": "tcg", "stop": False, "returncode": 0,
             "pidfd_error": "os", "wait_result": -15, "expected": False},
        )
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                payload = {**case, "directory": temporary, "source": supervisor}
                result = subprocess.run([sys.executable, "-I", "-c", harness], input=json.dumps(payload),
                                        text=True, capture_output=True, timeout=5, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                observed = json.loads(result.stdout)
                self.assertEqual((Path(temporary) / "starter-reaped").exists(), case["expected"])
                self.assertEqual(observed["trace"][:2], ["spawn", "pidfd_open"])
                self.assertEqual((Path(temporary) / "starter-supervised").exists(),
                                 not case.get("pidfd_error", False))
                if case.get("pidfd_error"):
                    self.assertLess(observed["trace"].index("terminate"), observed["trace"].index("wait"))
                    self.assertNotIn("pidfd_close", observed["trace"])
                    self.assertNotIn("signal", observed["trace"])
                elif case["stop"]:
                    self.assertLess(observed["trace"].index("signal"), observed["trace"].index("wait"))
                if not case["expected"]:
                    self.assertIsNotNone(observed["error"])

        self.assertIn('[[ -f $scratch/starter-supervised && ! -L $scratch/starter-supervised ]]',
                      launcher)

    def test_signal_during_launch_records_child_before_cleanup(self):
        launcher = (VERIFIER.parent / "run-selfhost-acceptance-guest.sh").read_text()
        boundary = launcher.split("# Defer a signal until the background child's handle has been recorded.\n", 1)[1]
        boundary = boundary.split("\noptions=(", 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            trace = Path(temporary) / "trace"
            script = """
set -euo pipefail
guest_launch_requested=0
guest_pid=''
cleanup() { printf '%s:%s\n' "$guest_launch_requested" "$guest_pid" > "$TEST_TRACE"; }
trap cleanup EXIT
start_guest() {
    guest_launch_requested=1
    kill -TERM "$$"
    guest_pid=4321
}
""" + boundary
            result = subprocess.run(["bash", "-c", script], env={**os.environ, "TEST_TRACE": str(trace)},
                                    text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 143, result.stderr)
            self.assertEqual(trace.read_text(), "1:4321\n")

    def test_cleanup_reaps_starter_before_uid_sweep_and_retains_isolation_on_uncertainty(self):
        function = self.launcher_function("cleanup")
        with tempfile.TemporaryDirectory() as temporary:
            for stop_ok, uid_busy in ((True, False), (False, False), (True, True)):
                with self.subTest(stop_ok=stop_ok, uid_busy=uid_busy):
                    trace = Path(temporary) / f"{stop_ok}-{uid_busy}"
                    script = """
set -euo pipefail
guest_launch_requested=1
guest_pid=12345
guest_uid=999
guest_user=concordqa_fixture
firewall_table=concordqa_fixture
scratch="$TEST_SCRATCH"
record() { printf '%s\n' "$*" >> "$TEST_TRACE"; }
fail() { record "fail:$1"; exit 1; }
stop_guest_starter() { record "starter_reaped"; [[ "$TEST_STOP_OK" == yes ]]; }
guest_account_busy() { record "uid_probe"; [[ "$TEST_UID_BUSY" == yes ]]; }
sudo() { record "sudo:$*"; }
sleep() { :; }
rm() { record "rm:$*"; }
""" + function + """
cleanup
"""
                    env = {**os.environ, "TEST_SCRATCH": temporary, "TEST_TRACE": str(trace),
                           "TEST_STOP_OK": "yes" if stop_ok else "no",
                           "TEST_UID_BUSY": "yes" if uid_busy else "no"}
                    result = subprocess.run(["bash", "-c", script], env=env, text=True,
                                            capture_output=True, timeout=5, check=False)
                    events = trace.read_text().splitlines()
                    self.assertEqual(events[0], "starter_reaped")
                    if stop_ok and not uid_busy:
                        self.assertEqual(result.returncode, 0, events)
                        first_probe = events.index("uid_probe")
                        nft = next(i for i, event in enumerate(events) if "nft delete table" in event)
                        userdel = next(i for i, event in enumerate(events) if "userdel" in event)
                        self.assertLess(first_probe, nft)
                        self.assertLess(nft, userdel)
                    else:
                        self.assertNotEqual(result.returncode, 0, events)
                        self.assertFalse(any("nft delete table" in event or "userdel" in event or
                                             event.startswith("rm:") for event in events), events)



class ReleaseAdmissionTests(unittest.TestCase):
    def test_guest_preparation_reserves_service_udp_ports(self):
        launcher = (VERIFIER.parent / "run-selfhost-acceptance-guest.sh").read_text()
        guest = launcher.split('if ! timeout 9m ', 1)[1].split("<<'GUEST'\n", 1)[1].split("\nGUEST\n", 1)[0]
        marker = "python3 -I - <<'PORT_RESERVATIONS'\n"
        self.assertIn(marker, guest, "guest preparation must reserve service UDP ports before apt")
        self.assertLess(guest.index('$(dpkg --print-architecture) == amd64'), guest.index(marker))
        self.assertLess(guest.index(marker), guest.index("apt-get "))
        script = guest.split(marker, 1)[1].split("\nPORT_RESERVATIONS", 1)[0]
        # Execute only the extracted Python against an in-memory Path. Any
        # path other than the expected proc setting is an error; no actual
        # proc file or root operation is involved in these fixtures.
        harness = '''
import json, pathlib, sys
case = json.loads(sys.stdin.read())
class FakePath:
    def __init__(self, value):
        if value != "/proc/sys/net/ipv4/ip_local_reserved_ports":
            raise AssertionError("unexpected path")
        self.value = case["initial"]
        self.writes = 0
    def read_text(self, *args, **kwargs):
        if case.get("read_error"):
            raise OSError("owned read failure")
        if self.writes and case.get("mismatch"):
            return "1234"
        return self.value
    def write_text(self, value, *args, **kwargs):
        if case.get("write_error"):
            raise OSError("owned write failure")
        self.value = value
        self.writes += 1
        return len(value)
obj = None
def fake_path(value):
    global obj
    if obj is not None:
        raise AssertionError("unexpected second Path")
    obj = FakePath(value)
    return obj
pathlib.Path = fake_path
try:
    exec(compile(case["script"], "<guest-reservations>", "exec"), {})
except BaseException as exc:
    print(json.dumps({"ok": False, "error": type(exc).__name__, "writes": obj.writes if obj else 0}))
else:
    print(json.dumps({"ok": True, "value": obj.value, "writes": obj.writes}))
'''

        def run(initial, **changes):
            result = subprocess.run([sys.executable, "-I", "-c", harness],
                                    input=json.dumps({"script": script, "initial": initial, **changes}),
                                    text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout.splitlines()[-1])

        def ports(value):
            result = set()
            for token in value.strip().split(","):
                bounds = [int(part) for part in token.split("-")]
                result.update(range(bounds[0], bounds[-1] + 1))
            return result

        required = set(range(40000, 42000)) | set(range(49152, 49253))
        for initial, prior in (("", set()), ("100,40001-40005,60000-60002\n", {100, 60000, 60001, 60002})):
            with self.subTest(initial=initial):
                result = run(initial)
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["writes"], 1)
                self.assertEqual(ports(result["value"]), required | prior)
        complete = "100,39999-42000,49152-49252,60000\n"
        result = run(complete)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["writes"], 0, "complete reservation must not be rewritten")
        for initial in ("0", "65536", "9-3", "4,,5", "-2", "4-", "3-x", "１２", "1 2"):
            with self.subTest(malformed=initial):
                result = run(initial)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["writes"], 0)
        for changes in ({"read_error": True}, {"write_error": True}, {"mismatch": True}):
            with self.subTest(failure=changes):
                self.assertFalse(run("", **changes)["ok"])

    def test_failed_guest_harness_names_how_it_ended_in_fixed_words(self):
        launcher = (VERIFIER.parent / "run-selfhost-acceptance-guest.sh").read_text()
        start = launcher.index('if ! timeout "$harness_timeout" ')
        block = launcher[start:launcher.index("\n# Keep remote logs private.", start)]
        previous, unknown = "previous release, media plane exited", "unknown"
        for status, state, ended, where in (
                (1, "exited", "harness exit status 1", previous),
                (1, "running", "harness exit status 1", "candidate release, media plane running"),
                (124, "exited", "time limit reached", previous),
                (255, "exited", "connection to the guest lost", previous),
                (1, "PRIVATE text", "harness exit status 1", unknown),
                (1, "", "harness exit status 1", "previous release, media plane absent"),
                (1, "FAIL", "harness exit status 1", "previous release, media plane unknown"),
                (0, "exited", None, None)):
            with self.subTest(status=status, state=state), tempfile.TemporaryDirectory() as scratch:
                # The first remote call is the harness; the second asks for the guest state.
                remote = Path(scratch) / "remote"
                remote.write_text('#!/bin/bash\n[[ $1 != "bash -se"* ]] || exit ' + str(status) + "\n"
                                  'docker() { [[ "' + state + '" != FAIL ]] || return 1; printf "%s\\n" "'
                                  + state + '"; }; eval "$1"\n')
                remote.chmod(0o700)
                if where and where.startswith("candidate"):
                    (Path(scratch) / "stage/prior-concord-selfhost-0.0.1").mkdir(parents=True)
                (Path(scratch) / "failure-notes").write_text("check: upgrade rerun\nstep: PRIVATE\nsecret=PRIVATE\n")
                local = block.replace("/home/qa/release-run", scratch)
                result = subprocess.run(
                    ["bash", "-c", "set -euo pipefail\n" + local + '\nprintf "failed=%s\\n" "$guest_failed"'],
                    env={"PATH": os.environ["PATH"], "scratch": scratch, "harness_timeout": "1m",
                         "remote": str(remote), "upgrade": "1", "previous_bundle": "concord-selfhost-0.0.1",
                         "guest_failed": "0", "workdir": "w", "acceptance_sha": "s", "acceptance_run_id": "1",
                         "acceptance_run_attempt": "1", "mode": "m"},
                    capture_output=True, text=True, timeout=30, check=True)
                expected = ["failed=0"] if ended is None else [
                    f"Guest acceptance ended: {ended}", f"Guest state at the failure: {where}",
                    "Guest failure: check: upgrade rerun", "failed=1"]
                self.assertEqual(result.stdout.splitlines(), expected)

    def test_observer_notes_the_failed_start_without_private_output(self):
        observer = VERIFIER.parent / "observe-selfhost-acceptance.py"
        stub = '''
import subprocess
from pathlib import Path
class SubprocessExecutor:
    workspace = Path.cwd()
    def run(self, argv, *, timeout):
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
class AcceptanceRunner:
    checks = []
    def _record(self, stage, assertion, status, code="OK"):
        self.checks.append(assertion)
def main(argv):
    up = ["bash", str(Path.cwd() / "infrastructure/deploy/concord-selfhost"), "up"]
    for _ in range(2):
        result = SubprocessExecutor().run(up, timeout=5)
    AcceptanceRunner()._record("upgrade", "previous_install", "PASS")
    AcceptanceRunner()._record("upgrade", "startup_mp_liveness", "FAIL", "COMMAND_FAILED")
    return result.returncode + len(AcceptanceRunner.checks)
'''
        step = "voice-enforcement-rollout: waiting for media-plane liveness"
        refused = "voice-enforcement-rollout: media-plane has no exact association"
        lost = "cause: media plane not connected to the control plane"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            deploy = root / "infrastructure/deploy"
            deploy.mkdir(parents=True)
            (root / "harness.py").write_text(stub)
            (deploy / "concord-ctl.sh").write_text(
                f'echo "{step}"\necho "voice-enforcement-rollout: $slot has no exact association" >&2\n')
            (deploy / "concord-selfhost").write_text(
                "[ -e started ] || { touch started; exit 0; }\n"
                f"echo '{step}'; echo 'voice-enforcement-rollout: PRIVATE'; echo PRIVATE\n"
                f"echo '{refused}' >&2\n"
                "echo 'container concordvoice-media-plane is unhealthy PRIVATE' >&2\n"
                "echo 'voice lifecycle: observation refused: slot admission unavailable' >&2\n"
                "echo 'voice lifecycle: running media-plane cannot self-retire (no live protocol-4 transport) PRIVATE' >&2\n"
                "exit 3\n")
            docker = root / "docker"
            docker.write_text("#!/bin/bash\ncase $1 in ps) echo c1 ;; inspect) echo 'running, exit 0' ;;\n"
                              "*) echo 'PRIVATE voice_command_owner_held' >&2 ;; esac\n")
            docker.chmod(0o700)
            path = f"{root}:{os.environ['PATH']}"
            result = subprocess.run(
                [sys.executable, "-I", str(observer), "harness.py", "notes", "--upgrade-host"],
                cwd=root, env={"PATH": path}, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 5, result.stderr)
            self.assertEqual(re.sub(r"after [0-9]+ s", "after N s", (root / "notes").read_text()).splitlines(), [
                "up 2 ended after N s with exit status 3", f"step: {step}", f"error: {refused}",
                "cause: media-plane unhealthy", lost, "media: running, exit 0",
                "media log: owner held yes, shutdown deadline no, shutdown failed no, teardown deadline no, "
                "startup failed no", "check: upgrade startup_mp_liveness COMMAND_FAILED"])

            containment = VERIFIER.parents[2] / "infrastructure/deploy/voice-boot-containment.py"
            self.assertIn("cannot self-retire (no live protocol-4 transport)", containment.read_text())
            # The real harness must still have the two parts that the observer wraps.
            namespace = run_path(str(observer))
            harness = run_path(str(VERIFIER.parents[2] / "infrastructure/deploy/tests/selfhost-acceptance.py"))
            notes = []
            namespace["observe"](harness, notes)
            (deploy / "concord-ctl.sh").unlink()
            docker.write_text("#!/bin/bash\nexit 1\n")
            with patch.dict(os.environ, {"PATH": path}):
                ended = harness["SubprocessExecutor"](root).run(
                    ["bash", str(deploy / "concord-selfhost"), "up"], timeout=5)
            runner = harness["UpgradeRunner"].__new__(harness["UpgradeRunner"])
            runner.checks = []
            runner._record("upgrade", "rerun_unchanged", "FAIL", "COMMAND_FAILED")
            self.assertEqual(ended.returncode, 3)
            self.assertEqual(notes[1:], ["cause: media-plane unhealthy", lost, "media: unknown",
                                         "check: upgrade rerun_unchanged COMMAND_FAILED"])
            self.assertEqual(len(runner.checks), 1)

    def test_guest_harness_prologue_normalizes_inherited_umask(self):
        launcher = (VERIFIER.parent / "run-selfhost-acceptance-guest.sh").read_text()
        harness_block = launcher.split('if ! timeout "$harness_timeout" ', 1)[1].split("<<'GUEST'\n", 1)[1]
        prologue = harness_block.split('cd "/home/qa/release-run/$1"', 1)[0]
        self.assertIn("set -euo pipefail", prologue)
        for inherited_mask, mode in (("0002", 0o644), ("0077", 0o600)):
            with self.subTest(inherited_mask=inherited_mask), tempfile.TemporaryDirectory() as temporary:
                lock = Path(temporary) / "fallback.lock"
                result = subprocess.run(
                    ["bash", "-c", 'umask "$1"; exec bash -s -- "$2"', "guest-test",
                     inherited_mask, str(lock)],
                    input=prologue + '\ntouch -- "$1"\n', text=True, capture_output=True,
                    timeout=5, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(lock.stat().st_mode & 0o777, mode,
                                 "guest harness must prevent group/other writes and preserve stricter masks")

    def test_only_successful_official_tag_run_is_admitted(self):
        identity = {
            "id": RUN_ID, "run_attempt": ATTEMPT, "head_branch": TAG,
            "head_sha": SOURCE, "event": "push", "status": "completed",
            "conclusion": "success", "workflow_id": 789, "path": admission.RELEASE_WORKFLOW,
            "repository": {"full_name": admission.REPO},
            "head_repository": {"full_name": admission.REPO},
        }
        workflow = {"id": 789, "path": admission.RELEASE_WORKFLOW}
        self.assertEqual(admission.build_identity(RUN_ID, identity, workflow), (TAG, SOURCE, ATTEMPT))
        beta = "v0.4.1-beta.1"
        self.assertEqual(admission.build_identity(RUN_ID, {**identity, "head_branch": beta}, workflow),
                         (beta, SOURCE, ATTEMPT))
        for changes in (
            {"event": "workflow_dispatch"}, {"conclusion": "failure"},
            {"head_branch": "main"}, {"head_sha": "a" * 39}, {"run_attempt": True},
            {"head_branch": "v0.4.1-beta.0"}, {"head_branch": "v0.4.1-rc.1"},
            {"head_branch": "v0.4.1-beta." + "1" * 22},
            {"workflow_id": 798}, {"head_repository": {"full_name": "other/Self-Hosted"}},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                admission.build_identity(RUN_ID, {**identity, **changes}, workflow)

    def test_artifact_is_unique_live_and_bound_to_the_build(self):
        artifact = {
            "id": ARTIFACT_ID, "name": f"concord-selfhost-{TAG}", "expired": False,
            "size_in_bytes": 1024, "digest": f"sha256:{DIGEST}",
            "workflow_run": {"id": RUN_ID, "head_branch": TAG, "head_sha": SOURCE},
        }
        self.assertEqual(
            admission.select_artifact({"total_count": 1, "artifacts": [artifact]}, RUN_ID, TAG, SOURCE),
            artifact,
        )
        for entries in (
            [artifact, artifact], [{**artifact, "expired": True}],
            [{**artifact, "workflow_run": {**artifact["workflow_run"], "id": RUN_ID + 1}}],
            [{**artifact, "digest": "absent"}],
        ):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                admission.select_artifact({"total_count": len(entries), "artifacts": entries},
                                          RUN_ID, TAG, SOURCE)

    def test_verified_statement_binds_subject_and_build_attempt(self):
        file = Path("SHA256SUMS")
        statement = {
            "subject": [{"name": file.name, "digest": {"sha256": DIGEST}}],
            "predicate": {
                "runDetails": {"metadata": {"invocationId": f"{admission.REPO_URL}/actions/runs/{RUN_ID}/attempts/{ATTEMPT}"}},
                "buildDefinition": {"externalParameters": {"workflow": {
                    "repository": admission.REPO_URL, "path": admission.RELEASE_WORKFLOW, "ref": f"refs/tags/{TAG}",
                }}},
            },
        }
        results = [{"verificationResult": {"statement": statement}}]
        admission.verify_statement(results, file, DIGEST, TAG, RUN_ID, ATTEMPT)
        for path, digest, tag, run, attempt in (
            (Path("selfhost-manifest.json"), DIGEST, TAG, RUN_ID, ATTEMPT),
            (file, "c" * 64, TAG, RUN_ID, ATTEMPT),
            (file, DIGEST, "v0.4.1", RUN_ID, ATTEMPT),
            (file, DIGEST, TAG, RUN_ID + 1, ATTEMPT),
            (file, DIGEST, TAG, RUN_ID, ATTEMPT + 1),
        ):
            with self.subTest(path=path, digest=digest, tag=tag, run=run, attempt=attempt), self.assertRaises(ValueError):
                admission.verify_statement(results, path, digest, tag, run, attempt)

    def test_artifact_members_must_match_the_explicit_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            assets = temporary / "assets"
            assets.mkdir()
            archive = temporary / "artifact.zip"
            with zipfile.ZipFile(archive, "w") as handle:
                handle.writestr("SHA256SUMS", "expected receipt")
            with self.assertRaisesRegex(ValueError, "inventory"):
                admission.unpack_artifact(archive, assets, {"selfhost-manifest.json"})
            self.assertEqual(list(assets.iterdir()), [])
            admission.unpack_artifact(archive, assets, {"SHA256SUMS"})
            self.assertEqual((assets / "SHA256SUMS").read_text(), "expected receipt")

    def test_main_writes_receipt_only_for_a_verified_download(self):
        command = admission.command
        self.addCleanup(os.umask, os.umask(0o077))
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            source = command("git", "rev-parse", "HEAD").decode().strip()
            tree = workspace / "tree"
            tree.mkdir()
            with (workspace / "source.tar").open("w+b") as stream:
                command("git", "archive", "--format=tar", source, stdout=stream)
                stream.seek(0)
                with tarfile.open(fileobj=stream) as archive:
                    archive.extractall(tree, filter="data")
            version = (tree / "VERSION").read_text().strip()
            tag = f"v{version}"
            assets = workspace / "release"
            builder = (sys.executable, "-I", "scripts/release/selfhost-bundle.py")
            command(*builder, "build", "--public-tree", str(tree), "--version", version,
                    "--source-sha", source, "--source-epoch", "0", "--out", str(assets))
            sbom = assets / f"concord-selfhost-{tag}.cdx.json"
            sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}\n')
            names = {
                "archive": f"concord-selfhost-{version}.tar.gz",
                "manifest": "selfhost-manifest.json",
                "sums": "SHA256SUMS",
                "sbom": sbom.name,
            }
            digests = {name: hashlib.sha256((assets / name).read_bytes()).hexdigest() for name in names.values()}
            zipped = workspace / "release.zip"
            with zipfile.ZipFile(zipped, "w") as archive:
                for name in names.values():
                    archive.write(assets / name, name)
            run = {
                "id": RUN_ID, "run_attempt": ATTEMPT, "head_branch": tag, "head_sha": source,
                "event": "push", "status": "completed", "conclusion": "success", "workflow_id": 789,
                "path": admission.RELEASE_WORKFLOW, "repository": {"full_name": admission.REPO},
                "head_repository": {"full_name": admission.REPO},
            }
            artifact = {
                "id": ARTIFACT_ID, "name": f"concord-selfhost-{tag}", "expired": False,
                "size_in_bytes": zipped.stat().st_size,
                "digest": f"sha256:{hashlib.sha256(zipped.read_bytes()).hexdigest()}",
                "workflow_run": {"id": RUN_ID, "head_branch": tag, "head_sha": source},
            }
            api = f"repos/{admission.REPO}"
            ref = f"refs/tags/{tag}"
            responses = {
                f"{api}/actions/runs/{RUN_ID}": run,
                f"{api}/actions/workflows/release.yml": {"id": 789, "path": admission.RELEASE_WORKFLOW},
                f"{api}/actions/runs/{RUN_ID}/artifacts?per_page=100": {"total_count": 1, "artifacts": [artifact]},
            }
            seen_attestations = []

            def offline_command(*args, **options):
                if args == ("git", "ls-remote", f"{admission.REPO_URL}.git", ref, ref + "^{}"):
                    return f"{SOURCE}\t{ref}\n{source}\t{ref}^{{}}\n".encode()
                if args[:2] == ("gh", "api"):
                    if args[2] == f"{api}/actions/artifacts/{ARTIFACT_ID}/zip":
                        with zipped.open("rb") as stream:
                            shutil.copyfileobj(stream, options["stdout"])
                        return None
                    return json.dumps(responses[args[2]]).encode()
                if args[:3] == ("gh", "attestation", "verify"):
                    self.assertEqual(args[4:], (
                        "--repo", admission.REPO, "--signer-workflow",
                        f"{admission.REPO}/{admission.RELEASE_WORKFLOW}", "--source-ref", ref,
                        "--source-digest", source, "--format", "json",
                    ))
                    name = Path(args[3]).name
                    seen_attestations.append(name)
                    statement = {
                        "subject": [{"name": name, "digest": {"sha256": digests[name]}}],
                        "predicate": {
                            "runDetails": {"metadata": {
                                "invocationId": f"{admission.REPO_URL}/actions/runs/{RUN_ID}/attempts/{ATTEMPT}",
                            }},
                            "buildDefinition": {"externalParameters": {"workflow": {
                                "repository": admission.REPO_URL, "path": admission.RELEASE_WORKFLOW, "ref": ref,
                            }}},
                        },
                    }
                    return json.dumps([{"verificationResult": {"statement": statement}}]).encode()
                if args in (
                    ("git", "rev-parse", "HEAD"), ("git", "merge-base", "--is-ancestor", source, "HEAD"),
                    ("git", "archive", "--format=tar", source),
                ) or args[:4] == (*builder, "verify"):
                    return command(*args, **options)
                self.fail(f"Unexpected admission command: {args}")

            env = {
                "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": admission.REPO,
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                "GITHUB_REF_PROTECTED": "true",
                "GITHUB_WORKFLOW_REF": f"{admission.REPO}/{admission.ACCEPTANCE_WORKFLOW}@refs/heads/main",
                "GITHUB_SHA": source, "GITHUB_WORKFLOW_SHA": source,
                "GITHUB_RUN_ID": str(RUN_ID + 1), "GITHUB_RUN_ATTEMPT": str(ATTEMPT + 1),
            }

            def invoke(output):
                args = [VERIFIER.name, "--build-run-id", str(RUN_ID), "--output", str(output)]
                with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as error:
                    return admission.main(), error.getvalue()

            with patch.object(admission, "command", side_effect=offline_command) as boundary, patch.dict(os.environ, env):
                output = workspace / "accepted"
                self.assertEqual(invoke(output), (0, ""))
                recorded = (output / "receipt.json").read_bytes()
                self.assertEqual(json.loads(recorded), {
                    "schema": "selfhost-bundle-identity/v2", "tag": tag, "version": version,
                    "source_sha": source, "build_run_id": RUN_ID, "build_run_attempt": ATTEMPT,
                    "artifact_id": ARTIFACT_ID, "acceptance_sha": source,
                    "acceptance_run_id": RUN_ID + 1, "acceptance_run_attempt": ATTEMPT + 1,
                    **{f"{kind}_path": str(admission.GUEST_ASSETS / name) for kind, name in names.items()},
                    **{f"{kind}_sha256": digests[name] for kind, name in names.items() if kind != "archive"},
                    "bundle_sha256": digests[names["archive"]],
                })
                self.assertCountEqual(seen_attestations, names.values())
                self.assertEqual(sorted(p.name for p in (output / "assets").iterdir()), sorted(names.values()))

                boundary.reset_mock()
                self.assertEqual(invoke(output), (1, "selfhost release admission refused: FileExistsError\n"))
                boundary.assert_called_once_with("git", "rev-parse", "HEAD")
                self.assertEqual((output / "receipt.json").read_bytes(), recorded)

                artifact["digest"] = f"sha256:{DIGEST}"
                rejected = workspace / "rejected"
                self.assertEqual(invoke(rejected), (1, "selfhost release admission refused: downloaded release artifact changed\n"))
                self.assertEqual(list(rejected.iterdir()), [])
                self.assertCountEqual(seen_attestations, names.values())

    @patch.object(admission, "command")
    def test_acceptance_is_bound_to_the_protected_workflow_checkout(self, command):
        command.return_value = (SOURCE + "\n").encode()
        env = {
            "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": admission.REPO,
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_PROTECTED": "true",
            "GITHUB_WORKFLOW_REF": f"{admission.REPO}/{admission.ACCEPTANCE_WORKFLOW}@refs/heads/main",
            "GITHUB_SHA": SOURCE, "GITHUB_WORKFLOW_SHA": SOURCE,
            "GITHUB_RUN_ID": str(RUN_ID), "GITHUB_RUN_ATTEMPT": str(ATTEMPT),
        }
        expected = {"acceptance_sha": SOURCE, "acceptance_run_id": RUN_ID,
                    "acceptance_run_attempt": ATTEMPT}
        self.assertEqual(admission.acceptance_identity(env), expected)
        for changes in ({"GITHUB_REF_PROTECTED": "false"}, {"GITHUB_WORKFLOW_SHA": "c" * 40},
                        {"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_WORKFLOW_REF": "other"},
                        {"GITHUB_RUN_ATTEMPT": "0"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                admission.acceptance_identity({**env, **changes})
        command.return_value = b"other\n"
        with self.assertRaises(ValueError):
            admission.acceptance_identity(env)


if __name__ == "__main__":
    unittest.main()
