#!/usr/bin/env python3
"""Run the acceptance harness in the guest and note which step failed.

The harness output stays private. This runner writes one line for each failed
check and, for an `up` that ended with an error, its number, duration and exit
status (one `up` must be refused when the previous release lacks the database
roles), the last messages that appear word for word in the release's own
controller script, known causes from Compose, the image build and the media
stop, in fixed words, and the state of the media containers. Nothing else from
the output is kept.
"""

from contextlib import suppress
from pathlib import Path
from runpy import run_path
import re
import subprocess
import sys
import time

_CONTROLLER = "infrastructure/deploy/concord-ctl.sh"
_PREFIXES = ("voice-enforcement-rollout: ", "rebuild: ")
_SERVICES = "control-plane|media-plane|ops-agent|coturn|postgres|redis|nats|minio"
_CAUSES = {
    rf"container \S*?({_SERVICES})\S* is unhealthy": "unhealthy",
    rf"container \S*?({_SERVICES})\S* exited \([0-9]+\)": "exited",
    rf"container \S*?({_SERVICES})\S* has no healthcheck": "no health check",
    r"context deadline exceeded|application not healthy after": "wait limit reached",
    r"port is already allocated|address already in use": "port in use",
    r"is already in use by container": "container name in use",
    r"cannot self-retire \(no live protocol-4 transport\)": "media plane not connected to the control plane",
    r"reports no protocol-4 boot identity": "media plane without a boot identity",
    # The wait for a new media plane prints these two reasons while it polls.
    r"voice lifecycle: observation refused(?!: slot (?:protocol4 transport|admission) unavailable)": "media plane observation refused",
    r"failed to solve|failed to resolve source metadata": "image build failed",
    r"toomanyrequests|429 Too Many Requests": "registry limit reached",
}

_STATE = ("{{.State.Status}}, exit {{.State.ExitCode}}, out of memory {{.State.OOMKilled}}, "
          "restarts {{.RestartCount}}, health {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}, "
          "started {{.State.StartedAt}}, finished {{.State.FinishedAt}}")
_MEDIA_LOG = {
    "owner held": "voice_command_owner_held",
    "shutdown deadline": "voice_command_shutdown_deadline",
    "shutdown failed": "voice_command_shutdown_failed",
    "teardown deadline": "exceeded deadline",
    "startup failed": "media_startup_failed",
}


def describe(stdout: str, stderr: str, controller: str) -> list[str]:
    """Keep controller messages that are source text, and known causes as fixed words."""
    lines = []
    for name, output in (("step", stdout), ("error", stderr)):
        known = [line for line in output.splitlines() if line.startswith(_PREFIXES)
                 and (line in controller or line.replace("media-plane", "$slot", 1) in controller)]
        lines += [f"{name}: {line}" for line in known[-3:]]
    for pattern, cause in _CAUSES.items():
        match = re.search(pattern, stdout + "\n" + stderr)
        if match:
            lines.append("cause: " + " ".join(filter(None, (*match.groups(), cause))))
    return lines


def media_state() -> list[str]:
    """Each media container's state fields, and yes or no for a few known log messages."""
    notes = []
    try:
        listed = _docker("ps", "--all", "--quiet", "--filter", "label=com.docker.compose.service=media-plane")
        for container in listed.split():
            state = _docker("inspect", "--format", _STATE, container).strip()
            log = _docker("logs", "--tail", "2000", container)
            found = ", ".join(f"{name} {'yes' if text in log else 'no'}" for name, text in _MEDIA_LOG.items())
            notes += [f"media: {state}", f"media log: {found}"]
    except (OSError, ValueError, subprocess.SubprocessError):
        notes.append("media: unknown")
    return notes


def _docker(*arguments: str) -> str:
    result = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=60, check=True)
    return result.stdout + result.stderr


def observe(harness: dict, notes: list[str]) -> None:
    """Wrap the harness's command runner and its check recorder."""
    executor, runner = harness["SubprocessExecutor"], harness["AcceptanceRunner"]
    run, record = executor.run, runner._record
    starts = 0

    def observed_run(self, argv, **kwargs):
        nonlocal starts
        if argv[-2:] != [str(self.workspace / "infrastructure/deploy/concord-selfhost"), "up"]:
            return run(self, argv, **kwargs)
        starts += 1
        began = time.monotonic()
        result = run(self, argv, **kwargs)
        if result.returncode != 0:
            notes.append(f"up {starts} ended after {time.monotonic() - began:.0f} s "
                         f"with exit status {result.returncode}")
            try:
                controller = (self.workspace / _CONTROLLER).read_text(encoding="utf-8")
            except (OSError, ValueError):
                controller = ""
            notes.extend(describe(result.stdout, result.stderr, controller))
            notes.extend(media_state())
        return result

    def observed_record(self, stage, assertion, status, code="OK"):
        if status == "FAIL":
            notes.append(f"check: {stage} {assertion} {code}")
        return record(self, stage, assertion, status, code)

    executor.run, runner._record = observed_run, observed_record


def main(argv: list[str]) -> int:
    harness, destination, *arguments = argv
    trusted, notes = run_path(harness), []
    observe(trusted, notes)
    try:
        return trusted["main"](arguments)
    finally:
        # A note that can't be saved must not change the harness's own result.
        with suppress(OSError):
            Path(destination).write_text("".join(note + "\n" for note in notes), encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
