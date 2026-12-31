#!/usr/bin/env python3
"""Fail-closed validators for the #2505 self-host acceptance observations.

This module deliberately accepts projections, not raw Docker/Compose output.
Callers must discard environment and command output before invoking it.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
import errno
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import stat
import tarfile
import subprocess
import tempfile
import time
from typing import Any, NoReturn


_STARTUP_PHASES = frozenset({
    "startup_cp_build", "startup_cp_ready", "startup_mp_build", "startup_mp_ready",
    "startup_mp_liveness", "startup_mp_protocol", "startup_enforcement",
    "startup_postcheck", "startup_dependencies", "startup_remainder",
})
_MEDIA_BUILD_MARKER = "voice-enforcement-rollout: building the new media-plane image"
_MEDIA_BUILD_STEPS = {
    "RUN npm ci": "startup_mp_progress_npm_ci",
    "RUN npm run build": "startup_mp_progress_typescript",
    "RUN npm prune --omit=dev": "startup_mp_progress_prune",
}
_MEDIA_BUILD_EXPORT = "startup_mp_progress_export"
_MEDIA_BUILD_EXPORT_DONE = "startup_mp_progress_export_done"
_MEDIA_BUILD_PROGRESS_ASSERTIONS = frozenset(_MEDIA_BUILD_STEPS.values()) | {
    _MEDIA_BUILD_EXPORT, _MEDIA_BUILD_EXPORT_DONE,
}
_MEDIA_BUILD_LINE = re.compile(r"(?:media-plane )?#([1-9][0-9]{0,5}) ([^\r\n]+)")
_MEDIA_BUILDER_HEADER = re.compile(
    r"\[(?:media-plane )?builder ([1-9][0-9]?)/([1-9][0-9]?)\] "
    r"(RUN npm ci|RUN npm run build|RUN npm prune --omit=dev(?: +&& +[^\r\n]{1,512})?)"
)


def _controller_phase_context(output: str) -> str:
    """Project the last exact known controller marker into a finite label."""
    markers = {
        "voice-enforcement-rollout: building the new control-plane image": "startup_cp_build",
        "voice-enforcement-rollout: starting the control-plane in compatibility mode": "startup_cp_ready",
        _MEDIA_BUILD_MARKER: "startup_mp_build",
        "voice-enforcement-rollout: starting the new media-plane": "startup_mp_ready",
        "voice-enforcement-rollout: waiting for media-plane liveness": "startup_mp_liveness",
        "voice-enforcement-rollout: waiting for media-plane protocol 3 readiness": "startup_mp_protocol",
        "voice-enforcement-rollout: waiting for media-plane protocol 4 transport capability": "startup_mp_protocol",
        "voice-enforcement-rollout: activating durable enforcement": "startup_enforcement",
        "voice-enforcement-rollout: completed": "startup_postcheck",
    }
    prefixes = {
        "rebuild: starting the voice services' dependencies: ": "startup_dependencies",
        "rebuild: starting the remaining services: ": "startup_remainder",
    }
    services = {"control-plane", "media-plane", "ops-agent", "coturn",
                "postgres", "redis", "nats", "minio"}
    context = "selected_stack"
    for line in output.splitlines():
        if line in markers:
            context = markers[line]
        else:
            for prefix, assertion in prefixes.items():
                if line.startswith(prefix):
                    names = line[len(prefix):].split()
                    if names and all(name in services for name in names):
                        context = assertion
    return context


def _media_build_progress(output: str) -> str | None:
    """Project the last complete, recognized BuildKit line from the media build."""
    marker = re.search(rf"^{re.escape(_MEDIA_BUILD_MARKER)}\n", output, re.MULTILINE)
    if marker is None or len(output) - marker.end() > 65536:
        return None
    tail = output[marker.end():]
    if len(tail.encode("utf-8", errors="replace")) > 65536:
        return None
    complete = tail.rpartition("\n")[0]
    lines = complete.split("\n")
    if (_MEDIA_BUILD_MARKER in lines
            or _controller_phase_context(f"{_MEDIA_BUILD_MARKER}\n{complete}") != "startup_mp_build"):
        return None

    progress = None
    export_step = None
    for line in lines:
        match = _MEDIA_BUILD_LINE.fullmatch(line)
        if match is None:
            continue
        step, message = match.groups()
        if message == "exporting to image":
            if export_step is not None and export_step != step:
                return None
            export_step = step
            progress = _MEDIA_BUILD_EXPORT
        elif step == export_step and re.fullmatch(r"DONE [0-9]+(?:\.[0-9]+)?s", message):
            progress = _MEDIA_BUILD_EXPORT_DONE
        else:
            header = _MEDIA_BUILDER_HEADER.fullmatch(message)
            if header and int(header[1]) <= int(header[2]):
                instruction = header[3].partition("&&")[0].rstrip()
                progress = _MEDIA_BUILD_STEPS[instruction]
    return progress


def _validated_media_build_progress(phase: str | None, progress: Any) -> str | None:
    if phase == "startup_mp_build" and isinstance(progress, str) and progress in _MEDIA_BUILD_PROGRESS_ASSERTIONS:
        return progress
    return None


def _created_media_daemon_context(error: Any) -> str:
    """Classify bounded owned State.Error without exporting its private text."""
    fallback = "startup_mp_created"
    if type(error) is not str:
        return "startup_mp_diag_invalid"
    try:
        size = len(error.encode("utf-8"))
    except UnicodeEncodeError:
        return "startup_mp_diag_invalid"
    if size > 4096:
        return "startup_mp_diag_limit"
    if not error or not error.isprintable():
        return fallback

    # Quoted paths/commands are opaque, and malformed quoting is not a cause.
    unquoted = []
    quote = None
    escaped = False
    for char in error:
        if quote is not None:
            unquoted.append(" ")
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
            unquoted.append(" ")
        else:
            unquoted.append(char)
    if quote is not None:
        return fallback
    visible = "".join(unquoted)
    causes = {"permission denied": "permission", "operation not permitted": "permission",
              "cannot allocate memory": "resource", "resource temporarily unavailable": "resource",
              "no space left on device": "resource", "too many open files": "resource",
              "port is already allocated": "bind", "address already in use": "bind",
              "executable file not found in $PATH": "oci"}
    families = {family for reason, family in causes.items() if reason in visible}
    if len(families) > 1:
        return fallback

    network_prefix = ("failed to set up container networking: driver failed programming "
                      "external connectivity on endpoint concordvoice-media-plane ")
    network_pattern = re.escape(network_prefix) + r"\([0-9a-f]{64}\): "
    bound = re.fullmatch(network_pattern +
                         r"Bind for (\[[0-9A-Fa-f:.]+\]|[0-9.]+):"
                         r"([0-9]{1,5}) failed: port is already allocated", error)
    if bound is not None:
        try:
            ipaddress.ip_address(bound[1].strip("[]"))
        except ValueError:
            return fallback
        if 1 <= int(bound[2]) <= 65535:
            return "startup_mp_daemon_bind"
        return fallback

    # Moby 28's PortBinding.String prints populated numeric IP/port tuples.
    address_pattern = r"(?:\[[0-9A-Fa-f:.]+\]|[0-9.]+)"
    port_pattern = r"[1-9][0-9]{0,4}"
    modern = re.fullmatch(
        network_pattern + r"failed to bind host port(?: (?P<chosen>" + port_pattern + r"))? for "
        r"(?P<host>" + address_pattern + r"):(?P<start>" + port_pattern + r")"
        r"(?:-(?P<end>" + port_pattern + r"))?:"
        r"(?P<container>" + address_pattern + r"):(?P<target>" + port_pattern + r")"
        r"/(?:tcp|udp): address already in use", error)
    if modern is not None:
        for name in ("host", "container"):
            address = modern[name]
            try:
                parsed = ipaddress.ip_address(address.strip("[]"))
            except ValueError:
                return fallback
            if (parsed.version == 6) != address.startswith("["):
                return fallback
        start, target = int(modern["start"]), int(modern["target"])
        end = int(modern["end"]) if modern["end"] is not None else start
        if not (1 <= start <= end <= 65535 and 1 <= target <= 65535):
            return fallback
        if modern["chosen"] is not None and not start <= int(modern["chosen"]) <= end:
            return fallback
        return "startup_mp_daemon_bind"

    operation = ("OCI runtime create failed: runc create failed: unable to start "
                 "container process: error during container init: ")
    prefixes = ("failed to create task for container: failed to create shim task: " + operation,
                operation)
    prefix = next((item for item in prefixes if error.startswith(item)), None)
    if prefix is None:
        return fallback
    body = error[len(prefix):]
    for reason, family in causes.items():
        terminal = ": " + reason + ": unknown"
        if (family in {"permission", "resource"} and visible.endswith(terminal)
                and body.endswith(terminal) and body[:-len(terminal)].strip()):
            return "startup_mp_daemon_" + family
    if re.fullmatch(r'exec: "(?:[^"\\]|\\.)+": executable file not found in \$PATH: unknown', body):
        return "startup_mp_daemon_oci"
    return fallback


class AcceptanceError(Exception):
    """A fixed, non-sensitive acceptance failure identifier."""

    def __init__(self, code: str, returncode: int | None = None,
                 service: str | None = None, startup_phase: str | None = None,
                 media_build_progress: str | None = None):
        self.code = code
        self.returncode = returncode
        self.service = service
        self.startup_phase = (startup_phase if isinstance(startup_phase, str)
                              and startup_phase in _STARTUP_PHASES else None)
        self.media_build_progress = _validated_media_build_progress(self.startup_phase, media_build_progress)
        super().__init__(code)


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    startup_phase: str | None = None
    media_build_progress: str | None = None


def _installer_failure_context(result: CommandResult) -> str:
    """Recognize plain fixed guard lines; keep private installer output local."""
    fallback = "port_posture"
    if not isinstance(result.stdout, str) or not isinstance(result.stderr, str):
        return fallback
    try:
        size = len(result.stdout.encode("utf-8")) + len(result.stderr.encode("utf-8"))
    except UnicodeEncodeError:
        return fallback
    if size > 8192:
        return fallback
    for output in (result.stdout, result.stderr):
        # The shipped installer colors ancillary status messages. Remove only
        # its exact SGR tokens for validation, never for guard-line matching.
        plain = re.sub(r"\x1b\[(?:0;31|0;32|1;33|0;34|0)m", "", output)
        if any(char != "\n" and not char.isprintable() for char in plain):
            return fallback
    guards = {
        "installer: UDP socket inventory unavailable or unparseable": "installer_udp_inventory",
        "installer: required UDP ports already in use": "installer_udp_busy",
        "selfhost-storage: existing installation refused": "installer_existing_installation",
        "selfhost-storage: installation discovery unavailable": "installer_discovery_unavailable",
    }
    contexts = {guards[line] for line in result.stderr.split("\n") if line in guards}
    return next(iter(contexts)) if len(contexts) == 1 else fallback


_LEGACY_INSTALLER_PREFLIGHT_CHECKS = ("os", "docker", "resources", "logrotate", "ports")
_INSTALLER_PREFLIGHT_CHECKS = ("os", "docker", "resources", "logrotate", "nats", "ports")
_ATTESTED_RENDER_DIAGNOSTICS = {"installer_timeout", "tls_provision_command", "tls_provision_timeout"} | {
    f"installer_preflight_{name}" for name in _INSTALLER_PREFLIGHT_CHECKS
}


def _installer_preflight_failure_context(result: CommandResult) -> str | None:
    """Project a single failed check from a subsequent read-only observation."""
    if result.returncode != 2 or len(result.stdout) > 512:
        return None
    try:
        report = _unique_json(result.stdout.encode("utf-8"))
    except (AcceptanceError, ValueError):
        return None
    if (not isinstance(report, dict) or report.keys() != {"schema", "checks", "ok"}
            or type(report["schema"]) is not int or report["schema"] != 1 or report["ok"] is not False):
        return None
    checks = report["checks"]
    if not isinstance(checks, list):
        return None
    # The previous archive can still ship the five-check installer.
    expected = (_LEGACY_INSTALLER_PREFLIGHT_CHECKS if len(checks) == len(_LEGACY_INSTALLER_PREFLIGHT_CHECKS)
                else _INSTALLER_PREFLIGHT_CHECKS)
    if len(checks) != len(expected):
        return None
    failed = []
    for name, check in zip(expected, checks):
        if (not isinstance(check, dict) or check.keys() != {"name", "ok"}
                or check["name"] != name or type(check["ok"]) is not bool):
            return None
        if check["ok"] is False:
            failed.append(name)
    return f"installer_preflight_{failed[0]}" if len(failed) == 1 else None


class SubprocessExecutor:
    """Run bounded child commands with a small, clean environment."""

    def __init__(self, workspace: Path):
        self.workspace = workspace
        self.docker_config: Path | None = None

    def run(self, argv: list[str], *, timeout: int | float,
            input_text: str | None = None) -> CommandResult:
        env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR")
               if key in os.environ}
        if self.docker_config is not None:
            env["DOCKER_CONFIG"] = str(self.docker_config)
        # The server-version contract distinguishes LF from CRLF. Text-mode
        # universal newline translation would admit a malformed real response.
        docker_server_query = argv == ["docker", "version", "--format", "{{.Server.Version}}"]
        child_input = input_text.encode("utf-8") if docker_server_query and input_text is not None else input_text
        # The archive switch and the rollback rename the workspace itself, so a
        # rename that starts inside it has no working directory left.
        cwd = self.workspace.parent if argv[:3] == ["mv", "-T", "--"] else self.workspace
        try:
            child = subprocess.Popen(argv, cwd=cwd, env=env,
                                     stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=not docker_server_query, start_new_session=True)
            stdout, stderr = child.communicate(input=child_input, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            # Wrappers launch foreground descendants. End their owned process
            # group before returning; this cannot undo Docker-daemon work.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                # The process group already exited, so nothing is left to kill.
                pass
            except OSError as error:
                raise AcceptanceError("COMMAND_FAILED", 124) from error
            try:
                child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                child.stdout.close()
                child.stderr.close()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired as error:
                    raise AcceptanceError("COMMAND_FAILED", 124) from error
            # Partial output remains private; callers never serialize it.
            def private_text(value: str | bytes | None) -> str:
                if isinstance(value, bytes):
                    return value[:65536].decode("utf-8", errors="replace")
                return value[:65536] if isinstance(value, str) else ""
            full_stdout = (exc.stdout.decode("utf-8", errors="replace")
                           if isinstance(exc.stdout, bytes) else exc.stdout or "")
            phase = _controller_phase_context(full_stdout)
            return CommandResult(124, private_text(exc.stdout), private_text(exc.stderr),
                                 phase if phase in _STARTUP_PHASES else None,
                                 _media_build_progress(full_stdout) if phase == "startup_mp_build" else None)
        except (OSError, ValueError) as exc:
            raise AcceptanceError("COMMAND_FAILED", 127) from exc
        if docker_server_query:
            stdout = stdout.decode("utf-8", errors="replace")
            stderr = stderr.decode("utf-8", errors="replace")
        return CommandResult(child.returncode, stdout, stderr)


@dataclass(frozen=True, order=True)
class Binding:
    service: str
    host_ip: str
    published: int
    target: int
    protocol: str


# Preserve the actual executor type independently of the injectable CLI factory.
_SUBPROCESS_EXECUTOR_TYPE = SubprocessExecutor


_SELECTED = frozenset({
    "postgres", "redis", "nats", "coturn", "minio", "ops-agent",
    "control-plane", "media-plane",
})
_PUBLIC_SELECTED = _SELECTED - {"ops-agent"}
_STARTUP_DEPENDENCIES = frozenset({"postgres", "redis", "nats"})
_ATTESTED_DEPENDENCY_DIAGNOSTICS = {
    "startup_dependencies_absent", "startup_dependencies_partial",
    "startup_dependencies_multiple_not_ready", "startup_dependencies_diag_unavailable",
} | {f"startup_dependencies_{service}_not_ready" for service in _STARTUP_DEPENDENCIES}
_ATTESTED_OBSERVE_DIAGNOSTICS = _ATTESTED_DEPENDENCY_DIAGNOSTICS | _MEDIA_BUILD_PROGRESS_ASSERTIONS
_NO_PORTS = frozenset({"postgres", "redis", "nats", "minio", "ops-agent"})
_HEALTHY = frozenset({"postgres", "redis", "nats", "coturn", "control-plane", "media-plane"})
_LIVE_STATE_ASSERTIONS = {
    "postgres": "live_postgres_state", "redis": "live_redis_state",
    "nats": "live_nats_state", "coturn": "live_coturn_state",
    "minio": "live_minio_state", "ops-agent": "live_ops_agent_state",
    "control-plane": "live_control_plane_state", "media-plane": "live_media_plane_state",
}
_PORT_RE = re.compile(r"^([0-9]{1,5})(?:-([0-9]{1,5}))?$")
_PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_VOLUME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")
_CONTAINER_STATES = frozenset({"created", "running", "paused", "restarting",
                               "removing", "exited", "dead"})
_HEALTH_STATES = frozenset({"none", "starting", "healthy", "unhealthy"})
_SHA_RE = re.compile(r"^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
_RUN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$")


def _fail(code: str, returncode: int | None = None) -> NoReturn:
    raise AcceptanceError(code, returncode)


def _mapping(value: Any, code: str, required: set[str] | None = None,
             allowed: set[str] | None = None) -> dict:
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        _fail(code)
    if required is not None and not required.issubset(value):
        _fail(code)
    if allowed is not None and not set(value).issubset(allowed):
        _fail(code)
    return value


def _int_port(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        _fail("RENDERED_PORT_INVALID")
    return value


def _expand(value: Any, code: str) -> tuple[int, ...]:
    if type(value) is int:
        start = end = value
    elif isinstance(value, str):
        match = _PORT_RE.fullmatch(value)
        if not match:
            _fail(code)
        start = int(match.group(1))
        end = int(match.group(2) or match.group(1))
    else:
        _fail(code)
    if not 1 <= start <= end <= 65535 or end - start > 4095:
        _fail(code)
    return tuple(range(start, end + 1))


def _required_bindings() -> set[Binding]:
    expected = {
        Binding("control-plane", "127.0.0.1", 8080, 8080, "tcp"),
        Binding("media-plane", "127.0.0.1", 3000, 3000, "tcp"),
        Binding("coturn", "0.0.0.0", 3478, 3478, "tcp"),
        Binding("coturn", "0.0.0.0", 3478, 3478, "udp"),
        Binding("coturn", "0.0.0.0", 5349, 5349, "tcp"),
    }
    expected.update(Binding("media-plane", "0.0.0.0", port, port, "udp")
                    for port in range(40000, 42000))
    expected.update(Binding("coturn", "0.0.0.0", port, port, "udp")
                    for port in range(49152, 49253))
    return expected


def _active_services(model: dict, project: str, *, public_bundle: bool = False) -> dict:
    _mapping(model, "RENDERED_MODEL_INVALID", {"services"})
    if not isinstance(project, str) or not _PROJECT_RE.fullmatch(project):
        _fail("RENDERED_IDENTITY_INVALID")
    if model.get("name") != project:
        _fail("RENDERED_IDENTITY_INVALID")
    services = model["services"]
    if not isinstance(services, dict) or any(not isinstance(k, str) for k in services):
        _fail("RENDERED_SERVICE_SET_INVALID")
    active = {}
    for name, cfg in services.items():
        _mapping(cfg, "RENDERED_SERVICE_INVALID")
        profiles = cfg.get("profiles", [])
        if not isinstance(profiles, list) or any(not isinstance(p, str) for p in profiles):
            _fail("RENDERED_SERVICE_INVALID")
        # The acceptance render selects the services profile. Declared tools in
        # other profiles are intentionally outside this selected model.
        if profiles and "services" not in profiles:
            continue
        active[name] = cfg
    if type(public_bundle) is not bool:
        _fail("RENDERED_SERVICE_SET_INVALID")
    selected = _PUBLIC_SELECTED if public_bundle else _SELECTED
    if set(active) != selected:
        _fail("RENDERED_SERVICE_SET_INVALID")
    return active


def _rendered_mounts(service: str, cfg: dict) -> None:
    volumes = cfg.get("volumes", [])
    if not isinstance(volumes, list):
        _fail("RENDERED_MOUNT_INVALID")
    if service == "coturn":
        if any(not isinstance(mount, dict) for mount in volumes):
            _fail("RENDERED_MOUNT_INVALID")
        cert_mounts = [mount for mount in volumes
                       if mount.get("target") == "/etc/coturn/certs"]
        if len(cert_mounts) != 1:
            _fail("RENDERED_MOUNT_INVALID")
        mount = _mapping(cert_mounts[0], "RENDERED_MOUNT_INVALID",
                         {"type", "source", "target", "read_only"})
        if (mount["type"] != "bind" or mount["source"] != "/opt/concord/certs/coturn"
                or mount["target"] != "/etc/coturn/certs" or mount["read_only"] is not True):
            _fail("RENDERED_MOUNT_INVALID")
    elif any(not isinstance(v, dict) for v in volumes):
        _fail("RENDERED_MOUNT_INVALID")


def _rendered_bindings(active: dict) -> set[Binding]:
    found: set[Binding] = set()
    raw_count = 0
    for service, cfg in active.items():
        _rendered_mounts(service, cfg)
        ports = cfg.get("ports", [])
        if not isinstance(ports, list):
            _fail("RENDERED_PORT_INVALID")
        raw_count += len(ports)
        if service in _NO_PORTS and ports:
            _fail("RENDERED_PORT_EXTRA")
        for item in ports:
            item = _mapping(item, "RENDERED_PORT_INVALID", {"target", "protocol"},
                            {"target", "published", "protocol", "host_ip", "mode", "name", "app_protocol"})
            protocol = item["protocol"]
            if protocol not in ("tcp", "udp"):
                _fail("RENDERED_PORT_INVALID")
            targets = _expand(item["target"], "RENDERED_PORT_INVALID")
            published_value = item.get("published")
            if published_value is None:
                _fail("RENDERED_PORT_INVALID")
            published = _expand(published_value, "RENDERED_PORT_INVALID")
            if len(targets) != len(published):
                _fail("RENDERED_PORT_INVALID")
            address = item.get("host_ip", "")
            if address == "":
                address = "0.0.0.0"
            if not isinstance(address, str) or address not in ("0.0.0.0", "127.0.0.1", "::", "::1"):
                _fail("RENDERED_PORT_INVALID")
            if address in ("::", "::1"):
                # The selected configuration is expected to declare wildcard
                # ports; IPv6 parity is assessed from live observations.
                _fail("RENDERED_PORT_EXTRA")
            for target, pub in zip(targets, published):
                if target != pub:
                    _fail("RENDERED_PORT_INVALID")
                binding = Binding(service, address, pub, target, protocol)
                if binding in found:
                    _fail("RENDERED_PORT_EXTRA")
                found.add(binding)
    expected = _required_bindings()
    if found - expected:
        _fail("RENDERED_PORT_EXTRA")
    if expected - found:
        _fail("RENDERED_PORT_MISSING")
    return found


def validate_rendered(model: dict, project: str, *, public_bundle: bool = False) -> set[Binding]:
    """Validate the active services profile and its exact external bindings."""
    active = _active_services(model, project, public_bundle=public_bundle)
    return _rendered_bindings(active)


def _live_mounts(service: str, mounts: Any) -> None:
    if not isinstance(mounts, list):
        _fail("LIVE_MOUNT_INVALID")
    if service == "coturn":
        if any(not isinstance(mount, dict) for mount in mounts):
            _fail("LIVE_MOUNT_INVALID")
        cert_mounts = [mount for mount in mounts
                       if mount.get("target") == "/etc/coturn/certs"]
        if len(cert_mounts) != 1:
            _fail("LIVE_MOUNT_INVALID")
        mount = _mapping(cert_mounts[0], "LIVE_MOUNT_INVALID",
                         {"type", "source", "target", "read_only"})
        if (mount["type"] != "bind" or mount["source"] != "/opt/concord/certs/coturn"
                or mount["target"] != "/etc/coturn/certs" or mount["read_only"] is not True):
            _fail("LIVE_MOUNT_INVALID")


def validate_live(containers: list[dict], project: str, rendered: dict,
                  *, public_bundle: bool = False) -> dict:
    """Validate bounded same-project container observations against rendering."""
    expected = validate_rendered(rendered, project, public_bundle=public_bundle)
    active_services = _active_services(rendered, project, public_bundle=public_bundle)
    expected_names = {}
    for service, cfg in active_services.items():
        configured_name = cfg.get("container_name")
        if configured_name is None:
            expected_names[service] = f"/{project}-{service}-1"
        elif isinstance(configured_name, str) and configured_name and len(configured_name) <= 255:
            expected_names[service] = "/" + configured_name.lstrip("/")
        else:
            _fail("RENDERED_IDENTITY_INVALID")
    if not isinstance(containers, list) or not isinstance(project, str) or not _PROJECT_RE.fullmatch(project):
        _fail("LIVE_IDENTITY_INVALID")
    by_service: dict[str, dict] = {}
    ids: set[str] = set()
    ports: set[Binding] = set()
    for raw in containers:
        item = _mapping(raw, "LIVE_IDENTITY_INVALID",
                        {"id", "name", "service", "project", "image", "state", "health",
                         "exit_code", "ports", "mounts"},
                        {"id", "name", "service", "project", "image", "state", "health",
                         "exit_code", "ports", "mounts"})
        ident, name, service = item["id"], item["name"], item["service"]
        if (not isinstance(ident, str) or not _ID_RE.fullmatch(ident) or ident in ids
                or item["project"] != project):
            _fail("LIVE_IDENTITY_INVALID")
        ids.add(ident)
        if not isinstance(service, str) or service not in active_services:
            _fail("LIVE_SERVICE_SET_INVALID")
        if service in by_service:
            _fail("LIVE_IDENTITY_INVALID")
        if not isinstance(name, str) or name != expected_names[service]:
            _fail("LIVE_IDENTITY_INVALID")
        if not isinstance(item["image"], str) or not item["image"] or len(item["image"]) > 255:
            _fail("LIVE_IDENTITY_INVALID")
        by_service[service] = item
        _live_mounts(service, item["mounts"])
        raw_ports = item["ports"]
        if not isinstance(raw_ports, list):
            _fail("LIVE_PORT_EXTRA")
        for port in raw_ports:
            port = _mapping(port, "LIVE_PORT_EXTRA", {"target", "published", "protocol", "host_ip"},
                            {"target", "published", "protocol", "host_ip"})
            target, published, protocol, address = (port["target"], port["published"],
                                                       port["protocol"], port["host_ip"])
            if (type(target) is not int or not 1 <= target <= 65535
                    or type(published) is not int or not 1 <= published <= 65535
                    or protocol not in ("tcp", "udp")
                    or address not in ("0.0.0.0", "127.0.0.1", "::")):
                _fail("LIVE_PORT_EXTRA")
            binding = Binding(service, address, published, target, protocol)
            if binding in ports:
                _fail("LIVE_PORT_EXTRA")
            ports.add(binding)
    if set(by_service) != set(active_services):
        _fail("LIVE_SERVICE_SET_INVALID")
    # Required wildcard publications must be complete on IPv4. IPv6 is only
    # admitted as a complete parity set for wildcard bindings; management ports
    # are strictly IPv4 loopback and cannot appear on IPv6.
    expected_ipv4 = {b for b in expected if b.host_ip != "0.0.0.0"}
    expected_wildcard = {b for b in expected if b.host_ip == "0.0.0.0"}
    actual_ipv4 = {b for b in ports if b.host_ip != "::"}
    actual_ipv6 = {Binding(b.service, "0.0.0.0", b.published, b.target, b.protocol)
                   for b in ports if b.host_ip == "::"}
    if actual_ipv4 - (expected_ipv4 | expected_wildcard):
        _fail("LIVE_PORT_EXTRA")
    if actual_ipv4 != expected_ipv4 | expected_wildcard:
        _fail("LIVE_PORT_MISSING")
    if actual_ipv6 - expected_wildcard:
        _fail("LIVE_PORT_EXTRA")
    if actual_ipv6 and actual_ipv6 != expected_wildcard:
        _fail("LIVE_PORT_MISSING")
    # Structural failures and every other service must fail before a caller
    # considers waiting for coturn's initial healthcheck to finish.
    for service in sorted(by_service, key=lambda name: name == "coturn"):
        item = by_service[service]
        state, health, code = item["state"], item["health"], item["exit_code"]
        if service in _HEALTHY:
            if state != "running" or health != "healthy" or code is not None:
                raise AcceptanceError("LIVE_STATE_INVALID", service=service)
        elif service == "minio":
            if state != "running" or health != "none" or code is not None:
                raise AcceptanceError("LIVE_STATE_INVALID", service=service)
        elif service == "ops-agent":
            if state != "exited" or health != "none" or type(code) is not int or code != 0:
                raise AcceptanceError("LIVE_STATE_INVALID", service=service)
    return {"status": "PASS", "bindings": [asdict(b) for b in sorted(ports)]}


_EVIDENCE_KEYS = {"schema", "candidate_sha", "run_id", "runner_os", "tool_versions",
                  "local_only", "checks", "public_checks"}
_RUNNER_OS = {"ubuntu-24.04"}
_TOOL_KEYS = {"docker", "compose"}
_STAGES = {"host", "tools", "render", "observe", "lifecycle", "privacy"}
_ASSERTIONS = set(_LIVE_STATE_ASSERTIONS.values()) | {"host_floors", "host_capacity", "tool_versions", "selected_stack", "port_posture",
               "live_coturn_starting", "live_coturn_unhealthy",
               "live_coturn_not_running", "live_coturn_health_invalid",
               "coturn_mount", "disabled_agent", "local_only", "data_survives_restart",
               "plain_down_preserves_volumes", "stopped_health", "evidence_safety",
               "delivered_tls_metadata", "served_tls_leaf", "nginx_vhost",
               "nginx_config", "nginx_service", "nginx_service_enable",
               "nginx_service_start", "nginx_service_active", "nginx_service_reload",
               "installer_udp_inventory", "installer_udp_busy",
               "installer_existing_installation", "installer_discovery_unavailable",
               "startup_dependencies",
               "startup_cp_build", "startup_cp_ready", "startup_mp_build",
               "startup_mp_ready", "startup_mp_liveness", "startup_mp_protocol",
               "startup_mp_oom", "startup_mp_unhealthy", "startup_mp_restarting",
               "startup_mp_exited", "startup_mp_created", "startup_mp_running",
               "startup_mp_daemon_bind", "startup_mp_daemon_permission",
               "startup_mp_daemon_resource", "startup_mp_daemon_oci",
               "startup_mp_log_permission", "startup_mp_log_readonly",
               "startup_mp_log_missing_file", "startup_mp_log_missing_module",
               "startup_mp_log_native_load", "startup_mp_log_memory",
               "startup_mp_log_resource",
               "startup_mp_diag_timeout", "startup_mp_diag_missing",
               "startup_mp_diag_daemon", "startup_mp_diag_command",
               "startup_mp_diag_limit", "startup_mp_diag_invalid",
               "startup_mp_diag_identity", "startup_mp_diag_unavailable",
               "startup_enforcement", "startup_remainder",
               "startup_postcheck", "startup_timeout"} | _ATTESTED_RENDER_DIAGNOSTICS | _ATTESTED_OBSERVE_DIAGNOSTICS
_STATUSES = {"PASS", "FAIL", "BLOCKED", "UNVERIFIED"}
_CODES = {"OK", "HOST_FLOOR_INVALID", "HOST_CAPACITY_INVALID", "TOOL_VERSION_INVALID", "RENDER_INVALID",
          "RENDERED_MODEL_INVALID", "RENDERED_IDENTITY_INVALID",
          "RENDERED_SERVICE_INVALID", "RENDERED_SERVICE_SET_INVALID",
          "RENDERED_PORT_MISSING", "RENDERED_PORT_EXTRA", "RENDERED_PORT_INVALID",
          "RENDERED_MOUNT_INVALID", "LIVE_IDENTITY_INVALID", "LIVE_SERVICE_SET_INVALID",
          "LIVE_STATE_INVALID", "LIVE_PORT_MISSING", "LIVE_PORT_EXTRA", "LIVE_MOUNT_INVALID",
          "EVIDENCE_INVALID", "EVIDENCE_PATH_INVALID", "DATA_SURVIVAL_INVALID",
          "DOWN_PRESERVATION_INVALID", "LOCAL_ONLY_INVALID", "COMMAND_FAILED",
          "GUARD_INSTALL_INVALID", "GUARD_LOG_INVALID", "GUARD_TLS_INVALID",
          "LIFECYCLE_HEALTH_INVALID", "LIFECYCLE_UNKNOWN_INVALID",
          "LIFECYCLE_LOGS_INVALID", "TLS_LEAF_INVALID", "ROUTE_INVALID",
          "HOST_PREREQUISITES_FAILED"}
_CODES.add("BUNDLE_IDENTITY_INVALID")
_BUNDLE_KEYS = {"schema", "alpha_sha", "public_sha", "bundle_sha256", "staging",
                "run_id", "archive_path", "manifest_path"}
_BUNDLE_EVIDENCE_KEYS = (_EVIDENCE_KEYS - {"candidate_sha"}) | {
    "alpha_sha", "public_sha", "bundle_sha256", "staging"}
_ATTESTED_IDENTITY_SCHEMA = "selfhost-bundle-identity/v2"
_ATTESTED_EVIDENCE_SCHEMA = "selfhost-bundle-acceptance/v3"
_ATTESTED_ARTIFACTS = {
    "archive_path": "bundle_sha256",
    "manifest_path": "manifest_sha256",
    "sums_path": "sums_sha256",
    "sbom_path": "sbom_sha256",
}
_ATTESTED_RUN_KEYS = {"build_run_id", "build_run_attempt", "artifact_id",
                      "acceptance_run_id", "acceptance_run_attempt"}
_ATTESTED_CLAIM_KEYS = ({"tag", "version", "source_sha", "acceptance_sha"}
                        | _ATTESTED_RUN_KEYS | set(_ATTESTED_ARTIFACTS.values()))
_ATTESTED_IDENTITY_KEYS = {"schema"} | _ATTESTED_CLAIM_KEYS | set(_ATTESTED_ARTIFACTS)
_ATTESTED_EVIDENCE_KEYS = (_EVIDENCE_KEYS - {"candidate_sha", "run_id"}) | _ATTESTED_CLAIM_KEYS
_ATTESTED_SUCCESS_CHECKS = Counter({
    ("host", "host_floors"): 2,
    ("tools", "tool_versions"): 1,
    ("render", "evidence_safety"): 1,
    ("render", "port_posture"): 1,
    ("render", "coturn_mount"): 2,
    ("render", "host_capacity"): 1,
    ("render", "local_only"): 2,
    ("observe", "selected_stack"): 1,
    ("observe", "port_posture"): 1,
    ("observe", "coturn_mount"): 1,
    ("observe", "disabled_agent"): 1,
    ("observe", "delivered_tls_metadata"): 1,
    ("observe", "served_tls_leaf"): 1,
    ("observe", "local_only"): 1,
    ("lifecycle", "selected_stack"): 2,
    ("lifecycle", "evidence_safety"): 3,
    ("lifecycle", "stopped_health"): 1,
    ("lifecycle", "data_survives_restart"): 2,
    ("lifecycle", "plain_down_preserves_volumes"): 1,
    ("privacy", "evidence_safety"): 2,
})
_LEGACY_RELEASE_VERSION = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
_ATTESTED_RELEASE_VERSION_RE = re.compile(_LEGACY_RELEASE_VERSION + r"(?:-beta\.[1-9][0-9]*)?")
_LEGACY_RELEASE_VERSION_RE = re.compile(_LEGACY_RELEASE_VERSION)

# Control-plane database roles (#220). A release that ships the helper gates
# `up` until root has prepared the owner secret files; its runtime login role
# must hold no elevated attribute and no DDL right.
_DB_ROLES_HELPER = "infrastructure/deploy/selfhost-db-roles.sh"
_DB_ROLES_MARKER = "owner-password-in-secret-file"
# database.RuntimeRoleNames("concord"): the self-host database's runtime login role.
_RUNTIME_LOGIN_ROLE = "concord_app_7a039460d488c46aab1a70265bf960d0"
_DB_SECRET_FILES = ("/etc/concord-db/secrets/owner-password", "/etc/concord-db/secrets/owner-pgpass")
_DB_SECRET_OWNERS = ("70", "10006")
_INSTALL_ENV_NAME = ".env"
_NATS_CREDENTIALS_HELPER = "infrastructure/deploy/selfhost-nats-credentials.sh"
_NATS_KEYS_HELPER = "infrastructure/deploy/selfhost-nats-keys.py"
# The `\du` attributes: Superuser, Create role, Create DB, Replication, Bypass RLS,
# then LOGIN, which the runtime login role must keep.
_RUNTIME_ROLE_ATTRIBUTES_SQL = (
    "SELECT concat_ws('|', rolsuper, rolcreaterole, rolcreatedb, rolreplication, "
    "rolbypassrls, rolcanlogin) FROM pg_roles WHERE rolname = '" + _RUNTIME_LOGIN_ROLE + "';")
_RUNTIME_ROLE_ATTRIBUTES = "f|f|f|f|f|t"
# The password arrives on stdin; neither it nor a verifier is ever an argument.
_RUNTIME_DDL_PROBE = (
    'IFS= read -r PGPASSWORD && export PGPASSWORD && exec psql -h 127.0.0.1 -U "$1" -d concord '
    '-X -v ON_ERROR_STOP=1 -v VERBOSITY=verbose '
    '-c "CREATE TABLE selfhost_acceptance_ddl_probe (id integer)"')
_INSUFFICIENT_PRIVILEGE = re.compile(r"^ERROR:\s+42501:", re.MULTILINE)
_ASSERTIONS |= {"db_role_secrets", "runtime_role_attributes", "runtime_role_ddl_refused"}
_CODES |= {"DB_ROLES_INVALID", "UPGRADE_INVALID"}
_ATTESTED_SUCCESS_CHECKS = _ATTESTED_SUCCESS_CHECKS + Counter({
    ("render", "db_role_secrets"): 1,
    ("render", "nats_credentials"): 1,
    ("observe", "runtime_role_attributes"): 1,
    ("observe", "runtime_role_ddl_refused"): 1,
})

# Upgrade lane (#220): the previous release is installed, seeded and backed up,
# then replaced by the candidate through the archive update procedure.
_UPGRADE_EVIDENCE_SCHEMA = "selfhost-upgrade-acceptance/v1"
_UPGRADE_PREVIOUS_KEYS = {"previous_tag", "previous_source_sha", "previous_bundle_sha256",
                          "previous_build_run_id"}
_UPGRADE_EVIDENCE_KEYS = _ATTESTED_EVIDENCE_KEYS | _UPGRADE_PREVIOUS_KEYS
# The upgrade lane installs, updates and restores, so it gets its own budget.
# The guest runner's outer limit for this lane is 242 minutes.
_UPGRADE_RUN_TIMEOUT = 240 * 60
_UPGRADE_RESTORE_TIMEOUT = 30 * 60
_STAGES = _STAGES | {"upgrade"}
_UPGRADE_ASSERTIONS = ("previous_install", "previous_seeded", "pre_upgrade_backup", "archive_switch",
                       "nats_credentials", "db_role_secrets", "candidate_started", "data_preserved", "runtime_role_attributes",
                       "runtime_role_ddl_refused", "env_marker", "secret_files", "rerun_unchanged",
                       "rollback")
_ASSERTIONS |= set(_UPGRADE_ASSERTIONS)
# A failed stop, down or status call in the lifecycle or upgrade stage gets one
# diagnostic row ahead of the failing assertion: wrapper_<verb>_<cause>. The
# cause is `timeout`, a known controller prefix of the last stderr line, or
# `other`, so the receipt says where the command refused without its output.
_WRAPPER_DIAGNOSTIC_VERBS = ("stop", "down", "status")
_WRAPPER_REFUSAL_PREFIXES = (
    "activity-history", "control-plane-bluegreen", "managed-core", "managed-egress", "media-bluegreen",
    "media-legacy", "media-shared-listeners", "privacy-defaults", "redis-managed", "selfhost-db-roles",
    "selfhost-posture", "selfhost-proxy", "selfhost-storage", "selfhost-tls", "stop", "turn-managed",
    "voice-enforcement-rollout", "wait-healthy")
# A command whose exit status the harness could not use: it could not start, its
# output could not be decoded, or the run deadline passed while it ran. The cause
# names which, from the exception class, errno and status alone, never from a path
# or message.
_UNSTARTED_CAUSES = {"launch_missing", "launch_denied", "launch_notdir", "launch_oserror",
                     "output_undecodable", "run_deadline", "unstarted_other"}
_WRAPPER_REFUSAL_CAUSES = ({prefix.replace("-", "_") for prefix in _WRAPPER_REFUSAL_PREFIXES}
                           | {"docker_daemon", "compose", "other", "timeout"} | _UNSTARTED_CAUSES)
_WRAPPER_DIAGNOSTICS = {f"wrapper_{verb}_{cause}"
                        for verb in _WRAPPER_DIAGNOSTIC_VERBS for cause in _WRAPPER_REFUSAL_CAUSES}
_ASSERTIONS |= _WRAPPER_DIAGNOSTICS

# A failed file step of the upgrade archive switch gets one diagnostic row ahead
# of archive_switch: switch_<step>_<cause>. The cause is a fixed class of the
# coreutils error, so the receipt names the step and why without any path.
_SWITCH_STEPS = ("env_copy", "move_prior", "move_candidate")
_SWITCH_FAILURE_CLASSES = (
    ("Permission denied", "permission_denied"), ("Operation not permitted", "not_permitted"),
    ("No such file or directory", "missing"), ("File exists", "exists"),
    ("Directory not empty", "exists"), ("Invalid cross-device link", "cross_device"),
    ("Read-only file system", "read_only"), ("Device or resource busy", "busy"))
_SWITCH_FAILURE_CAUSES = {cause for _, cause in _SWITCH_FAILURE_CLASSES} | {"other", "timeout"} | _UNSTARTED_CAUSES
_SWITCH_DIAGNOSTICS = {f"switch_{step}_{cause}" for step in _SWITCH_STEPS for cause in _SWITCH_FAILURE_CAUSES}
_ASSERTIONS |= _SWITCH_DIAGNOSTICS


def _wrapper_refusal_class(stderr: str) -> str:
    """Map the last non-empty stderr line to a fixed cause name."""
    lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
    if not lines:
        return "other"
    last = lines[-1]
    prefix = re.match(r"([a-z][a-z-]{0,39}):", last)
    if prefix and prefix.group(1) in _WRAPPER_REFUSAL_PREFIXES:
        return prefix.group(1).replace("-", "_")
    if last.startswith("Error response from daemon"):
        return "docker_daemon"
    if last.startswith(("service ", "no such service", "Error: ")) or "compose" in last.lower():
        return "compose"
    return "other"


def _unstarted_failure_class(exc: BaseException) -> str:
    """Name why a command produced no usable exit status, from the exception only."""
    returncode = getattr(exc, "returncode", None)
    if returncode == 124:
        return "timeout"
    cause = exc.__cause__
    if isinstance(cause, UnicodeDecodeError):
        return "output_undecodable"
    if isinstance(cause, OSError):
        return {errno.ENOENT: "launch_missing", errno.EACCES: "launch_denied", errno.EPERM: "launch_denied",
                errno.ENOTDIR: "launch_notdir"}.get(cause.errno, "launch_oserror")
    if cause is None and type(returncode) is int and returncode != 127:
        # _execute's only causeless raise that keeps the command's own status.
        return "run_deadline"
    return "unstarted_other"


def _switch_failure_class(stderr: str) -> str:
    """Map a failed install or mv to a fixed cause name from its last stderr line."""
    lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
    last = lines[-1] if lines else ""
    for text, cause in _SWITCH_FAILURE_CLASSES:
        if last.endswith(text):
            return cause
    return "other"
_UPGRADE_SUCCESS_CHECKS = Counter({
    ("host", "host_floors"): 2,
    ("tools", "tool_versions"): 1,
    ("render", "evidence_safety"): 1,
    ("render", "port_posture"): 1,
    ("render", "coturn_mount"): 2,
    ("render", "host_capacity"): 1,
    ("render", "local_only"): 2,
    **{("upgrade", assertion): 1 for assertion in _UPGRADE_ASSERTIONS},
    ("privacy", "evidence_safety"): 1,
})
# A previous release that already ships the helper prepares its secrets at
# install. db-roles-rollback targets the release before the helper, so that
# lane has no rollback row: the render row marks the rollback not applicable.
_UPGRADE_SUCCESS_CHECKS_PREPARED = (_UPGRADE_SUCCESS_CHECKS - Counter({("upgrade", "rollback"): 1})
                                    + Counter({("render", "db_role_secrets"): 1}))
# After the first broker cutover, both archives require provisioning.
_UPGRADE_SUCCESS_CHECKS_WITH_NATS = _UPGRADE_SUCCESS_CHECKS_PREPARED + Counter({("render", "nats_credentials"): 1})
# Real related records, so the upgrade carries application data, not a sentinel
# table. Fixed ids keep the seed idempotent.
_UPGRADE_USER = "5e1f0000-0000-4000-8000-000000000001"
_UPGRADE_SERVER = "5e1f0000-0000-4000-8000-000000000002"
_UPGRADE_CHANNEL = "5e1f0000-0000-4000-8000-000000000003"
_UPGRADE_MESSAGE = "5e1f0000-0000-4000-8000-000000000004"
_UPGRADE_SEED_SQL = (
    "INSERT INTO users (id, email, username, password_hash) VALUES "
    f"('{_UPGRADE_USER}', 'upgrade-acceptance@example.invalid', 'upgrade_acceptance', "
    "'not-a-password-hash') ON CONFLICT (id) DO NOTHING; "
    f"INSERT INTO servers (id, name, owner_id) VALUES ('{_UPGRADE_SERVER}', "
    f"'upgrade acceptance', '{_UPGRADE_USER}') ON CONFLICT (id) DO NOTHING; "
    f"INSERT INTO server_members (server_id, user_id) VALUES ('{_UPGRADE_SERVER}', "
    f"'{_UPGRADE_USER}') ON CONFLICT DO NOTHING; "
    f"INSERT INTO channels (id, server_id, name) VALUES ('{_UPGRADE_CHANNEL}', "
    f"'{_UPGRADE_SERVER}', 'upgrade-acceptance') ON CONFLICT (id) DO NOTHING; "
    "INSERT INTO messages (id, channel_id, user_id, content, key_version) VALUES "
    f"('{_UPGRADE_MESSAGE}', '{_UPGRADE_CHANNEL}', '{_UPGRADE_USER}', "
    "'upgrade-acceptance-ciphertext', 1) ON CONFLICT (id) DO NOTHING;")
# The fourth field is 1 only while the seeded records and their contents survive.
_UPGRADE_COUNTS_SQL = (
    "SELECT concat_ws('|', (SELECT count(*) FROM users), (SELECT count(*) FROM servers), "
    "(SELECT count(*) FROM messages), (SELECT count(*) FROM messages m "
    "JOIN channels c ON c.id = m.channel_id "
    "JOIN servers s ON s.id = c.server_id AND s.owner_id = m.user_id "
    "JOIN server_members sm ON sm.server_id = s.id AND sm.user_id = m.user_id "
    "JOIN users u ON u.id = m.user_id "
    f"WHERE m.id = '{_UPGRADE_MESSAGE}' AND m.content = 'upgrade-acceptance-ciphertext' "
    "AND m.key_version = 1 AND u.username = 'upgrade_acceptance' "
    "AND s.name = 'upgrade acceptance' AND c.name = 'upgrade-acceptance'));")
_UPGRADE_MIGRATIONS_SQL = "SELECT concat_ws('|', version, dirty) FROM schema_migrations;"
_BACKUP_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# Rollback to the release before the database roles, as the backup and
# restore runbook gives it: a NATS volume copy taken with the backup, then
# db-roles-rollback, the earlier tree, the NATS copy and the earlier restore.
_UPGRADE_IMAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}")
_UPGRADE_NATS_COPY = "nats-data.tar"
_UPGRADE_NATS_SAVE = f"tar -C /data -cpf /out/{_UPGRADE_NATS_COPY} . && chmod 600 /out/{_UPGRADE_NATS_COPY}"
_UPGRADE_NATS_LOAD = f"find /data -mindepth 1 -delete && tar -C /data -xpf /in/{_UPGRADE_NATS_COPY}"
_UPGRADE_ROLLBACK_LINE = "selfhost-db-roles: database emptied and .env restored from .env.pre-db-roles"
_UPGRADE_RUNTIME_ROLES_SQL = "SELECT count(*) FROM pg_roles WHERE rolname ~ '^concord_(rt|app|admin_rt)_';"


def release_key(version: str) -> tuple[int, int, int, int, int]:
    """Order release versions: a beta sorts below its release."""
    match = re.fullmatch(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
                         r"(?:-beta\.([1-9][0-9]{0,8}))?", version) if isinstance(version, str) else None
    if match is None:
        _fail("BUNDLE_IDENTITY_INVALID")
    beta = match[4]
    return (int(match[1]), int(match[2]), int(match[3]), 0 if beta else 1, int(beta or 0))


def _env_values(path: Path, name: str) -> list[str]:
    """Every `NAME=value` line of a private env file, values kept in memory only."""
    try:
        text = _regular_bytes(path).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        _fail("DB_ROLES_INVALID")
    return [line.split("=", 1)[1] for line in text.splitlines() if line.startswith(name + "=")]


def _canonical_hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None


def _bundle_claims(value: dict, code: str) -> None:
    if (not _canonical_hex(value.get("alpha_sha"), 40)
            or not _canonical_hex(value.get("public_sha"), 40)
            or not _canonical_hex(value.get("bundle_sha256"), 64)
            or type(value.get("run_id")) is not int or value["run_id"] <= 0):
        _fail(code)
    stage = _mapping(value.get("staging"), code,
                     {"run_id", "parent_sha", "artifact_sha256"},
                     {"run_id", "parent_sha", "artifact_sha256"})
    if (type(stage["run_id"]) is not int or stage["run_id"] <= 0
            or not _canonical_hex(stage["parent_sha"], 40)
            or not _canonical_hex(stage["artifact_sha256"], 64)):
        _fail(code)


def _attested_bundle_claims(value: dict, code: str) -> None:
    version = value["version"]
    if (not isinstance(version, str) or len(version) > 32 or not _ATTESTED_RELEASE_VERSION_RE.fullmatch(version)
            or value["tag"] != f"v{version}"):
        _fail(code)
    if any(not _canonical_hex(value[key], 40) for key in ("source_sha", "acceptance_sha")):
        _fail(code)
    if any(type(value[key]) is not int or value[key] <= 0 for key in _ATTESTED_RUN_KEYS):
        _fail(code)
    if any(not _canonical_hex(value[key], 64) for key in _ATTESTED_ARTIFACTS.values()):
        _fail(code)


def _unique_json(data: bytes) -> dict:
    def pairs(items: list) -> dict:
        result = {}
        for key, value in items:
            if key in result:
                _fail("BUNDLE_IDENTITY_INVALID")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


def _regular_bytes(path: Path) -> bytes:
    if not path.is_absolute():
        _fail("BUNDLE_IDENTITY_INVALID")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if current.is_symlink():
            _fail("BUNDLE_IDENTITY_INVALID")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            _fail("BUNDLE_IDENTITY_INVALID")
        return stream.read()


def _attested_artifacts(identity: dict, code: str) -> tuple[bytes, bytes]:
    names = {
        "archive_path": f"concord-selfhost-{identity['version']}.tar.gz",
        "manifest_path": "selfhost-manifest.json",
        "sums_path": "SHA256SUMS",
        "sbom_path": f"concord-selfhost-{identity['tag']}.cdx.json",
    }
    contents = {}
    for key, name in names.items():
        value = identity[key]
        if not isinstance(value, str):
            _fail(code)
        path = Path(value)
        if path.name != name:
            _fail(code)
        data = _regular_bytes(path)
        if hashlib.sha256(data).hexdigest() != identity[_ATTESTED_ARTIFACTS[key]]:
            _fail(code)
        contents[key] = data
    expected_sums = "".join(f"{identity[_ATTESTED_ARTIFACTS[key]]}  {names[key]}\n"
                            for key in ("archive_path", "manifest_path")).encode("ascii")
    if contents["sums_path"] != expected_sums:
        _fail(code)
    return contents["archive_path"], contents["manifest_path"]


def verify_bundle_identity(path: Path, workspace: Path) -> tuple[dict, set[str]]:
    """Bind adapter identities to actual archive, manifest and unpacked payload bytes."""
    code = "BUNDLE_IDENTITY_INVALID"
    try:
        identity = _mapping(_unique_json(_regular_bytes(path)), code)
        schema = identity.get("schema")
        if schema == _ATTESTED_IDENTITY_SCHEMA:
            _mapping(identity, code, _ATTESTED_IDENTITY_KEYS, _ATTESTED_IDENTITY_KEYS)
            _attested_bundle_claims(identity, code)
            archive_bytes, manifest_bytes = _attested_artifacts(identity, code)
            manifest_schema = "selfhost-bundle/v2"
            tag_prefix = "v"
            version_pattern = _ATTESTED_RELEASE_VERSION_RE
            identity_keys = {"source_sha", "version", "tag"}
        elif schema == "selfhost-bundle-identity/v1":
            _mapping(identity, code, _BUNDLE_KEYS, _BUNDLE_KEYS)
            _bundle_claims(identity, code)
            for key in ("archive_path", "manifest_path"):
                if not isinstance(identity[key], str):
                    _fail(code)
            archive_bytes = _regular_bytes(Path(identity["archive_path"]))
            if hashlib.sha256(archive_bytes).hexdigest() != identity["bundle_sha256"]:
                _fail(code)
            manifest_bytes = _regular_bytes(Path(identity["manifest_path"]))
            manifest_schema = "selfhost-bundle/v1"
            tag_prefix = "selfhost-v"
            version_pattern = _LEGACY_RELEASE_VERSION_RE
            identity_keys = {"alpha_sha", "public_sha"}
        else:
            _fail(code)
        keys = {"schema", "tag", "version", "root", "profile", "files"} | identity_keys
        manifest = _mapping(_unique_json(manifest_bytes), code, keys, keys)
        version = manifest["version"]
        if (not isinstance(version, str) or not version_pattern.fullmatch(version)
                or manifest["schema"] != manifest_schema
                or manifest["tag"] != tag_prefix + version
                or manifest["root"] != "concord-selfhost-" + version
                or workspace.name != manifest["root"] or manifest["profile"] != "services"
                or any(manifest[key] != identity[key] for key in identity_keys)):
            _fail(code)
        files = _mapping(manifest["files"], code)
        if not files or list(files) != sorted(files):
            _fail(code)
        for name, digest in files.items():
            if (not name or Path(name).is_absolute() or ".." in Path(name).parts
                    or str(Path(name)) != name or "\\" in name
                    or any(ord(char) < 32 or ord(char) == 127 for char in name)
                    or name == "selfhost-manifest.json"
                    or not _canonical_hex(digest, 64)):
                _fail(code)
        expected = set(files) | {"selfhost-manifest.json"}
        archive_files = {}
        archive_modes = {}
        seen = set()
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as archive:
            for member in archive:
                name = member.name
                if (name in seen or Path(name).is_absolute() or ".." in Path(name).parts
                        or str(Path(name)) != name or "\\" in name
                        or any(ord(char) < 32 or ord(char) == 127 for char in name)
                        or not (member.isdir() or member.isfile())
                        or member.mode & 0o7000):
                    _fail(code)
                seen.add(name)
                root, separator, relative = name.partition("/")
                if root != manifest["root"] or (not separator and not member.isdir()):
                    _fail(code)
                if member.isfile():
                    if member.mode not in (0o644, 0o755):
                        _fail(code)
                    archive_modes[relative] = member.mode
                    stream = archive.extractfile(member)
                    if stream is None:
                        _fail(code)
                    with stream:
                        archive_files[relative] = stream.read()
                elif relative and not any(item.startswith(relative + "/") for item in expected):
                    _fail(code)
        if set(archive_files) != expected or archive_files["selfhost-manifest.json"] != manifest_bytes:
            _fail(code)
        actual = set()
        for item in workspace.rglob("*"):
            if item.is_symlink() or not (item.is_dir() or item.is_file()):
                _fail(code)
            if item.is_file():
                actual.add(str(item.relative_to(workspace)))
        if actual != expected:
            _fail(code)
        for name in expected:
            if stat.S_IMODE((workspace / name).lstat().st_mode) != archive_modes[name]:
                _fail(code)
            payload = _regular_bytes(workspace / name)
            if payload != archive_files[name] or (name in files and hashlib.sha256(payload).hexdigest() != files[name]):
                _fail(code)
        if ("infrastructure/deploy/selfhost-security-event-logging.sh" not in files
                or "infrastructure/deploy/provision-production.sh" in files):
            _fail(code)
        return identity, expected
    except (OSError, ValueError, TypeError, tarfile.TarError, json.JSONDecodeError):
        _fail(code)


def _validate_evidence(record: dict) -> dict:
    record = _mapping(record, "EVIDENCE_INVALID")
    schema = record.get("schema")
    if schema == _ATTESTED_EVIDENCE_SCHEMA:
        _mapping(record, "EVIDENCE_INVALID", _ATTESTED_EVIDENCE_KEYS, _ATTESTED_EVIDENCE_KEYS)
        _attested_bundle_claims(record, "EVIDENCE_INVALID")
        identity_keys = _ATTESTED_CLAIM_KEYS
    elif schema == _UPGRADE_EVIDENCE_SCHEMA:
        _mapping(record, "EVIDENCE_INVALID", _UPGRADE_EVIDENCE_KEYS, _UPGRADE_EVIDENCE_KEYS)
        _attested_bundle_claims(record, "EVIDENCE_INVALID")
        previous = record["previous_tag"]
        if (not isinstance(previous, str) or not previous.startswith("v")
                or not _canonical_hex(record["previous_source_sha"], 40)
                or not _canonical_hex(record["previous_bundle_sha256"], 64)
                or type(record["previous_build_run_id"]) is not int or record["previous_build_run_id"] <= 0
                or record["previous_build_run_id"] == record["build_run_id"]):
            _fail("EVIDENCE_INVALID")
        try:
            ordered = release_key(previous[1:]) < release_key(record["version"])
        except AcceptanceError:
            ordered = False
        if not ordered:
            _fail("EVIDENCE_INVALID")
        identity_keys = _ATTESTED_CLAIM_KEYS | _UPGRADE_PREVIOUS_KEYS
    elif schema == "selfhost-bundle-acceptance/v2":
        _mapping(record, "EVIDENCE_INVALID", _BUNDLE_EVIDENCE_KEYS, _BUNDLE_EVIDENCE_KEYS)
        _bundle_claims(record, "EVIDENCE_INVALID")
        identity_keys = {"alpha_sha", "public_sha", "bundle_sha256", "staging", "run_id"}
    elif type(schema) is int and schema == 1:
        _mapping(record, "EVIDENCE_INVALID", _EVIDENCE_KEYS, _EVIDENCE_KEYS)
        if (not isinstance(record["candidate_sha"], str) or not _SHA_RE.fullmatch(record["candidate_sha"])
                or not isinstance(record["run_id"], str) or not _RUN_RE.fullmatch(record["run_id"])):
            _fail("EVIDENCE_INVALID")
        identity_keys = {"candidate_sha", "run_id"}
    else:
        _fail("EVIDENCE_INVALID")
    if (not isinstance(record["runner_os"], str) or record["runner_os"] not in _RUNNER_OS
            or record["local_only"] is not True):
        _fail("EVIDENCE_INVALID")
    if record["public_checks"] != "UNVERIFIED":
        _fail("EVIDENCE_INVALID")
    versions = _mapping(record["tool_versions"], "EVIDENCE_INVALID", _TOOL_KEYS, _TOOL_KEYS)
    if set(versions) != _TOOL_KEYS or any(not isinstance(v, str) or not _VERSION_RE.fullmatch(v)
                                          for v in versions.values()):
        _fail("EVIDENCE_INVALID")
    checks = record["checks"]
    if not isinstance(checks, list) or not checks or len(checks) > 32:
        _fail("EVIDENCE_INVALID")
    normalized_checks = []
    for check in checks:
        check = _mapping(check, "EVIDENCE_INVALID", {"stage", "assertion", "status", "code"},
                         {"stage", "assertion", "status", "code"})
        if (any(not isinstance(check[k], str) for k in ("stage", "assertion", "status", "code"))
                or check["stage"] not in _STAGES or check["assertion"] not in _ASSERTIONS
                or check["status"] not in _STATUSES or check["code"] not in _CODES):
            _fail("EVIDENCE_INVALID")
        # Upgrade rows exist only in upgrade evidence, and upgrade-only
        # assertions only in the upgrade stage.
        upgrade_only = set(_UPGRADE_ASSERTIONS) - {"db_role_secrets", "nats_credentials",
                                                   "runtime_role_attributes", "runtime_role_ddl_refused"}
        if (check["assertion"] == "nats_credentials"
                and (schema not in (_ATTESTED_EVIDENCE_SCHEMA, _UPGRADE_EVIDENCE_SCHEMA)
                     or check["stage"] not in ("render", "upgrade"))):
            _fail("EVIDENCE_INVALID")
        if (check["assertion"] in _WRAPPER_DIAGNOSTICS
                and (check["stage"] not in ("lifecycle", "upgrade")
                     or check["status"] != "FAIL" or check["code"] != "COMMAND_FAILED")):
            _fail("EVIDENCE_INVALID")
        if (check["assertion"] in _SWITCH_DIAGNOSTICS
                and (check["stage"] != "upgrade" or check["status"] != "FAIL"
                     or check["code"] != "COMMAND_FAILED")):
            _fail("EVIDENCE_INVALID")
        if ((check["stage"] == "upgrade"
             and (schema != _UPGRADE_EVIDENCE_SCHEMA
                  or check["assertion"] not in set(_UPGRADE_ASSERTIONS) | _WRAPPER_DIAGNOSTICS
                  | _SWITCH_DIAGNOSTICS))
                or (check["assertion"] in upgrade_only and check["stage"] != "upgrade")):
            _fail("EVIDENCE_INVALID")
        if (check["assertion"] in _ATTESTED_RENDER_DIAGNOSTICS
                and (schema not in (_ATTESTED_EVIDENCE_SCHEMA, _UPGRADE_EVIDENCE_SCHEMA)
                     or check["stage"] != "render"
                     or check["status"] != "FAIL" or check["code"] != "COMMAND_FAILED")):
            _fail("EVIDENCE_INVALID")
        if (check["assertion"] in _ATTESTED_OBSERVE_DIAGNOSTICS
                and (schema != _ATTESTED_EVIDENCE_SCHEMA or check["stage"] != "observe"
                     or check["status"] != "FAIL" or check["code"] != "COMMAND_FAILED")):
            _fail("EVIDENCE_INVALID")
        normalized_checks.append({k: check[k] for k in ("stage", "assertion", "status", "code")})
    return {"schema": schema, **{key: record[key] for key in identity_keys},
            "runner_os": record["runner_os"], "tool_versions": dict(versions),
            "local_only": True, "checks": normalized_checks, "public_checks": "UNVERIFIED"}


def validate_attested_success(record: dict) -> dict:
    """Require a complete v3 success report from the isolated guest."""
    report = _validate_evidence(record)
    checks = report["checks"]
    coverage = Counter((row["stage"], row["assertion"]) for row in checks)
    final = checks[-1]
    if (report["schema"] != _ATTESTED_EVIDENCE_SCHEMA
            or any(row["status"] != "PASS" or row["code"] != "OK" for row in checks)
            or coverage != _ATTESTED_SUCCESS_CHECKS
            or (final["stage"], final["assertion"]) != ("privacy", "evidence_safety")):
        _fail("EVIDENCE_INVALID")
    return report


def validate_upgrade_success(record: dict) -> dict:
    """Require a complete upgrade-lane success report from the isolated guest (#220)."""
    report = _validate_evidence(record)
    checks = report["checks"]
    coverage = Counter((row["stage"], row["assertion"]) for row in checks)
    final = checks[-1]
    if (report["schema"] != _UPGRADE_EVIDENCE_SCHEMA
            or any(row["status"] != "PASS" or row["code"] != "OK" for row in checks)
            or coverage not in (_UPGRADE_SUCCESS_CHECKS, _UPGRADE_SUCCESS_CHECKS_PREPARED,
                                _UPGRADE_SUCCESS_CHECKS_WITH_NATS)
            or (final["stage"], final["assertion"]) != ("privacy", "evidence_safety")):
        _fail("EVIDENCE_INVALID")
    return report


def _safe_directory(path: Path) -> Path:
    try:
        absolute = path.absolute()
        current = Path(absolute.anchor)
        for part in absolute.parts[1:]:
            current = current / part
            mode = current.lstat().st_mode
            if stat.S_ISLNK(mode):
                _fail("EVIDENCE_PATH_INVALID")
            if current == absolute and not stat.S_ISDIR(mode):
                _fail("EVIDENCE_PATH_INVALID")
        entries = list(absolute.iterdir())
    except AcceptanceError:
        raise
    except (OSError, ValueError):
        _fail("EVIDENCE_PATH_INVALID")
    if any(p.name != "evidence.json" for p in entries):
        _fail("EVIDENCE_PATH_INVALID")
    target = absolute / "evidence.json"
    if target.exists() or target.is_symlink():
        try:
            mode = target.lstat().st_mode
        except OSError:
            _fail("EVIDENCE_PATH_INVALID")
        if not stat.S_ISREG(mode):
            _fail("EVIDENCE_PATH_INVALID")
    return absolute


def write_evidence(directory: Path, record: dict) -> Path:
    """Atomically write the finite schema to a private regular file."""
    safe = _validate_evidence(record)
    if not isinstance(directory, Path):
        _fail("EVIDENCE_PATH_INVALID")
    absolute = _safe_directory(directory)
    destination = absolute / "evidence.json"
    temporary = absolute / (".evidence-" + secrets.token_hex(12) + ".tmp")
    # O_EXCL and O_NOFOLLOW keep creation local and prevent attacker-selected
    # links from redirecting evidence. Mode is restrictive from first byte.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = None
    try:
        fd = os.open(temporary, flags, 0o600)
        payload = (json.dumps(safe, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb") as stream:
            fd = None
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Recheck destination immediately before replacement; symlinks and
        # non-regular files are never accepted as the output path.
        if destination.is_symlink() or (destination.exists() and not stat.S_ISREG(destination.lstat().st_mode)):
            _fail("EVIDENCE_PATH_INVALID")
        os.replace(temporary, destination)
        os.chmod(destination, 0o600, follow_symlinks=False)
        dir_fd = os.open(absolute, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except AcceptanceError:
        raise
    except (OSError, ValueError, TypeError):
        _fail("EVIDENCE_PATH_INVALID")
    finally:
        if fd is not None:
            os.close(fd)
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            # Best-effort temp file cleanup; the result does not depend on it.
            pass
    return destination


_BASE_FILES = ("docker-compose.yml", "docker-compose.production.yml")
_BLACKSMITH_RUNNER_PROFILE = "blacksmith-4vcpu-ubuntu-2404"


def _ci_runner_profile_valid(env) -> bool:
    """Closed CI compatibility profile; this is not vendor attestation.

    Protected workflow/run provenance independently establishes release
    authority. A generic self-hosted environment grants no admission here.
    """
    environment = env.get("RUNNER_ENVIRONMENT")
    profile = env.get("SELFHOST_ACCEPTANCE_RUNNER_PROFILE")
    if environment == "github-hosted":
        return profile is None
    return (environment == "self-hosted"
            and profile == _BLACKSMITH_RUNNER_PROFILE
            and env.get("GITHUB_REPOSITORY") == "Concord-Voice/Self-Hosted")


_SELECTED_FILES = (*_BASE_FILES, "docker-compose.selfhost.yml")
_SERVICES = frozenset({"postgres", "redis", "nats", "coturn", "minio", "ops-agent",
                       "control-plane", "media-plane"})
_HOST_TIMEOUT = 30
# Allow the valid installer to complete under software emulation.
_ATTESTED_INSTALL_TIMEOUT = 180
# The shipped local mode generates an RSA-4096 key before delivering the pair.
_ATTESTED_TLS_PROVISION_TIMEOUT = 180
_PRIVILEGED_TIMEOUT_RESERVE = 10
# Fixed isolated root launcher; neither command text nor deadline is evaluated.
# GNU timeout owns the privileged foreground group and escalates before the
# outer observer allowance. Already accepted daemon work is not canceled.
_PRIVILEGED_SUPERVISOR = """import math, os, sys, time
try:
    remaining = float(sys.argv[1]) - time.monotonic() - 10
except (ValueError, IndexError):
    raise SystemExit(124)
if not math.isfinite(remaining) or remaining <= 0 or len(sys.argv) < 3:
    raise SystemExit(124)
os.execv("/usr/bin/timeout", ["/usr/bin/timeout", "--signal=TERM", "--kill-after=5s",
        "--", str(remaining) + "s", *sys.argv[2:]])
"""
# The selected eight services include two 45-second shutdown grace periods and
# six default ten-second periods. Docker also returns from stop only after it
# removes media's 2,000 published UDP ports, which took 115 seconds on a 4-CPU
# host after the container had exited (Docker 29.10.1). That sums to 265.
_STOP_TIMEOUT = 360
# Docker answers no container query while it adds or removes media's UDP ports.
_MEDIA_DIAG_TIMEOUT = 150
# Leave a minute inside the legacy workflow step for reap/evidence, and
# separate prerequisite/upload reserves inside its 50-minute job budget.
_RUN_TIMEOUT = 2580
# The isolated attested guest may run under software emulation.
_ATTESTED_RUN_TIMEOUT = 150 * 60
# Retain time inside that deadline for two bounded media observations.
_ATTESTED_STARTUP_OBSERVATION_RESERVE = 2 * _MEDIA_DIAG_TIMEOUT + 20
# Startups use the remaining shared run budget and retain startup diagnostics.
_START_TIMEOUT = _RUN_TIMEOUT
_LIVE_READY_TIMEOUT = 180
_ROUTE_TIMEOUT = 15
_LOCAL_CERT = "/etc/letsencrypt/live/ci-selfhost.example.test/fullchain.pem"
_INSPECT_TEMPLATE = (
    '{"Id":{{json .Id}},"Name":{{json .Name}},'
    '"Config":{"Image":{{json .Config.Image}},"Labels":{'
    '"com.docker.compose.project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"com.docker.compose.service":{{json (index .Config.Labels "com.docker.compose.service")}}}},'
    '"State":{"Status":{{json .State.Status}},"ExitCode":{{json .State.ExitCode}},'
    '"Health":{{with (index .State "Health")}}{"Status":{{json .Status}}}{{else}}null{{end}}},'
    '"Mounts":{{json .Mounts}},'
    '"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}}}}'
)
_DEPENDENCY_SNAPSHOT_TEMPLATE = (
    '{"id":{{json .ID}},"name":{{json .Names}},'
    '"project":{{json (.Label "com.docker.compose.project")}},'
    '"service":{{json (.Label "com.docker.compose.service")}},'
    '"state":{{json .State}},"health":{{json .HealthStatus}}}'
)


def _docker_version(value: str) -> str:
    """Validate the complete server response and project a canonical triplet."""
    match = re.fullmatch(
        r"((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
        r"(?:\+[A-Za-z0-9.+-]+)?\n?", value)
    if match is None:
        _fail("TOOL_VERSION_INVALID")
    return match[1]


def _version_tuple(value: str) -> tuple[int, ...]:
    match = re.match(r"^([0-9]+(?:\.[0-9]+){1,3})", value.strip().lstrip("v"))
    if not match:
        _fail("TOOL_VERSION_INVALID")
    return tuple(int(part) for part in match.group(1).split("."))


def _version_at_least(value: str, minimum: tuple[int, ...]) -> bool:
    actual = (*_version_tuple(value), 0, 0, 0, 0)[:len(minimum)]
    return actual >= minimum


def _safe_child_result(result: Any) -> CommandResult:
    if (not hasattr(result, "returncode") or type(result.returncode) is not int
            or not isinstance(getattr(result, "stdout", None), str)
            or not isinstance(getattr(result, "stderr", None), str)):
        _fail("COMMAND_FAILED")
    phase = getattr(result, "startup_phase", None)
    phase = phase if isinstance(phase, str) and phase in _STARTUP_PHASES else None
    progress = _validated_media_build_progress(phase, getattr(result, "media_build_progress", None))
    return CommandResult(result.returncode, result.stdout, result.stderr, phase, progress)


def _normalize_inspect(rows: Any) -> list[dict]:
    if not isinstance(rows, list):
        _fail("LIVE_IDENTITY_INVALID")
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            _fail("LIVE_IDENTITY_INVALID")
        config, state = row.get("Config"), row.get("State")
        if not isinstance(config, dict) or not isinstance(state, dict):
            _fail("LIVE_IDENTITY_INVALID")
        labels = config.get("Labels")
        if not isinstance(labels, dict):
            _fail("LIVE_IDENTITY_INVALID")
        status = state.get("Status")
        health_data = state.get("Health")
        health = health_data.get("Status", "none") if isinstance(health_data, dict) else "none"
        network = row.get("NetworkSettings")
        raw_ports = network.get("Ports") if isinstance(network, dict) else None
        if not isinstance(raw_ports, dict):
            _fail("LIVE_PORT_EXTRA")
        ports = []
        for key, bindings in raw_ports.items():
            match = re.fullmatch(r"([0-9]{1,5})/(tcp|udp)", key) if isinstance(key, str) else None
            if not match or bindings is None:
                if bindings is None:
                    continue
                _fail("LIVE_PORT_EXTRA")
            if not isinstance(bindings, list):
                _fail("LIVE_PORT_EXTRA")
            for binding in bindings:
                if not isinstance(binding, dict):
                    _fail("LIVE_PORT_EXTRA")
                host_ip = binding.get("HostIp")
                host_port = binding.get("HostPort")
                try:
                    target_num, published_num = int(match.group(1)), int(host_port)
                except (TypeError, ValueError):
                    _fail("LIVE_PORT_EXTRA")
                ports.append({"target": target_num, "published": published_num,
                              "protocol": match.group(2), "host_ip": host_ip})
        mounts = row.get("Mounts", [])
        if not isinstance(mounts, list):
            _fail("LIVE_MOUNT_INVALID")
        normalized_mounts = []
        for mount in mounts:
            if not isinstance(mount, dict):
                _fail("LIVE_MOUNT_INVALID")
            normalized_mounts.append({
                "type": "bind" if mount.get("Type") == "bind" else mount.get("Type"),
                "source": mount.get("Source"), "target": mount.get("Destination"),
                "read_only": mount.get("RW") is False,
            })
        normalized.append({
            "id": row.get("Id"), "name": row.get("Name"),
            "service": labels.get("com.docker.compose.service"),
            "project": labels.get("com.docker.compose.project"),
            "image": config.get("Image"), "state": status, "health": health,
            "exit_code": state.get("ExitCode") if status == "exited" else None,
            "ports": ports, "mounts": normalized_mounts,
        })
    return normalized


def _inspect_rows(output: str) -> list[dict]:
    try:
        parsed = json.loads(output)
        if isinstance(parsed, dict):
            return [parsed]
        if isinstance(parsed, list):
            return parsed
    except (TypeError, json.JSONDecodeError):
        # Not one JSON document; fall back to parsing one object per line.
        pass
    try:
        rows = [json.loads(line) for line in output.splitlines() if line.strip()]
    except (TypeError, json.JSONDecodeError):
        _fail("LIVE_IDENTITY_INVALID")
    if any(not isinstance(row, dict) for row in rows):
        _fail("LIVE_IDENTITY_INVALID")
    return rows


class AcceptanceRunner:
    """Admitted, local-only fresh-host acceptance through shipped entrypoints."""

    def __init__(self, executor: Any, workspace: Path, evidence_directory: Path,
                 bundle_identity: Path | None = None):
        self.executor = executor
        self.workspace = workspace
        self.evidence_directory = evidence_directory
        self.checks: list[dict[str, str]] = []
        self.stage = "host"
        self.assertion = "host_floors"
        self.project: str | None = None
        self.host_cpus: int | None = None
        self.candidate_sha = os.environ.get("GITHUB_SHA", "")
        self.run_id = os.environ.get("GITHUB_RUN_ID", "")
        self.tool_versions = {"docker": "unavailable", "compose": "unavailable"}
        self.source_bytes: dict[str, tuple[int, str]] = {}
        self.deadline: float | None = None
        self.scratch: tempfile.TemporaryDirectory[str] | None = None
        self.bundle_identity_path = bundle_identity
        self.bundle_identity: dict | None = None
        self.bundle_paths: set[str] = set()

    def _record(self, stage: str, assertion: str, status: str, code: str = "OK") -> None:
        self.checks.append({"stage": stage, "assertion": assertion,
                            "status": status, "code": code})

    def _run_budget(self) -> int:
        if self.bundle_identity is not None and self.bundle_identity["schema"] == _ATTESTED_IDENTITY_SCHEMA:
            return _ATTESTED_RUN_TIMEOUT
        return _RUN_TIMEOUT

    def _bounded_timeout(self, timeout: int | float) -> int | float:
        if self.deadline is None:
            return timeout
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise AcceptanceError("COMMAND_FAILED", 124)
        return min(timeout, remaining)

    def _execute(self, argv: list[str], timeout: int | float = _HOST_TIMEOUT,
                 input_text: str | None = None) -> CommandResult:
        bounded = self._bounded_timeout(timeout)
        if argv[:2] == ["sudo", "-n"]:
            if bounded <= _PRIVILEGED_TIMEOUT_RESERVE:
                raise AcceptanceError("COMMAND_FAILED", 124)
            deadline = time.monotonic() + bounded
            if self.deadline is not None:
                deadline = min(deadline, self.deadline)
            # Compute the inner allowance after entering the privilege boundary.
            # A delayed sudo transition must not grant a fresh relative budget.
            argv = ["sudo", "-n", "/usr/bin/python3", "-I", "-c",
                    _PRIVILEGED_SUPERVISOR, str(deadline), *argv[2:]]
        result = _safe_child_result(self.executor.run(
            argv, timeout=bounded, input_text=input_text))
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise AcceptanceError("COMMAND_FAILED", result.returncode or 124,
                                  startup_phase=result.startup_phase,
                                  media_build_progress=result.media_build_progress)
        return result

    def _run(self, argv: list[str], timeout: int | float = _HOST_TIMEOUT,
             input_text: str | None = None) -> CommandResult:
        try:
            result = self._execute(argv, timeout=timeout, input_text=input_text)
        except AcceptanceError:
            raise
        if result.returncode != 0:
            raise AcceptanceError("COMMAND_FAILED", result.returncode)
        return result

    def _expect_refusal(self, argv: list[str], diagnostic: str, code: str,
                        stage: str, assertion: str, *, require_empty: bool = True) -> None:
        self.stage, self.assertion = stage, assertion
        before = self._project_state()
        try:
            result = self._execute(argv, timeout=_HOST_TIMEOUT)
        except AcceptanceError:
            raise
        if (result.returncode <= 0 or result.returncode == 124
                or diagnostic not in (result.stdout + result.stderr)):
            raise AcceptanceError(code, result.returncode)
        after = self._project_state()
        if before != after or (require_empty and any(after)):
            raise AcceptanceError(code, result.returncode)
        self._record(stage, assertion, "PASS")

    def _evidence_record(self) -> dict:
        if self.bundle_identity is not None:
            if self.bundle_identity["schema"] == _ATTESTED_IDENTITY_SCHEMA:
                schema = _ATTESTED_EVIDENCE_SCHEMA
                identity_keys = _ATTESTED_CLAIM_KEYS
            else:
                schema = "selfhost-bundle-acceptance/v2"
                identity_keys = {"alpha_sha", "public_sha", "bundle_sha256", "staging", "run_id"}
            return {"schema": schema, **{key: self.bundle_identity[key] for key in identity_keys},
                    "runner_os": "ubuntu-24.04", "tool_versions": dict(self.tool_versions),
                    "local_only": True, "checks": list(self.checks), "public_checks": "UNVERIFIED"}
        sha = self.candidate_sha if isinstance(self.candidate_sha, str) and _SHA_RE.fullmatch(self.candidate_sha) else "0" * 40
        run_id = self.run_id if isinstance(self.run_id, str) and _RUN_RE.fullmatch(self.run_id) else "unavailable"
        return {"schema": 1, "candidate_sha": sha, "run_id": run_id,
                "runner_os": "ubuntu-24.04", "tool_versions": dict(self.tool_versions),
                "local_only": True, "checks": list(self.checks),
                "public_checks": "UNVERIFIED"}

    def _flush_evidence(self) -> None:
        if not self.checks:
            self._record("host", "host_floors", "FAIL", "HOST_FLOOR_INVALID")
        write_evidence(self.evidence_directory, self._evidence_record())

    def _admit_identity(self) -> None:
        self.stage, self.assertion = "host", "host_floors"
        env = os.environ
        if (platform.system() != "Linux" or not hasattr(os, "getuid") or os.getuid() == 0
                or env.get("GITHUB_ACTIONS") != "true"
                or not _ci_runner_profile_valid(env)
                or env.get("RUNNER_OS") != "Linux"
                or env.get("GITHUB_EVENT_NAME") != ("workflow_dispatch" if self.bundle_identity_path else "pull_request")
                or not _SHA_RE.fullmatch(env.get("GITHUB_SHA", ""))
                or not _RUN_RE.fullmatch(env.get("GITHUB_RUN_ID", ""))):
            _fail("HOST_FLOOR_INVALID")
        if not isinstance(self.workspace, Path) or not self.workspace.is_dir():
            _fail("HOST_FLOOR_INVALID")
        env_file = self.workspace / _INSTALL_ENV_NAME
        if env_file.exists() or env_file.is_symlink():
            _fail("HOST_FLOOR_INVALID")
        evidence = _safe_directory(self.evidence_directory)
        try:
            if list(evidence.iterdir()):
                _fail("EVIDENCE_PATH_INVALID")
        except OSError:
            _fail("EVIDENCE_PATH_INVALID")
        if self.bundle_identity_path is not None:
            identity, paths = verify_bundle_identity(self.bundle_identity_path, self.workspace)
            attested = identity["schema"] == _ATTESTED_IDENTITY_SCHEMA
            # The legacy recorder keeps archive identity on a context failure.
            # A v3 receipt is emitted only after its protected context matches.
            if not attested:
                self.bundle_identity, self.bundle_paths = identity, paths
            if env.get("GITHUB_REF") != "refs/heads/main" or env.get("GITHUB_REF_NAME") != "main":
                _fail("HOST_FLOOR_INVALID")
            if attested:
                if (env.get("RUNNER_ENVIRONMENT") != "github-hosted"
                        or env.get("GITHUB_REPOSITORY") != "Concord-Voice/Self-Hosted"
                        or env.get("GITHUB_REF_PROTECTED") != "true"
                        or env.get("GITHUB_SHA") != identity["acceptance_sha"]
                        or env.get("GITHUB_RUN_ID") != str(identity["acceptance_run_id"])
                        or env.get("GITHUB_RUN_ATTEMPT") != str(identity["acceptance_run_attempt"])):
                    _fail("HOST_FLOOR_INVALID")
                self.bundle_identity, self.bundle_paths = identity, paths
            elif env.get("GITHUB_RUN_ID") != str(identity["run_id"]):
                _fail("HOST_FLOOR_INVALID")

    def _host_facts(self) -> None:
        self.stage, self.assertion = "host", "host_floors"
        os_release = self._run(["cat", "/etc/os-release"]).stdout
        # Normalize only the two public OS identity fields.
        os_lines = dict()
        for line in os_release.splitlines():
            key, sep, value = line.partition("=")
            if sep and key in {"ID", "VERSION_ID"}:
                os_lines[key] = value.strip().strip('"')
        if os_lines.get("ID") != "ubuntu" or os_lines.get("VERSION_ID") != "24.04":
            _fail("HOST_FLOOR_INVALID")
        mem_text = self._run(["free", "-k"]).stdout
        mem_match = re.search(r"(?m)^Mem:\s+([0-9]+)", mem_text)
        meminfo_text = self._run(["cat", "/proc/meminfo"]).stdout
        meminfo = re.search(r"(?m)^MemTotal:\s+([0-9]+)\s+kB", meminfo_text)
        cpu_text = self._run(["nproc"]).stdout.strip()
        df_text = self._run(["df", "-Pk", str(self.workspace)]).stdout
        df_rows = [line.split() for line in df_text.splitlines() if line.strip()]
        try:
            cpus = int(cpu_text)
            memory_kb = int(meminfo.group(1)) if meminfo else 0
            free_kb = int(df_rows[1][3]) if len(df_rows) > 1 and len(df_rows[1]) >= 4 else 0
            memory_bytes = int(mem_match.group(1)) * 1024 if mem_match else memory_kb * 1024
        except (TypeError, ValueError, IndexError):
            _fail("HOST_FLOOR_INVALID")
        if cpus < 2 or memory_kb < 2_000_000 or free_kb < 10_000_000 or memory_bytes < 2_000_000_000:
            _fail("HOST_FLOOR_INVALID")
        docker_version = self._execute(["docker", "version", "--format", "{{.Server.Version}}"])
        if docker_version.returncode != 0:
            _fail("TOOL_VERSION_INVALID")
        self.tool_versions["docker"] = _docker_version(docker_version.stdout)
        self.tool_versions["compose"] = self._run(
            ["docker", "compose", "version", "--short"]
        ).stdout.strip().lstrip("v")
        if (not _VERSION_RE.fullmatch(self.tool_versions["docker"])
                or not _VERSION_RE.fullmatch(self.tool_versions["compose"])
                or not _version_at_least(self.tool_versions["docker"], (29, 8, 2))
                or not _version_at_least(self.tool_versions["compose"], (2, 33, 1))):
            _fail("TOOL_VERSION_INVALID")
        self._run(["logrotate", "--version"])
        info_text = self._run(["docker", "info", "--format", "{{json .}}"] ).stdout
        try:
            info = json.loads(info_text)
        except (TypeError, json.JSONDecodeError):
            _fail("HOST_FLOOR_INVALID")
        if (not isinstance(info, dict) or not isinstance(info.get("OSType"), str)
                or info["OSType"].lower() != "linux"):
            _fail("HOST_FLOOR_INVALID")
        if type(info.get("NCPU")) is not int or info["NCPU"] < 2:
            _fail("HOST_FLOOR_INVALID")
        self.host_cpus = info["NCPU"]
        context = self._run(["docker", "context", "inspect", "default",
                             "--format", "{{.Endpoints.docker.Host}}"] ).stdout.strip()
        if context != "unix:///var/run/docker.sock":
            _fail("HOST_FLOOR_INVALID")
        if self.bundle_identity is None:
            source_sha = self._run(["git", "rev-parse", "HEAD"]).stdout.strip()
            if source_sha.lower() != os.environ.get("GITHUB_SHA", "").lower():
                _fail("HOST_FLOOR_INVALID")
        self._record("host", "host_floors", "PASS")
        self._record("tools", "tool_versions", "PASS")

    def _project_is_empty(self) -> None:
        self.stage, self.assertion = "host", "selected_stack"
        containers, volumes = self._project_state()
        if containers or volumes:
            _fail("LIVE_IDENTITY_INVALID")
        self._record("host", "host_floors", "PASS")

    def _project_identity(self) -> None:
        self.stage, self.assertion = "host", "selected_stack"
        result = self._run(
            ["docker", "compose", "--project-directory", str(self.workspace),
             "--env-file", "/dev/null", "-f", "-", "config", "--format", "json"],
            input_text="services:\n  identity:\n    image: scratch\n")
        try:
            model = json.loads(result.stdout)
        except (TypeError, json.JSONDecodeError):
            _fail("HOST_FLOOR_INVALID")
        if not isinstance(model, dict):
            _fail("HOST_FLOOR_INVALID")
        project = model.get("name")
        if not isinstance(project, str) or not _PROJECT_RE.fullmatch(project):
            _fail("HOST_FLOOR_INVALID")
        self.project = project

    def _project_name(self) -> str:
        if self.project is None:
            _fail("HOST_FLOOR_INVALID")
        return self.project

    def _project_inventory(self) -> dict[str, str]:
        project = self._project_name()
        inventory = self._run(["docker", "ps", "-a", "--no-trunc", "--filter",
                                f"label=com.docker.compose.project={project}",
                                "--format", "json"]).stdout
        states: dict[str, str] = {}
        for row in _inspect_rows(inventory):
            row = _mapping(row, "LIVE_IDENTITY_INVALID")
            ident, state = row.get("ID"), row.get("State")
            if (not isinstance(ident, str) or not _ID_RE.fullmatch(ident)
                    or ident in states or not isinstance(state, str)
                    or state not in _CONTAINER_STATES):
                _fail("LIVE_IDENTITY_INVALID")
            states[ident] = state
        return states

    def _project_state(self) -> tuple[str, str]:
        project = self._project_name()
        inventory = self._project_inventory()
        # Docker's Status/RunningFor fields change with elapsed time even when
        # a refused command leaves every resource untouched. Compare stable
        # identities and states, never those presentation fields or row order.
        stable_inventory = sorted(inventory.items())
        containers = json.dumps(sorted(stable_inventory), separators=(",", ":")) if stable_inventory else ""
        volume_names = self._run(["docker", "volume", "ls", "-q", "--filter",
                                  f"label=com.docker.compose.project={project}"]).stdout.splitlines()
        if (any(not _VOLUME_RE.fullmatch(name) for name in volume_names)
                or len(set(volume_names)) != len(volume_names)):
            _fail("LIVE_IDENTITY_INVALID")
        volumes = "\n".join(sorted(volume_names))
        public_bundle = self.bundle_identity is not None
        services = _PUBLIC_SELECTED if public_bundle else _SERVICES
        names = [f"concordvoice-{service}" for service in sorted(services)]
        inspected = self._execute(
            ["docker", "inspect", "--type", "container", "--format",
             _INSPECT_TEMPLATE, *names], timeout=_HOST_TIMEOUT)
        if inspected.returncode == 0:
            rows = _normalize_inspect(_inspect_rows(inspected.stdout))
            identity = []
            inspect_ids: set[str] = set()
            for row in rows:
                ident, service = row["id"], row["service"]
                if (not isinstance(ident, str) or not _ID_RE.fullmatch(ident)
                        or ident in inspect_ids or not isinstance(service, str)
                        or service not in services or row["project"] != project
                        or row["name"] != f"/concordvoice-{service}"
                        or not isinstance(row["state"], str) or row["state"] not in _CONTAINER_STATES
                        or not isinstance(row["health"], str) or row["health"] not in _HEALTH_STATES
                        or (row["state"] == "exited" and type(row["exit_code"]) is not int)):
                    _fail("LIVE_IDENTITY_INVALID")
                inspect_ids.add(ident)
                identity.append((ident, row["name"], project, service,
                                 row["state"], row["health"], row["exit_code"]))
            if public_bundle and (set(inventory) != inspect_ids
                                  or {row["service"] for row in rows} != services):
                _fail("LIVE_SERVICE_SET_INVALID")
            if identity:
                containers += "\n" + json.dumps(sorted(identity), separators=(",", ":"))
        else:
            missing = []
            for line in inspected.stderr.splitlines():
                if not line.strip():
                    continue
                match = re.fullmatch(
                    r"(?:Error response from daemon: No such container: |"
                    r"Error: No such object: )(.+)", line)
                if match is None:
                    _fail("COMMAND_FAILED", inspected.returncode)
                missing.append(match.group(1))
            if (inspected.returncode != 1 or inspected.stdout.strip()
                    or sorted(missing) != sorted(names)):
                _fail("COMMAND_FAILED", inspected.returncode)
            if public_bundle and inventory:
                _fail("LIVE_SERVICE_SET_INVALID")
        return containers, volumes

    def _snapshot_sources(self) -> None:
        self.stage, self.assertion = "privacy", "evidence_safety"
        self._clean_tracked_tree()
        self.source_bytes = {name: self._source_identity(name) for name in self._tracked_paths()}

    def _clean_tracked_tree(self) -> None:
        if self.bundle_identity is not None:
            return
        if self._execute(["git", "diff", "--quiet", "HEAD", "--"]).returncode != 0:
            _fail("EVIDENCE_INVALID")

    def _tracked_paths(self) -> set[str]:
        if self.bundle_identity is not None:
            return set(self.bundle_paths)
        output = self._run(["git", "ls-files", "-z"]).stdout
        names = output[:-1].split("\0") if output.endswith("\0") else []
        if (not names or len(set(names)) != len(names)
                or any(not name or Path(name).is_absolute()
                       or ".." in Path(name).parts for name in names)):
            _fail("EVIDENCE_INVALID")
        return set(names)

    def _source_identity(self, name: str) -> tuple[int, str]:
        self._bounded_timeout(_HOST_TIMEOUT)
        path = self.workspace / name
        try:
            if not path.parent.resolve().is_relative_to(self.workspace.resolve()):
                _fail("EVIDENCE_INVALID")
            metadata = path.lstat()
            mode = metadata.st_mode
            digest = hashlib.sha256()
            if stat.S_ISLNK(mode):
                digest.update(os.fsencode(os.readlink(path)))
            elif stat.S_ISREG(mode):
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as stream:
                    mode = os.fstat(stream.fileno()).st_mode
                    if not stat.S_ISREG(mode):
                        _fail("EVIDENCE_INVALID")
                    while chunk := stream.read(1024 * 1024):
                        self._bounded_timeout(_HOST_TIMEOUT)
                        digest.update(chunk)
            else:
                _fail("EVIDENCE_INVALID")
            self._bounded_timeout(_HOST_TIMEOUT)
            return mode, digest.hexdigest()
        except (OSError, ValueError):
            _fail("EVIDENCE_INVALID")
            return None  # Not reached: _fail always raises.

    def _sources_unchanged(self) -> None:
        self.stage, self.assertion = "privacy", "evidence_safety"
        self._clean_tracked_tree()
        if (self._tracked_paths() != set(self.source_bytes)
                or any(self._source_identity(name) != content
                       for name, content in self.source_bytes.items())):
            _fail("EVIDENCE_INVALID")
        self._bounded_timeout(_HOST_TIMEOUT)
        self._record("privacy", "evidence_safety", "PASS")

    def _installer(self) -> None:
        self.stage, self.assertion = "render", "port_posture"
        if self.scratch is None:
            self.scratch = tempfile.TemporaryDirectory(prefix="selfhost-acceptance-",
                                                        dir=self.workspace)
        scratch = Path(self.scratch.name)
        invalid = scratch / "invalid.answers"
        invalid.write_text("CFG_DOMAIN=invalid\n", encoding="utf-8")
        invalid.chmod(0o600)
        invalid_result = self._execute(
            ["bash", str(self.workspace / "infrastructure/deploy/install-selfhost.sh"),
             "--env-file", str(invalid)], timeout=_HOST_TIMEOUT)
        env_file = self.workspace / _INSTALL_ENV_NAME
        if (invalid_result.returncode <= 0 or invalid_result.returncode == 124
                or "installer: invalid domain" not in invalid_result.stderr
                or env_file.exists() or env_file.is_symlink()):
            _fail("GUARD_INSTALL_INVALID", invalid_result.returncode)
        self._record("render", "evidence_safety", "PASS")
        answers = scratch / "literal-private.answers"
        answers.write_text(
            "CFG_DOMAIN=ci-selfhost.example.test\n"
            "CFG_TLS_MODE=local\n"
            "CFG_TURN_REALM=ci-selfhost.example.test\n"
            "CFG_PUBLIC_IP=127.0.0.1\n"
            "CFG_SMTP_HOST=mail.ci-selfhost.example.test\n"
            "CFG_SMTP_PORT=2525\n"
            "CFG_SMTP_USER=acceptance\n"
            "CFG_SMTP_PASS=synthetic-private-answer\n"
            "CFG_SMTP_FROM=acceptance@ci-selfhost.example.test\n"
            "CFG_STORAGE_MODE=bundled\n", encoding="utf-8")
        answers.chmod(0o600)
        installer = str(self.workspace / "infrastructure/deploy/install-selfhost.sh")
        attested = self.bundle_identity is not None and self.bundle_identity["schema"] == _ATTESTED_IDENTITY_SCHEMA
        install_timeout = _ATTESTED_INSTALL_TIMEOUT if attested else _HOST_TIMEOUT
        try:
            installed = self._execute(["bash", installer, "--env-file", str(answers)], timeout=install_timeout)
        except AcceptanceError as exc:
            if attested and exc.code == "COMMAND_FAILED" and exc.returncode == 124:
                self.assertion = "installer_timeout"
            raise
        if installed.returncode != 0:
            if attested and installed.returncode == 124:
                self.assertion = "installer_timeout"
            else:
                self.assertion = _installer_failure_context(installed)
                if attested and installed.returncode > 0 and self.assertion == "port_posture":
                    self.assertion = self._diagnose_installer_preflight(installer) or self.assertion
            raise AcceptanceError("COMMAND_FAILED", installed.returncode)
        mode = env_file.stat().st_mode & 0o777
        if mode != 0o600 or env_file.is_symlink():
            _fail("GUARD_INSTALL_INVALID")
        published = env_file.read_bytes()
        rerun = self._execute(
            ["bash", installer, "--env-file", str(answers)], timeout=_HOST_TIMEOUT)
        if (rerun.returncode <= 0 or rerun.returncode == 124
                or "selfhost-storage: existing installation refused" not in rerun.stderr
                or not env_file.is_file() or env_file.is_symlink()
                or env_file.read_bytes() != published
                or env_file.stat().st_mode & 0o777 != mode):
            _fail("GUARD_INSTALL_INVALID", rerun.returncode)
        # Keep no answer-file copy after the shipped installer has consumed it.
        answers.unlink(missing_ok=True)
        invalid.unlink(missing_ok=True)

    def _diagnose_installer_preflight(self, installer: str) -> str | None:
        # A secondary observation cannot replace the original failure or its status.
        try:
            result = self._execute(["bash", installer, "--preflight-only", "--json"], timeout=_HOST_TIMEOUT)
        except AcceptanceError:
            return None
        return _installer_preflight_failure_context(result)

    def _compose_model(self) -> dict:
        self.stage, self.assertion = "render", "selected_stack"
        project = self._project_name()
        base = ["docker", "compose", "-p", project]
        paths = [str(self.workspace / name) for name in _BASE_FILES]
        for path in paths:
            base.extend(["-f", path])
        self._run([*base, "config", "-q"])
        selected = ["docker", "compose", "-p", project]
        for name in _SELECTED_FILES:
            selected.extend(["-f", str(self.workspace / name)])
        selected.extend(["--profile", "services", "config", "--format", "json"])
        rendered_text = self._run(selected).stdout
        try:
            rendered = json.loads(rendered_text)
        except (TypeError, json.JSONDecodeError):
            _fail("RENDER_INVALID")
        validate_rendered(rendered, project, public_bundle=self.bundle_identity is not None)
        self._validate_host_capacity(rendered, project)
        self._record("render", "port_posture", "PASS")
        self._record("render", "coturn_mount", "PASS")
        return rendered

    def _validate_host_capacity(self, rendered: dict, project: str) -> None:
        self.stage, self.assertion = "render", "host_capacity"
        code = "HOST_CAPACITY_INVALID"
        if type(self.host_cpus) is not int or self.host_cpus < 2:
            _fail(code)
        quotas = {}
        for name, cfg in _active_services(
                rendered, project, public_bundle=self.bundle_identity is not None).items():
            deploy = _mapping(cfg.get("deploy"), code)
            resources = _mapping(deploy.get("resources"), code)
            limits = _mapping(resources.get("limits"), code)
            value = limits.get("cpus")
            if type(value) not in (str, int, float):
                _fail(code)
            try:
                quota = Decimal(str(value))
            except InvalidOperation:
                _fail(code)
            if not quota.is_finite() or quota <= 0 or quota > self.host_cpus:
                _fail(code)
            quotas[name] = quota
        environment = _mapping(rendered["services"]["media-plane"].get("environment"), code)
        workers = environment.get("NUM_WORKERS")
        if (type(workers) not in (str, int)
                or not re.fullmatch(r"[1-9][0-9]*", str(workers))
                or Decimal(str(workers)) > quotas["media-plane"]):
            _fail(code)
        # Limits apply independently to containers, rather than reserving a sum.
        self._record("render", "host_capacity", "PASS")

    def _wrapper(self, *args: str, timeout: int = _HOST_TIMEOUT) -> CommandResult:
        command = ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"), *args]
        if timeout == _START_TIMEOUT:
            attested_observe = (self.stage == "observe" and self.bundle_identity is not None
                                and self.bundle_identity["schema"] == _ATTESTED_IDENTITY_SCHEMA)
            try:
                startup_budget = self._run_budget()
                if attested_observe:
                    startup_budget = self._bounded_timeout(startup_budget)
                    startup_budget -= min(_ATTESTED_STARTUP_OBSERVATION_RESERVE, startup_budget / 2)
                    if startup_budget <= 0:
                        raise AcceptanceError("COMMAND_FAILED", 124)
                result = self._execute(command, timeout=startup_budget)
            except AcceptanceError as exc:
                if exc.returncode == 124:
                    self._record_startup_timeout(exc.startup_phase, observe_media=attested_observe,
                                                 build_progress=exc.media_build_progress)
                raise
            if result.returncode != 0:
                if result.returncode == 124:
                    phase = result.startup_phase or _controller_phase_context(result.stdout)
                    progress = result.media_build_progress
                    if attested_observe and phase == "startup_mp_build" and result.startup_phase is None:
                        progress = _media_build_progress(result.stdout)
                    self._record_startup_timeout(phase, observe_media=attested_observe, build_progress=progress)
                    raise AcceptanceError("COMMAND_FAILED", result.returncode)
                context = _controller_phase_context(result.stdout)
                if context != "selected_stack":
                    self.assertion = context
                if self.assertion == "startup_mp_liveness":
                    self.assertion = self._media_start_failure_context()
                elif context == "startup_dependencies" and result.returncode > 0 and attested_observe:
                    observation = self._dependency_start_failure_observation()
                    if observation is not None:
                        self._record(self.stage, observation, "FAIL", "COMMAND_FAILED")
                raise AcceptanceError("COMMAND_FAILED", result.returncode)
            return result
        verb = args[0] if args else ""
        try:
            result = self._execute(command, timeout=timeout)
        except AcceptanceError as exc:
            if exc.code == "COMMAND_FAILED":
                self._record_wrapper_failure(verb, exc.returncode or 0, "", cause=_unstarted_failure_class(exc))
            raise
        if result.returncode != 0:
            self._record_wrapper_failure(verb, result.returncode, result.stderr)
            raise AcceptanceError("COMMAND_FAILED", result.returncode)
        return result

    def _record_wrapper_failure(self, verb: str, returncode: int, stderr: str, *,
                                cause: str | None = None) -> None:
        """Record why a lifecycle or upgrade stop, down or status call failed.

        The row names a timeout, or the allow-listed prefix of the last stderr
        line. It never carries the text itself.
        """
        if self.stage not in ("lifecycle", "upgrade") or verb not in _WRAPPER_DIAGNOSTIC_VERBS:
            return
        if cause is None:
            cause = "timeout" if returncode == 124 else _wrapper_refusal_class(stderr)
        self._record(self.stage, f"wrapper_{verb}_{cause}", "FAIL", "COMMAND_FAILED")

    def _record_startup_timeout(self, phase: str | None, *, observe_media: bool,
                                build_progress: str | None = None) -> None:
        if phase in _STARTUP_PHASES:
            self._record(self.stage, phase, "FAIL", "COMMAND_FAILED")
        if observe_media and phase == "startup_mp_liveness":
            self._record(self.stage, self._media_start_failure_context(), "FAIL", "COMMAND_FAILED")
        elif observe_media and phase == "startup_mp_build" and build_progress in _MEDIA_BUILD_PROGRESS_ASSERTIONS:
            self._record(self.stage, build_progress, "FAIL", "COMMAND_FAILED")
        self.assertion = "startup_timeout"

    def _dependency_start_failure_observation(self) -> str | None:
        """Collect one private project snapshot after a failed dependency start."""
        unavailable = "startup_dependencies_diag_unavailable"
        try:
            project = self._project_name()
            result = self._execute(
                ["docker", "ps", "-a", "--no-trunc", "--filter",
                 f"label=com.docker.compose.project={project}", "--format", _DEPENDENCY_SNAPSHOT_TEMPLATE],
                timeout=8)
            if (result.returncode != 0 or result.stderr
                    or len(result.stdout) > 8192 or len(result.stdout.encode("utf-8")) > 8192):
                return unavailable
            lines = result.stdout.removesuffix("\n").split("\n") if result.stdout else []
            if len(lines) > len(_PUBLIC_SELECTED):
                return unavailable
            rows = [_unique_json(line.encode("utf-8")) for line in lines]
        except (AcceptanceError, ValueError, RecursionError):
            return unavailable

        ids, services = set(), set()
        dependencies = {}
        keys = {"id", "name", "project", "service", "state", "health"}
        for row in rows:
            if (not isinstance(row, dict) or row.keys() != keys
                    or not all(isinstance(value, str) for value in row.values())):
                return unavailable
            ident, service = row["id"], row["service"]
            state, health = row["state"], row["health"]
            if (not re.fullmatch(r"[0-9a-f]{64}", ident) or ident in ids
                    or row["project"] != project or service not in _PUBLIC_SELECTED or service in services
                    or row["name"] != f"concordvoice-{service}" or state not in _CONTAINER_STATES
                    or health not in {"", "none", "starting", "healthy", "unhealthy"}):
                return unavailable
            ids.add(ident)
            services.add(service)
            if service in _STARTUP_DEPENDENCIES:
                if state == "running" and health in {"", "none"}:
                    return unavailable
                dependencies[service] = state == "running" and health == "healthy"

        not_ready = [service for service, ready in dependencies.items() if not ready]
        if len(not_ready) > 1:
            return "startup_dependencies_multiple_not_ready"
        if not_ready:
            return f"startup_dependencies_{not_ready[0]}_not_ready"
        if not dependencies:
            return "startup_dependencies_absent"
        if dependencies.keys() != _STARTUP_DEPENDENCIES:
            return "startup_dependencies_partial"
        return None

    def _media_start_failure_context(self) -> str:
        """Best-effort owned metadata; diagnostics never replace startup failure."""
        fallback = "startup_mp_diag_unavailable"
        template = ('{"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
                    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
                    '"state":{{json .State}}}')
        try:
            inspected = self._execute(
                ["docker", "inspect", "--type", "container", "--format", template,
                 "concordvoice-media-plane"], timeout=_MEDIA_DIAG_TIMEOUT)
            size = len((inspected.stdout + inspected.stderr).encode("utf-8"))
            if size > 65536:
                return "startup_mp_diag_limit"
            if inspected.returncode == 124:
                return "startup_mp_diag_timeout"
            if inspected.returncode != 0:
                if inspected.returncode == 1 and not inspected.stdout.strip():
                    message = inspected.stderr.strip()
                    missing = {"Error response from daemon: No such container: concordvoice-media-plane",
                               "Error: No such object: concordvoice-media-plane"}
                    daemon = {"Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
                              "permission denied while trying to connect to the docker API at unix:///var/run/docker.sock"}
                    if message in missing:
                        return "startup_mp_diag_missing"
                    if message in daemon:
                        return "startup_mp_diag_daemon"
                return "startup_mp_diag_command"
            try:
                value = json.loads(inspected.stdout)
            except ValueError:
                return "startup_mp_diag_invalid"
            if not isinstance(value, dict):
                return "startup_mp_diag_invalid"
            if (value.get("project") != self._project_name()
                    or value.get("service") != "media-plane"):
                return "startup_mp_diag_identity"
            state = value.get("state")
            if (not isinstance(state, dict)
                    or any(type(state.get(key)) is not bool
                           for key in ("Running", "Restarting", "OOMKilled"))
                    or type(state.get("ExitCode")) is not int
                    or not 0 <= state["ExitCode"] <= 255
                    or state.get("Status") not in {"running", "restarting", "exited", "created"}):
                return "startup_mp_diag_invalid"
            health = state.get("Health")
            if health is not None and (not isinstance(health, dict)
                                      or health.get("Status") not in {"starting", "healthy", "unhealthy"}):
                return "startup_mp_diag_invalid"
            if state["OOMKilled"]:
                return "startup_mp_oom"
            if state["Restarting"]:
                context = "startup_mp_restarting"
            elif state["Status"] == "exited" and not state["Running"]:
                context = "startup_mp_exited"
            elif state["Status"] == "created" and not state["Running"]:
                context = _created_media_daemon_context(state.get("Error", ""))
                if context in {"startup_mp_diag_invalid", "startup_mp_diag_limit"}:
                    return context
            elif state["Status"] == "running" and state["Running"]:
                context = ("startup_mp_unhealthy" if health and health["Status"] == "unhealthy"
                           else "startup_mp_running")
            else:
                return "startup_mp_diag_invalid"
            # Keep validated state even if optional log collection fails.
            fallback = context
            logs = self._execute(
                ["docker", "logs", "--tail=20", "concordvoice-media-plane"], timeout=_MEDIA_DIAG_TIMEOUT)
            private = logs.stdout + "\n" + logs.stderr
            if size + len(private.encode("utf-8")) > 65536:
                return fallback
            if logs.returncode != 0:
                return context
            codes = {"EACCES": "permission", "EROFS": "readonly", "ENOENT": "missing_file",
                     "MODULE_NOT_FOUND": "missing_module", "ERR_MODULE_NOT_FOUND": "missing_module",
                     "ERR_DLOPEN_FAILED": "native_load", "ENOMEM": "memory",
                     "EAGAIN": "resource", "EMFILE": "resource", "ENFILE": "resource"}
            for line in private.splitlines():
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if (not isinstance(record, dict) or record.get("message") != "Fatal error during startup"
                        or not isinstance(record.get("error"), dict)):
                    continue
                code = record["error"].get("code")
                if isinstance(code, str) and code in codes:
                    context = "startup_mp_log_" + codes[code]
            return context
        except Exception:
            # The original COMMAND_FAILED and child exit remain authoritative.
            return fallback

    def _guarded_preparation(self) -> None:
        self._expect_refusal(
            ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"), "up"],
            "security-event log boundary missing: /var/log/concord-security",
            "GUARD_LOG_INVALID", "render", "local_only")
        preparation = (["selfhost-security-event-logging.sh", "security-event-logging"] if self.bundle_identity is not None
                       else ["provision-production.sh", "security-event-logging"])
        self._run(["sudo", "-n", "bash",
                   str(self.workspace / "infrastructure/deploy" / preparation[0]),
                   *preparation[1:]])
        if self._ships_db_roles():
            self._expect_refusal(
                ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"), "up"],
                "selfhost-db-roles: the database secret files are missing",
                "DB_ROLES_INVALID", "render", "db_role_secrets")
            self._prepare_db_secrets()
        self._expect_refusal(
            ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"), "up"],
            "self-host TLS material refused", "GUARD_TLS_INVALID", "render", "coturn_mount")
        provision = ["sudo", "-n", "bash",
                     str(self.workspace / "infrastructure/deploy/provision-cert.sh"),
                     "local", "--host", "ci-selfhost.example.test", "--ip", "127.0.0.1"]
        if self.bundle_identity is None or self.bundle_identity["schema"] != _ATTESTED_IDENTITY_SCHEMA:
            self._run(provision)
            return

        try:
            self._run(provision, timeout=_ATTESTED_TLS_PROVISION_TIMEOUT)
        except AcceptanceError as error:
            if error.code == "COMMAND_FAILED":
                self.assertion = ("tls_provision_timeout" if error.returncode == 124
                                  else "tls_provision_command")
            raise

    def _activate_nginx(self) -> None:
        """Install and activate the host vhost rendered by the shipped installer."""
        self.stage, self.assertion = "render", "nginx_vhost"
        rendered_vhost = self.workspace / "infrastructure/deploy/nginx/concordvoice.rendered.conf"
        if (not rendered_vhost.is_file() or rendered_vhost.is_symlink()
                or not rendered_vhost.resolve().is_relative_to(self.workspace.resolve())):
            _fail("ROUTE_INVALID")
        self._run(["sudo", "-n", "install", "-o", "root", "-g", "root", "-m", "0644",
                   str(rendered_vhost), "/etc/nginx/conf.d/concordvoice.conf"])
        self.assertion = "nginx_service_enable"
        self._run(["sudo", "-n", "systemctl", "enable", "nginx"])
        self.assertion = "nginx_config"
        nginx_test = ["sudo", "-n", "nginx", "-t"]
        if self.bundle_identity is None or self.bundle_identity["schema"] != _ATTESTED_IDENTITY_SCHEMA:
            nginx_test.extend(["-c", "/etc/nginx/concord-selfhost-ci.conf"])
        self._run(nginx_test)
        self.assertion = "nginx_service_start"
        self._run(["sudo", "-n", "systemctl", "start", "nginx"])
        self.assertion = "nginx_service_active"
        self._run(["sudo", "-n", "systemctl", "is-active", "--quiet", "nginx"])
        self.assertion = "nginx_service_reload"
        self._run(["sudo", "-n", "systemctl", "reload", "nginx"])
        self._record("render", "local_only", "PASS")

    def _observe_live(self, rendered: dict) -> None:
        self.stage, self.assertion = "observe", "selected_stack"
        project = self._project_name()
        public_bundle = self.bundle_identity is not None
        services = _active_services(rendered, project, public_bundle=public_bundle)
        names = [cfg.get("container_name") for cfg in services.values()]
        if any(not isinstance(name, str) or not name for name in names):
            _fail("RENDERED_IDENTITY_INVALID")
        deadline = time.monotonic() + _LIVE_READY_TIMEOUT
        starting_error: AcceptanceError | None = None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if starting_error is not None:
                    self._record("observe", "live_coturn_starting", "FAIL", starting_error.code)
                    raise starting_error
                raise AcceptanceError("COMMAND_FAILED", 124)
            raw = self._run(["docker", "inspect", "--type", "container", "--format",
                             _INSPECT_TEMPLATE, *names], timeout=min(8, remaining))
            self.assertion = "selected_stack"
            containers = _normalize_inspect(_inspect_rows(raw.stdout))
            try:
                validate_live(containers, project, rendered, public_bundle=public_bundle)
            except AcceptanceError as exc:
                if exc.code != "LIVE_STATE_INVALID":
                    raise
                self.assertion = _LIVE_STATE_ASSERTIONS.get(exc.service, "selected_stack")
                if exc.service != "coturn":
                    raise
                # The validator checks all identities, mounts, ports and other
                # service states before returning this fixed service failure.
                coturn = next(item for item in containers if item["service"] == "coturn")
                if coturn["state"] != "running":
                    category = "live_coturn_not_running"
                elif coturn["health"] == "starting" and coturn["exit_code"] is None:
                    category = "live_coturn_starting"
                elif coturn["health"] == "unhealthy":
                    category = "live_coturn_unhealthy"
                else:
                    category = "live_coturn_health_invalid"
                remaining = deadline - time.monotonic()
                if category == "live_coturn_starting" and remaining > 0:
                    starting_error = exc
                    time.sleep(self._bounded_timeout(min(2, remaining)))
                    continue
                self._record("observe", category, "FAIL", exc.code)
                raise
            if time.monotonic() >= deadline:
                if starting_error is not None:
                    self.assertion = "live_coturn_state"
                    self._record("observe", "live_coturn_starting", "FAIL", starting_error.code)
                    raise starting_error
                raise AcceptanceError("COMMAND_FAILED", 124)
            break
        if public_bundle:
            self.assertion = "disabled_agent"
            # Named inspection alone cannot prove the inactive managed agent
            # stayed absent. Bind every same-project container, including
            # stopped containers, to the exact validated public runtime.
            if set(self._project_inventory()) != {item["id"] for item in containers}:
                _fail("LIVE_SERVICE_SET_INVALID")
        self._delivered_tls_metadata()
        self._record("observe", "selected_stack", "PASS")
        self._record("observe", "port_posture", "PASS")
        self._record("observe", "coturn_mount", "PASS")
        self._record("observe", "disabled_agent", "PASS")

    def _delivered_tls_metadata(self) -> None:
        """Verify the four delivered Coturn TLS objects without reading contents."""
        self.stage, self.assertion = "observe", "delivered_tls_metadata"
        result = self._run([
            "stat", "-c", "%F|%u|%g|%a|%s",
            "/opt/concord/certs", "/opt/concord/certs/coturn",
            "/opt/concord/certs/coturn/cert.pem",
            "/opt/concord/certs/coturn/key.pem",
        ])
        rows = result.stdout.splitlines()
        if len(rows) != 4:
            _fail("TLS_LEAF_INVALID")
        expected = (
            ("directory", 0, 0, 0o711),
            ("directory", 0, 0, 0o711),
            ("regular file", 0, 0, 0o444),
            ("regular file", 65534, 65533, 0o400),
        )
        for row, (kind, uid, gid, mode) in zip(rows, expected):
            match = re.fullmatch(r"([^|]+)\|([0-9]+)\|([0-9]+)\|([0-7]+)\|([0-9]+)", row)
            if (not match or match.group(1) != kind
                    or int(match.group(2)) != uid or int(match.group(3)) != gid
                    or int(match.group(4), 8) != mode or int(match.group(5)) <= 0):
                _fail("TLS_LEAF_INVALID")
        self._record("observe", "delivered_tls_metadata", "PASS")

    def _route(self, url: str, expected: str | dict[str, Any] | None, label: str,
               *, required_fields: dict[str, type] | None = None,
               exact_fields: bool = False, trust_cert: str = _LOCAL_CERT) -> None:
        self.stage, self.assertion = "observe", "local_only"
        curl = ["curl", "--silent", "--show-error", "--include", "--max-time",
                str(_ROUTE_TIMEOUT), "--http1.1"]
        if url.startswith("https://"):
            host = url.split("/", 3)[2]
            curl.extend(["--resolve", f"{host}:443:127.0.0.1", "--cacert",
                         trust_cert])
        curl.append(url)
        result = self._run(curl, timeout=_ROUTE_TIMEOUT + 5)
        lines = result.stdout.splitlines()
        split = re.split(r"\r?\n\r?\n", result.stdout, maxsplit=1)
        if len(split) == 2:
            response_headers, body = split
        else:
            response_headers = lines[0] if lines else ""
            body = "\n".join(lines[1:]) if lines else ""
        status_line = response_headers.splitlines()[0] if response_headers else ""
        body = body.rstrip("\r\n")
        body_valid = body == expected if isinstance(expected, str) else False
        if isinstance(expected, dict):
            try:
                payload = json.loads(body)
            except (TypeError, json.JSONDecodeError):
                payload = None
            if isinstance(payload, dict):
                body_valid = all(
                    type(payload.get(key)) is type(value) and payload.get(key) == value
                    for key, value in expected.items()
                ) and all(
                    key in payload and isinstance(payload[key], value_type)
                    for key, value_type in (required_fields or {}).items()
                )
                if exact_fields:
                    body_valid = body_valid and set(payload) == (
                        set(expected) | set(required_fields or {})
                    )
        if expected is None:
            body_valid = False
            if body.startswith("0"):
                try:
                    packet = json.loads(body[1:])
                except (TypeError, json.JSONDecodeError):
                    packet = None
                if isinstance(packet, dict):
                    sid = packet.get("sid")
                    upgrades = packet.get("upgrades")
                    body_valid = (
                        isinstance(sid, str) and bool(sid.strip())
                        and isinstance(upgrades, list)
                        and all(isinstance(upgrade, str) for upgrade in upgrades)
                        and all(type(packet.get(field)) is int and packet[field] > 0
                                for field in ("pingInterval", "pingTimeout", "maxPayload"))
                    )
        if not status_line.startswith("HTTP/1.1 200") or not body_valid:
            _fail("ROUTE_INVALID")

    def _copy_attested_local_cert(self) -> str:
        """Read only the public leaf across the provisioner's private directory boundary."""
        self.stage, self.assertion = "observe", "served_tls_leaf"
        if self.scratch is None:
            _fail("TLS_LEAF_INVALID")
        pem = self._run(["sudo", "-n", "openssl", "x509", "-in", _LOCAL_CERT,
                         "-outform", "PEM"]).stdout
        if len(pem) > 16384 or not re.fullmatch(
                r"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/]{1,64}={0,2}\n)+-----END CERTIFICATE-----\n",
                pem):
            _fail("TLS_LEAF_INVALID")
        certificate = Path(self.scratch.name) / "local-ca.pem"
        try:
            fd = os.open(certificate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(pem)
        except OSError:
            _fail("TLS_LEAF_INVALID")
        return str(certificate)

    def _tls_leaf(self, trust_cert: str) -> None:
        self.stage, self.assertion = "observe", "served_tls_leaf"
        source = self._run(["openssl", "x509", "-in",
                            trust_cert, "-noout",
                            "-fingerprint", "-sha256"])
        source_match = re.search(r"(?i)Fingerprint=([A-F0-9:]+)", source.stdout)
        if not source_match:
            _fail("TLS_LEAF_INVALID")
        probe_argv = ["openssl", "s_client", "-connect", "127.0.0.1:5349",
                      "-servername", "turn.ci-selfhost.example.test",
                      "-verify_hostname", "turn.ci-selfhost.example.test",
                      "-CAfile", trust_cert,
                      "-verify_return_error", "-showcerts"]
        served = self._run(probe_argv, timeout=_ROUTE_TIMEOUT)
        self.stage = "observe"
        fingerprint = self._run(["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
                                input_text=served.stdout)
        served_match = re.search(r"(?i)Fingerprint=([A-F0-9:]+)", fingerprint.stdout)
        if not served_match or source_match.group(1).upper() != served_match.group(1).upper():
            _fail("TLS_LEAF_INVALID")
        self._record("observe", "served_tls_leaf", "PASS")

    def _local_observations(self) -> None:
        self.stage, self.assertion = "observe", "local_only"
        # Keep each route independent: the direct app probes and the two
        # nginx-owned responses prove separate local boundaries.
        cp_health = {"status": "healthy", "service": "control-plane"}
        mp_health = {"status": "healthy", "service": "media-plane"}
        attested = self.bundle_identity is not None and self.bundle_identity["schema"] == _ATTESTED_IDENTITY_SCHEMA
        self._route("http://127.0.0.1:8080/health", cp_health, "control-local",
                    exact_fields=True)
        self._route("http://127.0.0.1:8080/readyz",
                    {"status": "ready", "service": "control-plane"}, "control-ready",
                    required_fields={"checks": list}, exact_fields=True)
        self._route("http://127.0.0.1:3000/health", mp_health, "media-local")
        if attested:
            self._route("http://127.0.0.1:3000/readyz",
                        {"ready": True, "voiceEnforcementProtocol": 4,
                         "voiceEnforcementTransportOK": True, "voiceEnforcementAdmissionGranted": True},
                        "media-ready", required_fields={"nodeBootId": str}, exact_fields=True)
        else:
            self._route("http://127.0.0.1:3000/readyz",
                        {"ready": True, "voiceEnforcementProtocol": 3}, "media-ready",
                        exact_fields=True)
        trust_cert = self._copy_attested_local_cert() if attested else _LOCAL_CERT
        self._route("https://api.ci-selfhost.example.test/health", cp_health, "nginx-api",
                    exact_fields=True, trust_cert=trust_cert)
        self._route("https://api.ci-selfhost.example.test/nginx-health", "ok", "nginx-owned",
                    trust_cert=trust_cert)
        self._route("https://media.ci-selfhost.example.test/socket.io/?EIO=4&transport=polling",
                    None, "nginx-media", trust_cert=trust_cert)
        self._tls_leaf(trust_cert)
        self._record("observe", "local_only", "PASS")

    def _database_row(self) -> None:
        self.stage, self.assertion = "lifecycle", "data_survives_restart"
        compose = ["docker", "compose", "-p", self._project_name()]
        for name in _SELECTED_FILES:
            compose.extend(["-f", str(self.workspace / name)])
        insert_sql = ("CREATE TABLE IF NOT EXISTS selfhost_acceptance_2505 "
                      "(id text PRIMARY KEY); INSERT INTO selfhost_acceptance_2505 "
                      "(id) VALUES ('owned-row') ON CONFLICT (id) DO NOTHING;")
        self._run([*compose, "exec", "-T", "postgres", "psql", "-U", "concord",
                   "-d", "concord", "-c", insert_sql])
        select_sql = "SELECT id FROM selfhost_acceptance_2505 WHERE id = 'owned-row';"
        initial = self._run([*compose, "exec", "-T", "postgres", "psql", "-U",
                             "concord", "-d", "concord", "-t", "-A", "-c", select_sql])
        if initial.stdout.strip() != "owned-row":
            _fail("DATA_SURVIVAL_INVALID")
        for verb in ("stop", "down"):
            if verb == "stop":
                self.stage, self.assertion = "lifecycle", "stopped_health"
                self._wrapper("stop", timeout=_STOP_TIMEOUT)
                stopped = self._execute(
                    ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"), "health"],
                    timeout=_HOST_TIMEOUT)
                if (stopped.returncode <= 0 or stopped.returncode == 124
                        or "control-plane unhealthy" not in (stopped.stdout + stopped.stderr)):
                    _fail("LIFECYCLE_HEALTH_INVALID", stopped.returncode)
                self._record("lifecycle", "stopped_health", "PASS")
            self.stage, self.assertion = "lifecycle", "data_survives_restart"
            self._wrapper("up", timeout=_START_TIMEOUT)
            readback = self._run([*compose, "exec", "-T", "postgres", "psql", "-U",
                                  "concord", "-d", "concord", "-t", "-A", "-c", select_sql])
            if readback.stdout.strip() != "owned-row":
                _fail("DATA_SURVIVAL_INVALID")
            self._record("lifecycle", "data_survives_restart", "PASS")
            if verb == "stop":
                self.stage, self.assertion = "lifecycle", "plain_down_preserves_volumes"
                self._wrapper("down", timeout=_STOP_TIMEOUT)
        self._record("lifecycle", "plain_down_preserves_volumes", "PASS")

    def _ships_db_roles(self) -> bool:
        return (self.bundle_identity is not None
                and self.bundle_identity["schema"] == _ATTESTED_IDENTITY_SCHEMA
                and _DB_ROLES_HELPER in self.bundle_paths)

    def _prepare_db_secrets(self) -> CommandResult:
        # Root writes the owner secret files; the operator's `up` cannot.
        return self._run(["sudo", "-n", "bash", str(self.workspace / _DB_ROLES_HELPER), "init-secrets"])

    def _ships_nats_credentials(self) -> bool:
        return (self.bundle_identity is not None
                and self.bundle_identity["schema"] == _ATTESTED_IDENTITY_SCHEMA
                and {_NATS_CREDENTIALS_HELPER, _NATS_KEYS_HELPER} <= self.bundle_paths)

    def _prepare_nats_credentials(self, stage: str) -> None:
        """Have root provision the archived helper, then prove the operator can verify it."""
        if not self._ships_nats_credentials():
            return
        self.stage, self.assertion = stage, "nats_credentials"
        helper = self.workspace / _NATS_CREDENTIALS_HELPER
        env_file = self.workspace / _INSTALL_ENV_NAME
        self._run(["sudo", "-n", "bash", str(helper), "ensure", str(env_file)])
        self._run(["bash", str(helper), "verify", str(env_file)])
        self._record(stage, "nats_credentials", "PASS")

    def _compose(self) -> list[str]:
        compose = ["docker", "compose", "-p", self._project_name()]
        for name in _SELECTED_FILES:
            compose.extend(["-f", str(self.workspace / name)])
        return compose

    def _owner_query(self, sql: str) -> str:
        """One tuples-only, unaligned query as the database owner."""
        return self._run([*self._compose(), "exec", "-T", "postgres", "psql", "-U", "concord",
                          "-d", "concord", "-X", "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql]).stdout

    def _runtime_password(self) -> str:
        values = _env_values(self.workspace / ".env", "POSTGRES_APP_PASSWORD")
        if len(values) != 1 or not re.fullmatch(r"[0-9a-f]{64}", values[0]):
            _fail("DB_ROLES_INVALID")
        return values[0]

    def _runtime_role_checks(self, stage: str) -> None:
        """The `\\du` attributes of the runtime login role, then a refused CREATE TABLE."""
        self.stage, self.assertion = stage, "runtime_role_attributes"
        if self._owner_query(_RUNTIME_ROLE_ATTRIBUTES_SQL) != _RUNTIME_ROLE_ATTRIBUTES + "\n":
            _fail("DB_ROLES_INVALID")
        self._record(stage, "runtime_role_attributes", "PASS")
        self.stage, self.assertion = stage, "runtime_role_ddl_refused"
        password = self._runtime_password()
        result = self._execute([*self._compose(), "exec", "-T", "postgres", "sh", "-c",
                                _RUNTIME_DDL_PROBE, "sh", _RUNTIME_LOGIN_ROLE],
                               timeout=_HOST_TIMEOUT, input_text=password + "\n")
        if (result.returncode <= 0 or result.returncode == 124
                or not _INSUFFICIENT_PRIVILEGE.search(result.stdout + result.stderr)):
            _fail("DB_ROLES_INVALID", result.returncode)
        self._record(stage, "runtime_role_ddl_refused", "PASS")

    def _lifecycle(self) -> None:
        self.stage, self.assertion = "lifecycle", "data_survives_restart"
        self._wrapper("health")
        self._record("lifecycle", "selected_stack", "PASS")
        self._wrapper("status")
        self._record("lifecycle", "selected_stack", "PASS")
        log_sample = self._execute(
            ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"),
             "logs", "--no-follow", "--tail=20", "postgres"], timeout=8)
        if log_sample.returncode != 0 or not log_sample.stdout.strip():
            raise AcceptanceError("LIFECYCLE_LOGS_INVALID", log_sample.returncode)
        self._record("lifecycle", "evidence_safety", "PASS")
        self._expect_refusal(["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"),
                              "logs", "not-a-service"], "selfhost-storage: unknown log service",
                             "LIFECYCLE_LOGS_INVALID", "lifecycle", "evidence_safety",
                             require_empty=False)
        self._expect_refusal(["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"),
                              "unknown"], "unknown verb: unknown",
                             "LIFECYCLE_UNKNOWN_INVALID", "lifecycle", "evidence_safety",
                             require_empty=False)
        self._database_row()

    def run(self) -> dict:
        started_at = time.monotonic()
        try:
            self._admit_identity()
            self.deadline = started_at + self._run_budget()
            if isinstance(self.executor, _SUBPROCESS_EXECUTOR_TYPE):
                self.scratch = tempfile.TemporaryDirectory(prefix="selfhost-acceptance-",
                                                            dir=self.workspace)
                docker_config = Path(self.scratch.name) / "docker-config"
                docker_config.mkdir(mode=0o700)
                self.executor.docker_config = docker_config
            self._host_facts()
            self._project_identity()
            self._project_is_empty()
            self._snapshot_sources()
            self._installer()
            self._prepare_nats_credentials("render")
            rendered = self._compose_model()
            self._guarded_preparation()
            self._activate_nginx()
            self.stage, self.assertion = "observe", "selected_stack"
            self._wrapper("up", timeout=_START_TIMEOUT)
            self._observe_live(rendered)
            self._local_observations()
            if self._ships_db_roles():
                self._runtime_role_checks("observe")
            self._lifecycle()
            self._sources_unchanged()
            self._record("privacy", "evidence_safety", "PASS")
            record = self._evidence_record()
            self._flush_evidence()
            self._bounded_timeout(_HOST_TIMEOUT)
            return record
        except AcceptanceError as exc:
            self._record(self.stage, self.assertion, "FAIL", exc.code)
            self._flush_evidence()
            raise
        finally:
            if self.scratch is not None:
                self.scratch.cleanup()


class UpgradeRunner(AcceptanceRunner):
    """Install the previous admitted release, then update it to the candidate (#220).

    The update follows docs/runbooks/selfhost-archive-update.md: keep a
    rollback point (stop, copy the NATS volume, start postgres, back up), copy
    `.env` into the staged tree, stop, down, move the trees, prepare the
    database secrets as root, then `up`, `status` and `health` from the
    original installation path. Restore accepts only same-release archives,
    so the lane ends with the rollback in docs/runbooks/selfhost-backup-restore.md
    when the previous release did not ship the database roles: `down`,
    `db-roles-rollback --confirm`, the previous tree back at the original path,
    the NATS copy back, the previous release's restore of the pre-upgrade
    backup, then `health`, the seeded counts, the previous schema version and
    no runtime roles.
    """

    def __init__(self, executor: Any, workspace: Path, evidence_directory: Path,
                 bundle_identity: Path, previous_identity: Path, candidate_tree: Path):
        super().__init__(executor, workspace, evidence_directory, previous_identity)
        self.candidate_identity_path = bundle_identity
        self.candidate_tree = candidate_tree
        self.previous_identity: dict | None = None
        self.previous_paths: set[str] = set()
        self.backup_archive: Path | None = None
        self.rendered: dict | None = None
        self.rollback_root: Path | None = None
        # The NATS volume, the postgres image and the postgres container.
        self.rollback_targets: tuple[str, str, str] | None = None

    def _run_budget(self) -> int:
        return _UPGRADE_RUN_TIMEOUT

    def _admit_identity(self) -> None:
        # The shared admission checks the protected context and binds the
        # previous identity to the installed tree.
        super()._admit_identity()
        previous, previous_paths = self.bundle_identity, self.bundle_paths
        self.bundle_identity = None
        code = "BUNDLE_IDENTITY_INVALID"
        tree = self.candidate_tree
        if (not isinstance(tree, Path) or not tree.is_absolute() or tree.is_symlink() or not tree.is_dir()
                or tree.parent == self.workspace.parent or (tree / ".env").exists() or (tree / ".env").is_symlink()):
            _fail(code)
        candidate, candidate_paths = verify_bundle_identity(self.candidate_identity_path, tree)
        if (previous is None or previous["schema"] != _ATTESTED_IDENTITY_SCHEMA
                or candidate["schema"] != _ATTESTED_IDENTITY_SCHEMA
                or any(previous[key] != candidate[key]
                       for key in ("acceptance_sha", "acceptance_run_id", "acceptance_run_attempt"))
                or previous["build_run_id"] == candidate["build_run_id"]
                or previous["artifact_id"] == candidate["artifact_id"]
                or Path(previous["archive_path"]).parent == Path(candidate["archive_path"]).parent
                or release_key(previous["version"]) >= release_key(candidate["version"])
                or _DB_ROLES_HELPER not in candidate_paths
                or not {_NATS_CREDENTIALS_HELPER, _NATS_KEYS_HELPER} <= candidate_paths):
            _fail(code)
        self.previous_identity, self.previous_paths = previous, set(previous_paths)
        self.bundle_identity, self.bundle_paths = candidate, previous_paths
        self.candidate_paths = candidate_paths

    def _ships_db_roles(self) -> bool:
        # The install steps run the previous release, so its own payload decides.
        return _DB_ROLES_HELPER in self.bundle_paths

    def _evidence_record(self) -> dict:
        record = super()._evidence_record()
        if self.previous_identity is None:
            return record
        previous = self.previous_identity
        record.update(schema=_UPGRADE_EVIDENCE_SCHEMA, previous_tag=previous["tag"],
                      previous_source_sha=previous["source_sha"],
                      previous_bundle_sha256=previous["bundle_sha256"],
                      previous_build_run_id=previous["build_run_id"])
        return record

    def _step(self, assertion: str) -> None:
        self.stage, self.assertion = "upgrade", assertion

    def _counts(self) -> str:
        counts = self._owner_query(_UPGRADE_COUNTS_SQL)
        if not re.fullmatch(r"[0-9]{1,12}(\|[0-9]{1,12}){3}\n", counts):
            _fail("UPGRADE_INVALID")
        return counts

    def _migrations(self) -> str:
        rows = self._owner_query(_UPGRADE_MIGRATIONS_SQL)
        if not re.fullmatch(r"[1-9][0-9]{0,11}\|f\n", rows):
            _fail("UPGRADE_INVALID")
        return rows

    def _rollback_targets(self) -> tuple[str, str, str]:
        """The NATS volume, postgres image and postgres container of the rendered model.

        Docker must list exactly one volume with this project's and service
        volume's compose labels, and it must be the rendered name.
        """
        project = self._project_name()
        rendered = self.rendered
        try:
            postgres = rendered["services"]["postgres"]
            image = postgres["image"]
            container = postgres.get("container_name") or f"{project}-postgres-1"
            sources = [mount["source"] for mount in rendered["services"]["nats"]["volumes"]
                       if mount.get("type") == "volume" and mount.get("target") == "/data"]
            names = [rendered["volumes"][source]["name"] for source in sources]
        except (AttributeError, KeyError, TypeError):
            _fail("UPGRADE_INVALID")
        if (len(sources) != 1 or not isinstance(sources[0], str) or not _VOLUME_RE.fullmatch(sources[0])
                or not isinstance(names[0], str) or not _VOLUME_RE.fullmatch(names[0])
                or not isinstance(image, str) or not _UPGRADE_IMAGE_RE.fullmatch(image)
                or not isinstance(container, str) or not _VOLUME_RE.fullmatch(container)):
            _fail("UPGRADE_INVALID")
        listed = self._run(["docker", "volume", "ls", "--quiet",
                            "--filter", f"label=com.docker.compose.project={project}",
                            "--filter", f"label=com.docker.compose.volume={sources[0]}"]).stdout.split()
        if listed != names:
            _fail("UPGRADE_INVALID")
        return names[0], image, container

    def _backup(self) -> None:
        self._step("pre_upgrade_backup")
        runner_temp = os.environ.get("RUNNER_TEMP", "")
        if not runner_temp:
            _fail("UPGRADE_INVALID")
        backup_root = Path(runner_temp).absolute() / "upgrade-backup"
        rollback_root = Path(runner_temp).absolute() / "upgrade-rollback"
        if any(path.exists() or path.is_symlink() for path in (backup_root, rollback_root)):
            _fail("UPGRADE_INVALID")
        # The rollback point: the backup does not hold NATS, and the previous
        # media plane does not start on NATS state the candidate wrote.
        volume, image, container = self._rollback_targets()
        self._run(["mkdir", "-m", "0700", "--", str(rollback_root)])
        self._wrapper("stop", timeout=_STOP_TIMEOUT)
        self._run(["docker", "run", "--rm", "--entrypoint", "sh", "-v", f"{volume}:/data:ro",
                   "-v", f"{rollback_root}:/out", image, "-c", _UPGRADE_NATS_SAVE],
                  timeout=_UPGRADE_RESTORE_TIMEOUT)
        if self._run(["stat", "-c", "%a", "--", str(rollback_root / _UPGRADE_NATS_COPY)]).stdout != "600\n":
            _fail("UPGRADE_INVALID")
        self._run(["docker", "start", container])
        self.rollback_root, self.rollback_targets = rollback_root, (volume, image, container)
        result = self._wrapper("backup", "--out", str(backup_root), "--json", timeout=_UPGRADE_RESTORE_TIMEOUT)
        try:
            report = _unique_json(result.stdout.encode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            _fail("UPGRADE_INVALID")
        name = report.get("archive")
        if (set(report) != {"schema", "ok", "archive"} or report.get("schema") != 1 or report.get("ok") is not True
                or not isinstance(name, str) or not _BACKUP_NAME_RE.fullmatch(name)):
            _fail("UPGRADE_INVALID")
        archive = backup_root / name
        if archive.is_symlink() or not archive.is_file():
            _fail("UPGRADE_INVALID")
        self.backup_archive = archive
        self._record("upgrade", "pre_upgrade_backup", "PASS")

    def _switch(self) -> None:
        self._step("archive_switch")
        install_root, target_root = self.workspace, self.candidate_tree
        prior_root = target_root.parent / ("prior-" + install_root.name)
        if prior_root.exists() or prior_root.is_symlink():
            _fail("UPGRADE_INVALID")
        self._switch_file_step("env_copy", ["install", "-m", "0600", "--", str(install_root / ".env"),
                                            str(target_root / ".env")])
        self._wrapper("stop", timeout=_STOP_TIMEOUT)
        self._wrapper("down", timeout=_STOP_TIMEOUT)
        self._wrapper("status", "--json")
        try:
            same_device = install_root.stat().st_dev == target_root.stat().st_dev == prior_root.parent.stat().st_dev
        except OSError:
            same_device = False
        if not same_device:
            _fail("UPGRADE_INVALID")
        self._switch_file_step("move_prior", ["mv", "-T", "--", str(install_root), str(prior_root)])
        self._switch_file_step("move_candidate", ["mv", "-T", "--", str(target_root), str(install_root)])
        self.bundle_paths = self.candidate_paths
        self._record("upgrade", "archive_switch", "PASS")

    def _switch_file_step(self, step: str, argv: list[str]) -> None:
        """Run one file step of the switch; on failure name the step and cause, never the output."""
        try:
            result = self._execute(argv, timeout=_HOST_TIMEOUT)
        except AcceptanceError as exc:
            if exc.code == "COMMAND_FAILED":
                self._record("upgrade", f"switch_{step}_{_unstarted_failure_class(exc)}", "FAIL",
                             "COMMAND_FAILED")
            raise
        if result.returncode != 0:
            cause = "timeout" if result.returncode == 124 else _switch_failure_class(result.stderr)
            self._record("upgrade", f"switch_{step}_{cause}", "FAIL", "COMMAND_FAILED")
            raise AcceptanceError("COMMAND_FAILED", result.returncode)

    def _start_candidate(self, previous_prepared: bool) -> None:
        self._prepare_nats_credentials("upgrade")
        self._step("db_role_secrets")
        wrapper = ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost"), "up"]
        if not previous_prepared:
            # The moved `.env` has not been migrated yet, so `up` must refuse
            # until root has run the back-fill.
            refused = self._execute(wrapper, timeout=_HOST_TIMEOUT)
            if (refused.returncode <= 0 or refused.returncode == 124
                    or "selfhost-db-roles: the database owner password has not been moved to its secret files"
                    not in refused.stdout + refused.stderr):
                _fail("UPGRADE_INVALID", refused.returncode)
        self._prepare_db_secrets()
        self._record("upgrade", "db_role_secrets", "PASS")
        self._step("candidate_started")
        started = self._wrapper("up", timeout=_START_TIMEOUT)
        expected = "login unchanged" if previous_prepared else "login updated"
        if f"selfhost-db-roles: {expected}" not in started.stdout + started.stderr:
            _fail("UPGRADE_INVALID")
        self._wrapper("status", "--json")
        self._wrapper("health")
        self._record("upgrade", "candidate_started", "PASS")

    def _env_marker(self, previous_prepared: bool) -> None:
        self._step("env_marker")
        owner = _env_values(self.workspace / ".env", "POSTGRES_PASSWORD")
        if owner != [_DB_ROLES_MARKER]:
            _fail("UPGRADE_INVALID")
        preserved = self.workspace / ".env.pre-db-roles"
        if previous_prepared:
            # A release that ships the helper prepares at install and never back-fills.
            if preserved.exists() or preserved.is_symlink():
                _fail("UPGRADE_INVALID")
        else:
            try:
                info = preserved.lstat()
                operator = (self.workspace / ".env").lstat().st_uid
            except OSError:
                _fail("UPGRADE_INVALID")
            # The back-fill keeps the operator's original `.env` byte for byte, 0600.
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != operator):
                _fail("UPGRADE_INVALID")
        self._runtime_password()
        self._record("upgrade", "env_marker", "PASS")

    def _secret_files(self) -> None:
        self._step("secret_files")
        result = self._run(["sudo", "-n", "stat", "-c", "%n %a %u %h", "--", *_DB_SECRET_FILES])
        expected = "".join(f"{path} 400 {uid} 1\n" for path, uid in zip(_DB_SECRET_FILES, _DB_SECRET_OWNERS))
        if result.stdout != expected:
            _fail("UPGRADE_INVALID")
        self._record("upgrade", "secret_files", "PASS")

    def _upgrade(self) -> None:
        self._step("previous_install")
        previous_prepared = self._ships_db_roles()
        self._wrapper("up", timeout=_START_TIMEOUT)
        self._wrapper("health")
        self._record("upgrade", "previous_install", "PASS")
        self._step("previous_seeded")
        self._owner_query(_UPGRADE_SEED_SQL)
        before = self._counts()
        users, servers, messages, seeded = (int(n) for n in before.split("|"))
        if min(users, servers, messages) < 1 or seeded != 1:
            _fail("UPGRADE_INVALID")
        previous_migrations = self._migrations()
        self._record("upgrade", "previous_seeded", "PASS")
        self._backup()
        self._switch()
        self._start_candidate(previous_prepared)
        self._step("data_preserved")
        if self._counts() != before:
            _fail("UPGRADE_INVALID")
        self._record("upgrade", "data_preserved", "PASS")
        self._runtime_role_checks("upgrade")
        self._env_marker(previous_prepared)
        self._secret_files()
        self._step("rerun_unchanged")
        migrations = self._migrations()
        rerun = self._wrapper("up", timeout=_START_TIMEOUT)
        if ("selfhost-db-roles: login unchanged" not in rerun.stdout + rerun.stderr
                or self._migrations() != migrations):
            _fail("UPGRADE_INVALID")
        self._record("upgrade", "rerun_unchanged", "PASS")
        # db-roles-rollback leads back to the release before the database
        # roles. A previous release that shipped them has no such rollback,
        # and its evidence carries no rollback row.
        if not previous_prepared:
            self._rollback(before, previous_migrations, migrations)

    def _rollback(self, before: str, previous_migrations: str, candidate_migrations: str) -> None:
        self._step("rollback")
        if self.backup_archive is None or self.rollback_root is None or self.rollback_targets is None:
            _fail("UPGRADE_INVALID")
        volume, image, _ = self.rollback_targets
        install_root, rolled_back = self.workspace, self.candidate_tree
        prior_root = rolled_back.parent / ("prior-" + install_root.name)
        self._wrapper("down", timeout=_STOP_TIMEOUT)
        result = self._wrapper("db-roles-rollback", "--confirm", timeout=_UPGRADE_RESTORE_TIMEOUT)
        if _UPGRADE_ROLLBACK_LINE not in result.stdout + result.stderr:
            _fail("UPGRADE_INVALID")
        if (rolled_back.exists() or rolled_back.is_symlink() or prior_root.is_symlink()
                or not prior_root.is_dir()):
            _fail("UPGRADE_INVALID")
        try:
            same_device = install_root.stat().st_dev == prior_root.stat().st_dev == rolled_back.parent.stat().st_dev
        except OSError:
            same_device = False
        if not same_device:
            _fail("UPGRADE_INVALID")
        self._run(["mv", "-T", "--", str(install_root), str(rolled_back)])
        self._run(["mv", "-T", "--", str(prior_root), str(install_root)])
        self.bundle_paths = set(self.previous_paths)
        self._run(["docker", "run", "--rm", "--entrypoint", "sh", "-v", f"{volume}:/data",
                   "-v", f"{self.rollback_root}:/in:ro", image, "-c", _UPGRADE_NATS_LOAD],
                  timeout=_UPGRADE_RESTORE_TIMEOUT)
        # The previous release restores its own archive as the operator.
        self._wrapper("restore", str(self.backup_archive), "--confirm", timeout=_UPGRADE_RESTORE_TIMEOUT)
        self._wrapper("health")
        migrations = self._migrations()
        if (self._counts() != before or migrations != previous_migrations or migrations == candidate_migrations
                or self._owner_query(_UPGRADE_RUNTIME_ROLES_SQL) != "0\n"):
            _fail("UPGRADE_INVALID")
        self._record("upgrade", "rollback", "PASS")

    def run(self) -> dict:
        started_at = time.monotonic()
        try:
            self._admit_identity()
            self.deadline = started_at + self._run_budget()
            if isinstance(self.executor, _SUBPROCESS_EXECUTOR_TYPE):
                self.scratch = tempfile.TemporaryDirectory(prefix="selfhost-acceptance-",
                                                            dir=self.workspace.parent)
                docker_config = Path(self.scratch.name) / "docker-config"
                docker_config.mkdir(mode=0o700)
                self.executor.docker_config = docker_config
            self._host_facts()
            self._project_identity()
            self._project_is_empty()
            self._installer()
            self._prepare_nats_credentials("render")
            self.rendered = self._compose_model()
            self._guarded_preparation()
            self._activate_nginx()
            self._upgrade()
            self._record("privacy", "evidence_safety", "PASS")
            record = self._evidence_record()
            self._flush_evidence()
            self._bounded_timeout(_HOST_TIMEOUT)
            return record
        except AcceptanceError as exc:
            self._record(self.stage, self.assertion, "FAIL", exc.code)
            if self.bundle_identity is not None and self.previous_identity is not None:
                self._flush_evidence()
            raise
        finally:
            if self.scratch is not None:
                self.scratch.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run admitted local self-host acceptance checks")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fresh-host", action="store_true")
    mode.add_argument("--blocked-prerequisite", choices=("host-packages",))
    mode.add_argument("--upgrade-host", action="store_true")
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--bundle-identity")
    parser.add_argument("--previous-identity")
    parser.add_argument("--candidate-tree")
    args = parser.parse_args(argv)
    # Upgrade mode takes both identities and the staged candidate tree; no other mode takes either.
    upgrade_inputs = (args.bundle_identity, args.previous_identity, args.candidate_tree)
    if ((args.upgrade_host and not all(upgrade_inputs))
            or (not args.upgrade_host and (args.previous_identity or args.candidate_tree))):
        print("selfhost-acceptance: FAIL BUNDLE_IDENTITY_INVALID")
        return 1
    workspace = Path.cwd()
    runner_temp = os.environ.get("RUNNER_TEMP")
    evidence = Path(args.evidence_dir).absolute()
    try:
        if not runner_temp:
            _fail("HOST_FLOOR_INVALID")
        temp_root = Path(runner_temp).absolute()
        relative_evidence = evidence.relative_to(temp_root)
        if not relative_evidence.parts:
            _fail("EVIDENCE_PATH_INVALID")
        if args.upgrade_host:
            if not evidence.exists():
                evidence.mkdir(mode=0o700, parents=True)
            UpgradeRunner(SubprocessExecutor(workspace), workspace, evidence, Path(args.bundle_identity),
                          Path(args.previous_identity), Path(args.candidate_tree).absolute()).run()
            print("selfhost-acceptance: PASS LOCAL_ONLY UPGRADE; public checks UNVERIFIED")
            return 0
        if args.bundle_identity:
            if not evidence.exists():
                evidence.mkdir(mode=0o700, parents=True)
            runner = AcceptanceRunner(SubprocessExecutor(workspace), workspace, evidence,
                                      Path(args.bundle_identity))
            if args.blocked_prerequisite:
                try:
                    runner._admit_identity()
                    runner._record("host", "host_floors", "BLOCKED", "HOST_PREREQUISITES_FAILED")
                except AcceptanceError as exc:
                    runner._record("host", "host_floors", "FAIL", exc.code)
                    runner._flush_evidence()
                    raise
                runner._flush_evidence()
                print("selfhost-acceptance: BLOCKED HOST_PREREQUISITES_FAILED")
                return 0
            runner.run()
            print("selfhost-acceptance: PASS LOCAL_ONLY; public checks UNVERIFIED")
            return 0
        if args.blocked_prerequisite:
            env = os.environ
            sha = env.get("GITHUB_SHA", "")
            run_id = env.get("GITHUB_RUN_ID", "")
            if (platform.system() != "Linux" or not hasattr(os, "getuid") or os.getuid() == 0
                    or env.get("GITHUB_ACTIONS") != "true"
                    or not _ci_runner_profile_valid(env)
                    or env.get("RUNNER_OS") != "Linux"
                    or env.get("GITHUB_EVENT_NAME") != "pull_request"
                    or not _SHA_RE.fullmatch(sha)
                    or not _RUN_RE.fullmatch(run_id)
                    or not workspace.is_dir()):
                _fail("HOST_FLOOR_INVALID")
            result: CommandResult | None
            try:
                result = SubprocessExecutor(workspace).run(
                    ["git", "rev-parse", "HEAD"], timeout=_HOST_TIMEOUT)
            except AcceptanceError:
                result = None
            candidate = result.stdout.strip() if result is not None else ""
            code = ("HOST_PREREQUISITES_FAILED"
                    if result is not None and result.returncode == 0
                    and _SHA_RE.fullmatch(candidate)
                    and candidate.lower() == sha.lower()
                    else "HOST_FLOOR_INVALID")
            record = {
                "schema": 1,
                "candidate_sha": sha,
                "run_id": run_id,
                "runner_os": "ubuntu-24.04",
                "tool_versions": {"docker": "unavailable", "compose": "unavailable"},
                "local_only": True,
                "checks": [{"stage": "host", "assertion": "host_floors",
                            "status": "BLOCKED", "code": code}],
                "public_checks": "UNVERIFIED",
            }
            if not evidence.exists():
                evidence.mkdir(mode=0o700, parents=True)
            write_evidence(evidence, record)
            if code == "HOST_PREREQUISITES_FAILED":
                print("selfhost-acceptance: BLOCKED HOST_PREREQUISITES_FAILED")
                return 0
            print("selfhost-acceptance: FAIL HOST_FLOOR_INVALID")
            return 1
        if args.fresh_host:
            if not evidence.exists():
                evidence.mkdir(mode=0o700, parents=True)
        if not evidence.exists():
            _fail("EVIDENCE_PATH_INVALID")
        result = AcceptanceRunner(SubprocessExecutor(workspace), workspace, evidence).run()
    except AcceptanceError as exc:
        print(f"selfhost-acceptance: FAIL {exc.code}")
        return 1
    except (OSError, ValueError):
        print("selfhost-acceptance: FAIL EVIDENCE_PATH_INVALID")
        return 1
    print("selfhost-acceptance: PASS LOCAL_ONLY; public checks UNVERIFIED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
