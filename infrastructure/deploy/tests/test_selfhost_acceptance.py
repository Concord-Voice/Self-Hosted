#!/usr/bin/env python3
"""Pure validator and evidence contract tests for self-host acceptance (#2505).

These fixtures are owned projections of the selected Compose model and Docker
inspection data. They deliberately contain no container Env, command output,
credentials, or host data.
"""
from __future__ import annotations

import hashlib
import io
from collections import Counter
import ipaddress
import json
import math
import os
import signal
import subprocess
import time
from types import SimpleNamespace
from pathlib import Path
import re
import sys
import tempfile
import tarfile
import unittest
import unittest.mock as mock

if __package__:
    from .selfhost_acceptance_support import (
        SelfhostAcceptanceTests,
        ProtectedMainWorkflowTrustTests,
        PublicMirrorSourceWorkflowTrustTests,
        ManualDispatchVerifierRevisionTests,
        ManualSelfhostReleaseWorkflowTests,
        SelfhostPathFilterPolicyTests,
        AcceptanceWorkflowTests,
        OverlappedStaticQueueTests,
        TEST_BASH,
        TEST_PATH,
        ROOT,
        HELPER,
        SPEC,
        acceptance,
        PROJECT,
        SERVICES,
        PUBLIC_SERVICES,
        CONTAINER_NAMES,
        binding,
        port_range,
        rendered_model,
        live_projection,
        public_rendered_model,
    )
else:
    from selfhost_acceptance_support import (
        SelfhostAcceptanceTests,
        ProtectedMainWorkflowTrustTests,
        PublicMirrorSourceWorkflowTrustTests,
        ManualDispatchVerifierRevisionTests,
        ManualSelfhostReleaseWorkflowTests,
        SelfhostPathFilterPolicyTests,
        AcceptanceWorkflowTests,
        OverlappedStaticQueueTests,
        TEST_BASH,
        TEST_PATH,
        ROOT,
        HELPER,
        SPEC,
        acceptance,
        PROJECT,
        SERVICES,
        PUBLIC_SERVICES,
        CONTAINER_NAMES,
        binding,
        port_range,
        rendered_model,
        live_projection,
        public_rendered_model,
    )


class _OwnedExecutor:
    """A tiny stateful model of shipped commands; it never starts host work."""

    LOCAL_CERT_SOURCE = "/etc/letsencrypt/live/ci-selfhost.example.test/fullchain.pem"
    LOCAL_CERT_PEM = "-----BEGIN CERTIFICATE-----\nT1dORURfUFVCTElDX1RFU1RfTEVBRg==\n-----END CERTIFICATE-----\n"
    ATTESTED_MEDIA_READY = {
        "ready": True, "voiceEnforcementProtocol": 4,
        "nodeBootId": "aabbccdd-1234-4567-8910-112233445566",
        "voiceEnforcementTransportOK": True, "voiceEnforcementAdmissionGranted": True,
    }

    def __init__(self, workspace: Path):
        self.workspace = workspace
        self.calls: list[list[str]] = []
        self.results: list[tuple[list[str], str | None, int, str, str]] = []
        self.events: list[tuple] = []
        self.stack = "absent"
        self.volumes_present = False
        self.env_exists = False
        self.log_boundary = False
        self.tls_ready = False
        self.row_present = False
        self.fail_startup = False
        self.preexisting_project = False
        self.malformed_guard: str | None = None
        self.lost_readback: str | None = None
        self.lifecycle_command_failure: tuple[str, int] | None = None
        self.required_shutdown_seconds = None
        self.shutdown_failure = None
        self.wrapper_timeouts = []
        self.inventory_variant = None
        self.inventory_after_refusal = False
        self.inventory_age = 1
        self.db_read_count = 0
        self.down_pending_readback = False
        self.down_restart_readback = False
        self.zero_lifecycle: str | None = None
        self.stopped_health_timeout = False
        self.refusal_result_override = None
        self.guard_count = {"log": 0, "tls": 0}
        self.failure_sentinel = "PRIVATE_CHILD_SENTINEL_2505"
        self.config_variants: list[tuple[tuple[str, ...], bool]] = []
        self.selected_model_validated = False
        self.sha_mismatch = False
        self.invalid_answer_zero = False
        self.valid_installer_result = None
        self.installer_preflight_result = None
        self.installer_timeouts: list[tuple[str, int | float]] = []
        self.live_variant: str | None = None
        self.ops_agent_exit_code = 0
        self.daemon_endpoint = "unix:///var/run/docker.sock"
        self.engine_os = "linux"
        self.docker_version_result = self._result(stdout="29.8.2\n")
        self.compose_version_result = self._result(stdout="2.33.1\n")
        self.daemon_cpus = 2
        self.capacity_model_mutation = None
        self.route_variant: str | None = None
        self.attested = False
        # Database-role fixtures (#220): the shipped helper gates `up` until
        # root has prepared the owner secret files.
        self.db_secrets_ready = False
        self.nats_credentials_ready = False
        self.env_db_lines = (f"POSTGRES_PASSWORD=owner-password-in-secret-file\n"  # pragma: allowlist secret
                             f"POSTGRES_APP_PASSWORD={self.APP_PASSWORD}\n")
        self.role_attributes = "f|f|f|f|f|t"
        self.ddl_probe_result = self._result(1, "", "ERROR:  42501: permission denied for schema public\n")
        self.ddl_probes: list[tuple[list[str], str | None]] = []
        self.attested_media_ready = dict(self.ATTESTED_MEDIA_READY)
        self.local_cert_pem = self.LOCAL_CERT_PEM
        self.trust_copy: Path | None = None
        self.engineio_sid_counter = 0
        self.served_leaf_mismatch = False
        self.identity_project = PROJECT
        self.rendered_project = PROJECT
        self.live_project = PROJECT
        self.rendered_variant: str | None = None
        self.public_bundle = False
        self.public_extra_service: str | None = None
        self.log_sample_timeout_empty = False
        self.delivered_tls_metadata_variant: str | None = None
        self.nginx_active = False
        self.nginx_failure: str | None = None
        self.nginx_test = ["nginx", "-t", "-c", "/etc/nginx/concord-selfhost-ci.conf"]
        self.startup_stdout = ""
        self.startup_returncode = 37
        self.startup_phase = None
        self.dependency_snapshot_result = None
        self.startup_inspect_result = self._result(1, "", "owned diagnostic unavailable")
        self.startup_logs_result = self._result()
        # Installer output is an explicitly untracked fixture even when a new
        # executor is created before reset_install_state removes the prior env.
        self.tracked_paths = sorted(str(path.relative_to(workspace)) for path in workspace.rglob("*")
                                    if path.is_file() and path != workspace / ".env")
        self.git_dirty = False
        self.source_mutation = None
        self.log_sample_result = None
        self.invalid_logs_diagnostic = "selfhost-storage: unknown log service"

    APP_PASSWORD = "5" * 64

    def ships_db_roles(self) -> bool:
        return self.attested and (self.workspace / "infrastructure/deploy/selfhost-db-roles.sh").is_file()

    def ships_nats_credentials(self) -> bool:
        return (self.attested
                and (self.workspace / acceptance._NATS_CREDENTIALS_HELPER).is_file()
                and (self.workspace / acceptance._NATS_KEYS_HELPER).is_file())

    @staticmethod
    def _result(returncode: int = 0, stdout: str = "", stderr: str = ""):
        # Construct the public helper contract's result type so the runner is
        # exercised through the same boundary as a real subprocess executor.
        return acceptance.CommandResult(returncode, stdout, stderr)

    def _uses_owned_trust_cert(self, source: str) -> bool:
        if not self.attested:
            return source == self.LOCAL_CERT_SOURCE
        path = Path(source)
        if (path.name != "local-ca.pem" or not path.parent.name.startswith("selfhost-acceptance-")
                or path.parent.parent != self.workspace or path.is_symlink() or not path.is_file()
                or path.parent.stat().st_mode & 0o777 != 0o700 or path.stat().st_mode & 0o777 != 0o600
                or path.read_text(encoding="ascii") != self.LOCAL_CERT_PEM):
            return False
        if self.trust_copy is None:
            self.trust_copy = path
        return path == self.trust_copy

    def docker_inspect_fixture(self) -> list[dict]:
        """Convert the owned live projection to a bounded Docker inspect shape.

        Config.Env and all other unneeded inspect fields are deliberately absent;
        coturn fields match the source's selective selfhost-tls.py template.
        """
        result = []
        model = (public_rendered_model(self.live_project) if self.public_bundle
                 else rendered_model(self.live_project))
        projection = live_projection(model)
        if self.live_variant == "missing-control-plane":
            control = next(item for item in projection if item["service"] == "control-plane")
            control["ports"] = [p for p in control["ports"] if p["target"] != 8080]
        for item in projection:
            ports: dict[str, list[dict]] = {}
            for port in item["ports"]:
                key = f"{port['target']}/{port['protocol']}"
                ports.setdefault(key, []).append({
                    "HostIp": port["host_ip"], "HostPort": str(port["published"]),
                })
            result.append({
                "Id": item["id"], "Name": item["name"],
                "Config": {
                    "Image": item["image"], "User": "nobody:nogroup",
                    "Labels": {
                        "com.docker.compose.project": item["project"],
                        "com.docker.compose.service": item["service"],
                    },
                    "Cmd": (["turnserver", "-c", "/etc/coturn/turnserver.conf",
                             "--cert", "/etc/coturn/certs/cert.pem",
                             "--pkey", "/etc/coturn/certs/key.pem"]
                            if item["service"] == "coturn" else []),
                },
                "State": {
                    "Status": item["state"], "Running": item["state"] == "running",
                    "Paused": False, "Restarting": False,
                    "Health": (None if item["service"] in {"minio", "ops-agent"}
                               else {"Status": item["health"]}),
                    **({"ExitCode": self.ops_agent_exit_code}
                       if item["service"] == "ops-agent" else {}),
                },
                "Mounts": [{"Type": mount["type"], "Source": mount["source"],
                            "Destination": mount["target"], "RW": not mount["read_only"]}
                           for mount in item["mounts"]],
                "NetworkSettings": {"Ports": ports},
            })
        return result

    def run(self, argv: list[str], timeout: int, input_text: str | None = None):
        captured_argv = list(argv)
        self.calls.append(captured_argv)
        if argv[:3] == ["sudo", "-n", "/usr/bin/python3"]:
            if argv[3:5] != ["-I", "-c"] or argv[5] != acceptance._PRIVILEGED_SUPERVISOR:
                raise AssertionError("privileged supervision envelope is malformed")
            if not math.isfinite(float(argv[6])):
                raise AssertionError("privileged supervisor requires a finite absolute deadline")
            argv = ["sudo", "-n", *argv[7:]]
        command = " ".join(argv)
        operation = command + " " + (input_text or "")

        def finish(result):
            if self.refusal_result_override is not None and self.events:
                event_name, replacement = self.refusal_result_override
                matching_child = ((event_name.startswith("installer-") and "install-selfhost.sh" in command) or
                                  (not event_name.startswith("installer-") and
                                   argv[:2] == ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost")]))
                if event_name == "wrapper-logs":
                    matching_child = matching_child and "not-a-service" in argv
                if matching_child and self.events[-1][0] == event_name:
                    result = replacement
            self.results.append((captured_argv, input_text, result.returncode, result.stdout, result.stderr))
            return result

        # Each recognized invocation has a source-derived answer. An unknown
        # child command is a fixture defect and must be visible to the author.
        if "docker" in argv and "version" in argv and "--format" in argv:
            return finish(self.docker_version_result)
        if "docker" in argv and "info" in argv:
            return finish(self._result(stdout=json.dumps({"OSType": self.engine_os, "ServerVersion": "29.8.2", "NCPU": self.daemon_cpus}) + "\n"))
        if "docker" in argv and "context" in argv and "inspect" in argv:
            return finish(self._result(stdout=self.daemon_endpoint + "\n"))
        if argv and Path(argv[0]).name == "git" and "rev-parse" in argv and "HEAD" in argv:
            sha = "b" * 40 if self.sha_mismatch else os.environ.get("GITHUB_SHA", "")
            return finish(self._result(stdout=sha + "\n"))
        if argv and Path(argv[0]).name == "git" and "ls-files" in argv:
            return finish(self._result(stdout="\0".join(self.tracked_paths) + "\0"))
        if argv and Path(argv[0]).name == "git" and "diff" in argv:
            return finish(self._result(1 if self.git_dirty else 0))
        if "docker" in argv and "compose" in argv and "version" in argv:
            return finish(self.compose_version_result)
        identity_argv = ["docker", "compose", "--project-directory", str(self.workspace),
                         "--env-file", "/dev/null", "-f", "-", "config", "--format", "json"]
        if argv == identity_argv:
            if input_text != "services:\n  identity:\n    image: scratch\n":
                raise AssertionError("project identity probe stdin differed from shipped source contract")
            self.events.append(("project-identity", self.identity_project, tuple(argv), input_text))
            return finish(self._result(stdout=json.dumps({
                "name": self.identity_project, "services": {"identity": {"image": "scratch"}}
            }) + "\n"))
        if "nproc" in argv:
            return finish(self._result(stdout="4\n"))
        if "df" in argv:
            return finish(self._result(stdout="Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/test 30000000 1000000 29000000 4% /\n"))
        if "free" in argv:
            return finish(self._result(stdout="Mem: 8192000 total 4096000 used 4096000 free\n"))
        if argv[0] in {"cat", "/bin/cat"} and argv[-1] == "/etc/os-release":
            return finish(self._result(stdout='ID=ubuntu\nVERSION_ID="24.04"\n'))
        if argv[0] in {"cat", "/bin/cat"} and argv[-1] == "/proc/meminfo":
            return finish(self._result(stdout="MemTotal: 8192000 kB\n"))
        if "logrotate" in argv:
            return finish(self._result(stdout="logrotate 3.21.0\n"))

        if "install-selfhost.sh" in command:
            if argv[-2:] == ["--preflight-only", "--json"]:
                self.events.append(("installer-preflight", timeout))
                if self.installer_preflight_result is None:
                    raise AssertionError("unexpected installer preflight diagnostic")
                if isinstance(self.installer_preflight_result, acceptance.AcceptanceError):
                    raise self.installer_preflight_result
                return finish(self.installer_preflight_result)
            if "--env-file" in argv:
                self.installer_timeouts.append((Path(argv[-1]).name, timeout))
            if self.env_exists or (self.workspace / ".env").exists():
                env_file = self.workspace / ".env"
                before_bytes = env_file.read_bytes() if env_file.exists() else None
                before_mode = env_file.stat().st_mode & 0o777 if env_file.exists() else None
                result = self._result(1, "", "selfhost-storage: existing installation refused")
                after_bytes = env_file.read_bytes() if env_file.exists() else None
                after_mode = env_file.stat().st_mode & 0o777 if env_file.exists() else None
                self.events.append(("installer-rerun", before_bytes, before_mode,
                                    after_bytes, after_mode))
                return finish(result)
            answer_path = None
            if "--env-file" in argv:
                position = argv.index("--env-file")
                if position + 1 < len(argv):
                    answer_path = Path(argv[position + 1])
            answers = ""
            if answer_path is not None:
                try:
                    owned_answer = answer_path.resolve(strict=True)
                    owned_answer.relative_to(self.workspace.resolve())
                    answers = owned_answer.read_text(encoding="utf-8")
                except (OSError, ValueError):
                    return finish(self._result(1, "", "installer: answers file unavailable"))
            answer_values = dict(line.split("=", 1) for line in answers.splitlines()
                                 if "=" in line and not line.lstrip().startswith("#"))
            domain = answer_values.get("CFG_DOMAIN", "")
            domain_valid = bool(re.fullmatch(
                r"([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}", domain
            )) and not domain.startswith(("media.", "api.", "turn."))
            if not domain_valid:
                self.events.append(("installer-invalid", str((self.workspace / ".env").exists())))
                code = 0 if self.invalid_answer_zero else 1
                return finish(self._result(code, "" if code else "installer: configuration written",
                                           "" if not code else "installer: invalid domain"))
            public_ip = answer_values.get("CFG_PUBLIC_IP", "")
            if public_ip:
                try:
                    ipaddress.ip_address(public_ip)
                except ValueError:
                    self.events.append(("installer-invalid", str((self.workspace / ".env").exists())))
                    return finish(self._result(1, "", "invalid public IP: expected an IPv4 or IPv6 address"))
            if self.valid_installer_result is not None:
                if isinstance(self.valid_installer_result, acceptance.AcceptanceError):
                    raise self.valid_installer_result
                self.events.append(("installer-failure", self.valid_installer_result.returncode))
                return finish(self.valid_installer_result)
            self.env_exists = True
            if self.source_mutation is not None:
                self.source_mutation(self)
            (self.workspace / ".env").write_text(
                "DOMAIN=ci-selfhost.example.test\nPUBLIC_IP=127.0.0.1\n"
                "SELFHOST_STORAGE_MODE=bundled\n"
                + (self.env_db_lines if self.ships_db_roles() else ""),
                encoding="utf-8",
            )
            (self.workspace / ".env").chmod(0o600)
            # Mirror the shipped install-selfhost.sh renderer: it substitutes
            # the validated domain into the checked-in nginx source template.
            nginx_source = self.workspace / "infrastructure/deploy/nginx/concordvoice.conf"
            if not nginx_source.is_file():
                raise AssertionError("installer fixture lacks shipped nginx source template")
            rendered = nginx_source.read_text(encoding="utf-8").replace(
                "concordvoice.chat", domain)
            nginx_output = self.workspace / "infrastructure/deploy/nginx/concordvoice.rendered.conf"
            nginx_output.write_text(rendered, encoding="utf-8")
            published_bytes = (self.workspace / ".env").read_bytes()
            published_mode = (self.workspace / ".env").stat().st_mode & 0o777
            self.events.append(("installer-valid", published_bytes, published_mode))
            return finish(self._result(stdout="installer: configuration written"))
        if "selfhost-nats-credentials.sh" in command:
            helper = str(self.workspace / acceptance._NATS_CREDENTIALS_HELPER)
            if argv[-2:] == ["ensure", str(self.workspace / acceptance._INSTALL_ENV_NAME)]:
                if argv[:3] != ["sudo", "-n", "bash"] or argv[3] != helper or not self.ships_nats_credentials():
                    raise AssertionError("NATS credentials must be provisioned as root from the shipped helper")
                self.nats_credentials_ready = True
                self.events.append(("nats-credentials", "ensure"))
                return finish(self._result())
            if argv[-2:] == ["verify", str(self.workspace / acceptance._INSTALL_ENV_NAME)]:
                if argv[:1] != ["bash"] or argv[1] != helper or not self.nats_credentials_ready:
                    raise AssertionError("NATS credentials must be verified unprivileged after provisioning")
                self.events.append(("nats-credentials", "verify"))
                return finish(self._result())
            raise AssertionError("unexpected NATS credential helper invocation")
        if "selfhost-db-roles.sh" in command and "init-secrets" in argv:
            if argv[:2] != ["sudo", "-n"] or not self.ships_db_roles():
                raise AssertionError("database secrets must be prepared as root from the shipped helper")
            self.db_secrets_ready = True
            self.events.append(("db-secrets", "init-secrets"))
            return finish(self._result(stderr="selfhost-db-roles: owner-password and owner-pgpass ready\n"))
        if "provision-cert.sh" in command:
            self.tls_ready = True
            self.events.append(("provision-tls", "local"))
            return finish(self._result(stdout="local certificate provisioned"))
        if (("provision-production.sh" in command and "security-event-logging" in command)
                or "selfhost-security-event-logging.sh" in command):
            self.log_boundary = True
            self.events.append(("provision-log", "security-event-logging"))
            return finish(self._result(stdout="security-event-logging: prepared"))
        if "docker" in argv and "compose" in argv and "config" in argv:
            if "-p" not in argv or argv[argv.index("-p") + 1] != self.identity_project:
                raise AssertionError(f"selected model did not use derived project identity: {argv!r}")
            file_args = [Path(argv[index + 1]) for index, token in enumerate(argv[:-1])
                         if token == "-f"]
            files = tuple(path.name for path in file_args)
            expected_paths = (self.workspace / "docker-compose.yml",
                              self.workspace / "docker-compose.production.yml",
                              self.workspace / "docker-compose.selfhost.yml")
            exact_owned_paths = (len(file_args) in (2, 3) and
                                 all((path if path.is_absolute() else self.workspace / path)
                                     .resolve(strict=False) == expected.resolve()
                                     for path, expected in zip(file_args, expected_paths)))
            quiet = "--quiet" in argv or "-q" in argv
            profile_ok = "--profile" in argv and argv[argv.index("--profile") + 1] == "services"
            base_pair = files == ("docker-compose.yml", "docker-compose.production.yml")
            selected = files == ("docker-compose.yml", "docker-compose.production.yml",
                                 "docker-compose.selfhost.yml")
            valid = exact_owned_paths and ((base_pair and quiet) or
                                           (selected and not quiet and profile_ok))
            self.config_variants.append((files, valid))
            self.events.append(("compose-config", files, quiet, profile_ok, valid,
                                exact_owned_paths))
            if not valid:
                return finish(self._result(1, "", "invalid Compose model selection"))
            if quiet:
                return finish(self._result())
            self.selected_model_validated = True
            model = (public_rendered_model(self.rendered_project) if self.public_bundle
                     else rendered_model(self.rendered_project))
            if self.capacity_model_mutation is not None:
                self.capacity_model_mutation(model)
            self.events.append(("selected-model", self.identity_project, model["name"]))
            if self.rendered_variant == "model-invalid":
                return finish(self._result(stdout="[]\n"))
            if self.rendered_variant == "service-invalid":
                model["services"]["postgres"] = None
            return finish(self._result(stdout=json.dumps(model)))
        if argv[:2] == ["docker", "ps"] and "{{json .HealthStatus}}" in argv[-1]:
            template = ('{"id":{{json .ID}},"name":{{json .Names}},'
                        '"project":{{json (.Label "com.docker.compose.project")}},'
                        '"service":{{json (.Label "com.docker.compose.service")}},'
                        '"state":{{json .State}},"health":{{json .HealthStatus}}}')
            expected = ["docker", "ps", "-a", "--no-trunc", "--filter",
                        f"label=com.docker.compose.project={self.identity_project}", "--format", template]
            if argv != expected or not 0 < timeout <= 8 or self.dependency_snapshot_result is None:
                raise AssertionError("unexpected dependency snapshot command")
            self.events.append(("startup-diagnostic", "dependencies", timeout))
            if isinstance(self.dependency_snapshot_result, Exception):
                raise self.dependency_snapshot_result
            return finish(self.dependency_snapshot_result)
        if argv[:2] == ["docker", "logs"]:
            if argv != ["docker", "logs", "--tail=20", "concordvoice-media-plane"] or timeout != 150:
                raise AssertionError("startup logs must be a bounded read of the selected media container")
            self.events.append(("startup-diagnostic", "logs"))
            if isinstance(self.startup_logs_result, Exception):
                raise self.startup_logs_result
            return finish(self.startup_logs_result)
        if (argv[:2] == ["docker", "inspect"] and
                argv[-1:] == ["concordvoice-media-plane"] and
                "--format" in argv and "state" in argv[argv.index("--format") + 1]):
            if timeout != 150 or argv[2:4] != ["--type", "container"]:
                raise AssertionError("startup inspect must be a bounded container-only read")
            self.events.append(("startup-diagnostic", "inspect"))
            if isinstance(self.startup_inspect_result, Exception):
                raise self.startup_inspect_result
            return finish(self.startup_inspect_result)
        if "docker" in argv and ("ps" in argv or "volume" in argv or "inspect" in argv):
            filter_values = [argv[index + 1] for index, token in enumerate(argv[:-1])
                             if token == "--filter"]
            if "ps" in argv or "volume" in argv:
                if f"label=com.docker.compose.project={self.identity_project}" not in filter_values:
                    raise AssertionError(f"project state scan did not use derived project identity: {argv!r}")
                self.events.append(("project-state-scan",
                                    "containers" if "ps" in argv else "volumes",
                                    self.identity_project, tuple(filter_values)))
            if "volume" in argv:
                has_volumes = self.preexisting_project or self.volumes_present
                value = "acceptance-owned-postgres\nacceptance-owned-minio\n" if has_volumes else ""
                if self.inventory_after_refusal and value:
                    if self.inventory_variant == "benign":
                        value = "acceptance-owned-minio\nacceptance-owned-postgres\n"
                    elif self.inventory_variant == "volume-add":
                        value += "acceptance-owned-extra\n"
                    elif self.inventory_variant == "volume-delete":
                        value = "acceptance-owned-postgres\n"
            elif "inspect" in argv:
                if self.public_bundle and "concordvoice-ops-agent" in argv:
                    raise AssertionError("public acceptance must not inspect an inactive managed agent")
                # Docker inspect of the fixed Compose names fails before first
                # creation. Preserve Docker's exact bounded absence signal;
                # an empty successful JSON array is a different condition.
                if self.stack == "absent" and "--format" in argv:
                    missing = "\n".join(
                        f"Error response from daemon: No such container: {CONTAINER_NAMES[service]}"
                        for service in sorted(PUBLIC_SERVICES if self.public_bundle else SERVICES))
                    return finish(self._result(1, "", missing))
                inspected_rows = self.docker_inspect_fixture() if self.stack == "running" else []
                if self.inventory_after_refusal and self.inventory_variant == "health-change":
                    for row in inspected_rows:
                        if row["Config"]["Labels"]["com.docker.compose.service"] == "coturn":
                            row["State"]["Health"] = {"Status": "unhealthy"}
                value = json.dumps(inspected_rows)
            elif "--format" in argv:
                if self.inventory_after_refusal and self.inventory_variant == "benign":
                    self.inventory_age += 1
                has_project = self.preexisting_project or self.stack in {"running", "stopped"}
                if self.preexisting_project:
                    services = ("postgres",)
                elif has_project:
                    services = tuple(sorted(PUBLIC_SERVICES if self.public_bundle else SERVICES))
                    if self.public_extra_service is not None:
                        services += (self.public_extra_service,)
                else:
                    services = ()
                rows = [{"ID": f"owned-{service}-id", "Names": f"concordvoice-{service}",
                         "State": ("exited" if service == "ops-agent" else
                                   "exited" if self.stack == "stopped" else "running"),
                         "Status": f"Up {self.inventory_age} seconds",
                         "RunningFor": f"{self.inventory_age} seconds ago",
                         "Labels": f"com.docker.compose.project={self.identity_project},com.docker.compose.service={service}"}
                        for service in services]
                if self.inventory_after_refusal and rows:
                    if self.inventory_variant == "benign":
                        rows.reverse()
                    elif self.inventory_variant == "id-change":
                        rows[0]["ID"] = "owned-replacement-id"
                    elif self.inventory_variant == "state-change":
                        rows[0]["State"] = "exited"
                    elif self.inventory_variant == "duplicate-id":
                        rows[1]["ID"] = rows[0]["ID"]
                    elif self.inventory_variant == "invalid-id":
                        rows[0]["ID"] = "PRIVATE INVALID ID"
                    elif self.inventory_variant == "invalid-state":
                        rows[0]["State"] = "PRIVATE_INVALID_STATE"
                    elif self.inventory_variant == "invalid-json":
                        return finish(self._result(stdout="{PRIVATE_INVALID_JSON"))
                format_arg = argv[argv.index("--format") + 1] if argv.index("--format") + 1 < len(argv) else ""
                if format_arg.strip() == "json" or "{{json .}}" in format_arg:
                    # Docker's JSON formatter streams one object per container;
                    # an empty project therefore produces empty stdout, not [].
                    value = "\n".join(json.dumps(row) for row in rows)
                else:
                    value = "owned-container-id\n" if rows else ""
            else:
                value = "owned-existing-container\n" if self.preexisting_project else ""
            return finish(self._result(stdout=value))
        if argv[:2] == ["bash", str(self.workspace / "infrastructure/deploy/concord-selfhost")]:
            verb = next((part for part in argv if part in
                         {"up", "health", "status", "logs", "stop", "down", "unknown"}), "")
            self.wrapper_timeouts.append((verb, timeout))
            if verb in {"stop", "down"}:
                if self.shutdown_failure is not None and self.shutdown_failure[0] == verb:
                    stderr = (self.shutdown_failure[2] if len(self.shutdown_failure) > 2
                              else self.failure_sentinel)
                    return finish(self._result(self.shutdown_failure[1], "", stderr))
                if self.required_shutdown_seconds is not None and timeout < self.required_shutdown_seconds:
                    return finish(self._result(124, "", "owned shutdown exceeded caller budget"))
            successful_count = sum(event == ("wrapper", verb) for event in self.events)
            if (self.log_boundary and self.tls_ready and
                    self.lifecycle_command_failure == (verb, successful_count + 1)):
                self.events.append(("lifecycle-command-failure", verb))
                return finish(self._result(43, "", self.failure_sentinel))
            if verb == "up":
                if not self.selected_model_validated:
                    return finish(self._result(1, "", "selected Compose model was not validated"))
                if not self.log_boundary:
                    self.guard_count["log"] += 1
                    before = self.stack
                    code = 0 if self.malformed_guard == "log-zero" else 1
                    reason = ("wrong refusal" if self.malformed_guard == "log-wrong"
                              else "security-event log boundary missing: /var/log/concord-security")
                    if self.malformed_guard == "log-mutate":
                        self.stack = "running"
                    self.events.append(("guard-log", str(code), reason, before, self.stack))
                    return finish(self._result(code, "", reason))
                if self.ships_nats_credentials() and not self.nats_credentials_ready:
                    reason = "concord-selfhost: broker credentials require provisioning or renewal"
                    self.events.append(("guard-nats", "1", reason, self.stack, self.stack))
                    return finish(self._result(1, "", reason + "\n"))
                if self.ships_db_roles() and not self.db_secrets_ready:
                    reason = "selfhost-db-roles: the database secret files are missing"
                    self.events.append(("guard-db-roles", "1", reason, self.stack, self.stack))
                    return finish(self._result(1, "", reason + "\n"))
                if not self.tls_ready:
                    self.guard_count["tls"] += 1
                    before = self.stack
                    code = 0 if self.malformed_guard == "tls-zero" else 1
                    reason = "wrong refusal" if self.malformed_guard == "tls-wrong" else "self-host TLS material refused"
                    if self.malformed_guard == "tls-mutate":
                        self.stack = "running"
                    self.events.append(("guard-tls", str(code), reason, before, self.stack))
                    return finish(self._result(code, "", reason))
                if self.fail_startup:
                    self.events.append(("startup-failure", str(self.startup_returncode)))
                    if self.startup_phase is not None:
                        return finish(SimpleNamespace(returncode=self.startup_returncode,
                                                      stdout=self.startup_stdout, stderr=self.failure_sentinel,
                                                      startup_phase=self.startup_phase))
                    return finish(self._result(self.startup_returncode, self.startup_stdout,
                                               self.failure_sentinel))
                if self.lost_readback == "down" and self.down_pending_readback:
                    self.down_restart_readback = True
                self.stack = "running"
                self.volumes_present = True
            elif verb == "health":
                if self.stack != "running":
                    code = 0 if self.zero_lifecycle == "health-after-stop" else 1
                    if self.stopped_health_timeout:
                        code = 124 if self.stopped_health_timeout is True else self.stopped_health_timeout
                    result = self._result(code, "health passed" if code == 0 else "",
                                          "" if code == 0 else "✗ control-plane unhealthy (HTTP 000)" +
                                          ("\n" + self.failure_sentinel if self.stopped_health_timeout else ""))
                    self.events.append(("wrapper", verb))
                    return finish(result)
                self.events.append(("wrapper", verb))
                return finish(self._result(stdout="health passed"))
            elif verb == "status":
                self.events.append(("wrapper", verb))
                return finish(self._result(stdout=f"stack={self.stack}\n"))
            elif verb == "logs":
                if not any(part in SERVICES for part in argv):
                    code = 0 if self.zero_lifecycle == "logs" else 1
                    reason = self.invalid_logs_diagnostic
                    self.events.append(("wrapper-logs", str(code), reason))
                    self.inventory_after_refusal = True
                    return finish(self._result(code, reason if code == 0 else "",
                                               "" if code == 0 else reason))
                if self.log_sample_timeout_empty:
                    self.events.append(("wrapper-log-sample", "124", ""))
                    return finish(self._result(124))
                if self.log_sample_result is not None:
                    return finish(self.log_sample_result)
                self.events.append(("wrapper-logs", "0", "bounded service log sample"))
                return finish(self._result(stdout="bounded service log sample"))
            elif verb == "stop":
                self.stack = "stopped"
                if self.lost_readback == "stop":
                    self.row_present = False
            elif verb == "down":
                self.stack = "absent"
                if "--volumes" in argv or "-v" in argv:
                    self.volumes_present = False
                if self.lost_readback == "down":
                    self.down_pending_readback = True
            elif verb == "unknown":
                code = 0 if self.zero_lifecycle == "unknown" else 1
                reason = "unknown verb: unknown"
                self.events.append(("wrapper-unknown", str(code), reason))
                return finish(self._result(code, reason if code == 0 else "",
                                           "" if code == 0 else reason))
            else:
                raise AssertionError(f"fixture sent an unmodeled wrapper action: {argv!r}")
            self.events.append(("wrapper", verb))
            return finish(self._result(stdout=f"{verb} completed"))
        if "psql" in command and "pg_roles" in operation:
            self.events.append(("role-attributes", self.role_attributes))
            return finish(self._result(stdout=self.role_attributes + "\n"))
        if "selfhost_acceptance_ddl_probe" in operation:
            self.ddl_probes.append((captured_argv, input_text))
            self.events.append(("ddl-probe", self.ddl_probe_result.returncode))
            return finish(self.ddl_probe_result)
        if "psql" in command and "INSERT" in operation.upper():
            self.row_present = True
            self.events.append(("db", "insert"))
            return finish(self._result(stdout="INSERT 0 1\n"))
        if "psql" in command and "SELECT" in operation.upper():
            value = "owned-row" if self.row_present else "missing"
            self.db_read_count += 1
            # Keep the pre-restart baseline intact. This mutation models loss
            # only when a post-restart readback is requested.
            if (self.lost_readback == "stop" and self.db_read_count > 1
                    or self.lost_readback == "down" and self.down_restart_readback):
                value = "missing"
            self.events.append(("db-read", value))
            tuple_only = any(flag in argv for flag in ("-t", "-tA", "-At"))
            unaligned = any(flag in argv for flag in ("-A", "-tA", "-At"))
            if tuple_only and unaligned:
                stdout = value + "\n"
            else:
                stdout = ("   id\n---------\n" + value + "\n(1 row)\n")
            return finish(self._result(stdout=stdout))
        if "curl" in argv:
            url = next((part for part in argv if part.startswith(("http://", "https://"))), "")
            if "--http1.1" not in argv:
                raise AssertionError(f"route probe must explicitly use HTTP/1.1: {argv!r}")
            if url.startswith("https://"):
                host = url.split("/", 3)[2]
                if ("--resolve" not in argv or
                        argv[argv.index("--resolve") + 1] != f"{host}:443:127.0.0.1" or
                        "--cacert" not in argv or
                        not self._uses_owned_trust_cert(argv[argv.index("--cacert") + 1])):
                    raise AssertionError(f"HTTPS route is not pinned to the local trust anchor: {argv!r}")
            routes = {
                "http://127.0.0.1:8080/health":
                    ("control-local", '{"status":"healthy","service":"control-plane"}'),
                "http://127.0.0.1:8080/readyz":
                    ("control-ready", '{"status":"ready","service":"control-plane","checks":[]}'),
                "http://127.0.0.1:3000/health":
                    ("media-local", '{"status":"healthy","service":"media-plane","workers":1,"activeRooms":0,"totalParticipants":0,"totalProducers":0,"totalConsumers":0,"metrics":{}}'),
                "http://127.0.0.1:3000/readyz":
                    ("media-ready", json.dumps(self.attested_media_ready if self.attested else
                                               {"ready": True, "voiceEnforcementProtocol": 3})),
                "https://api.ci-selfhost.example.test/health":
                    ("nginx-api", '{"status":"healthy","service":"control-plane"}'),
                "https://api.ci-selfhost.example.test/nginx-health": ("nginx-owned", "ok"),
            }
            if url == "https://media.ci-selfhost.example.test/socket.io/?EIO=4&transport=polling":
                self.engineio_sid_counter += 1
                packet = {"sid": f"fixture-owned-session-{self.engineio_sid_counter}",
                          "upgrades": ["websocket"], "pingInterval": 25000,
                          "pingTimeout": 20000, "maxPayload": 1000000}
                routes[url] = ("nginx-media", "0" + json.dumps(packet, separators=(",", ":")))
            if url not in routes:
                raise AssertionError(f"fake executor has no route-specific response for {argv!r}")
            route, body = routes[url]
            if self.route_variant == route:
                body = "wrong-owned-route-response"
            self.events.append(("route", route, url))
            return finish(self._result(stdout="HTTP/1.1 200 OK\n" + body + "\n"))
        if argv and argv[0] == "sudo" and argv[1:] and argv[1] == "-n":
            if argv[2:4] == ["openssl", "x509"]:
                expected = ["openssl", "x509", "-in", self.LOCAL_CERT_SOURCE, "-outform", "PEM"]
                if not self.attested or not self.tls_ready or argv[2:] != expected:
                    raise AssertionError(f"public certificate read crossed its owned boundary: {argv!r}")
                self.events.append(("public-cert-read", tuple(argv)))
                return finish(self._result(stdout=self.local_cert_pem))
            if len(argv) == 11 and argv[2:7] == ["install", "-o", "root", "-g", "root"]:
                source = Path(argv[9])
                if (argv[7:9] != ["-m", "0644"]
                        or argv[10] != "/etc/nginx/conf.d/concordvoice.conf"
                        or source != self.workspace / "infrastructure/deploy/nginx/concordvoice.rendered.conf"
                        or not source.is_file()):
                    raise AssertionError(f"unexpected nginx vhost installation: {argv!r}")
                template = self.workspace / "infrastructure/deploy/nginx/concordvoice.conf"
                expected = template.read_text(encoding="utf-8").replace(
                    "concordvoice.chat", "ci-selfhost.example.test")
                if source.read_text(encoding="utf-8") != expected:
                    raise AssertionError("nginx vhost is not the installer's source-derived rendering")
                self.events.append(("nginx-vhost-install", tuple(argv)))
                if self.nginx_failure == "nginx_vhost":
                    return finish(self._result(1, "", "owned installation failure"))
                return finish(self._result())
            if argv[2:3] == ["nginx"]:
                if argv[2:] != self.nginx_test:
                    raise AssertionError("nginx syntax did not use the expected configuration")
                self.events.append(("nginx-config-test", tuple(argv)))
                if self.nginx_failure == "nginx_config":
                    return finish(self._result(1, "", "owned configuration failure"))
                return finish(self._result(stdout="nginx: configuration is valid\n"))
            if argv[2:] == ["systemctl", "enable", "nginx"]:
                self.events.append(("nginx-enable", tuple(argv)))
                if self.nginx_failure == "nginx_service_enable":
                    return finish(self._result(41, "PRIVATE_NGINX_STDOUT", "PRIVATE_NGINX_ENV=opaque sudo systemctl enable nginx"))
                return finish(self._result())
            if argv[2:] == ["systemctl", "start", "nginx"]:
                self.events.append(("nginx-start", tuple(argv)))
                if self.nginx_failure == "nginx_service_start":
                    return finish(self._result(42, "PRIVATE_NGINX_STDOUT", "PRIVATE_NGINX_ENV=opaque sudo systemctl start nginx"))
                self.nginx_active = True
                return finish(self._result())
            if argv[2:] == ["systemctl", "is-active", "--quiet", "nginx"]:
                self.events.append(("nginx-active", tuple(argv)))
                if self.nginx_failure == "nginx_service_active":
                    return finish(self._result(43, "PRIVATE_NGINX_STDOUT", "PRIVATE_NGINX_ENV=opaque sudo systemctl is-active --quiet nginx"))
                return finish(self._result(0 if self.nginx_active else 3))
            if argv[2:] == ["systemctl", "reload", "nginx"]:
                self.events.append(("nginx-reload", tuple(argv)))
                if self.nginx_failure == "nginx_service_reload":
                    return finish(self._result(44, "PRIVATE_NGINX_STDOUT", "PRIVATE_NGINX_ENV=opaque sudo systemctl reload nginx"))
                return finish(self._result(0 if self.nginx_active else 1))
            raise AssertionError(f"fake executor has no source-backed response for argv: {argv!r}")
        if "openssl" in argv and "s_client" in argv:
            required_probe = ("-connect" in argv and
                              argv[argv.index("-connect") + 1] == "127.0.0.1:5349" and
                              "-servername" in argv and
                              argv[argv.index("-servername") + 1] == "turn.ci-selfhost.example.test" and
                              "-verify_hostname" in argv and
                              argv[argv.index("-verify_hostname") + 1] == "turn.ci-selfhost.example.test" and
                              "-CAfile" in argv and
                              self._uses_owned_trust_cert(argv[argv.index("-CAfile") + 1]))
            if not required_probe:
                raise AssertionError(f"TLS probe did not target the owned local TURN endpoint: {argv!r}")
            self.events.append(("served-leaf-probe", tuple(argv)))
            return finish(self._result(stdout="SYNTHETIC_SERVED_CERTIFICATE_2505\n"))
        if "openssl" in argv and "x509" in argv and "-fingerprint" in argv:
            is_served = input_text == "SYNTHETIC_SERVED_CERTIFICATE_2505\n"
            if is_served:
                target = "served"
            elif "-in" in argv and self._uses_owned_trust_cert(argv[argv.index("-in") + 1]):
                target = "source"
            else:
                raise AssertionError(f"x509 fingerprint must identify the selected local source or probe input: {argv!r}")
            fingerprint = ("BB:BB:BB:BB" if self.served_leaf_mismatch else "AA:AA:AA:AA") if target == "served" else "AA:AA:AA:AA"
            self.events.append(("leaf-fingerprint", target, fingerprint, tuple(argv), input_text))
            return finish(self._result(stdout=f"sha256 Fingerprint={fingerprint}\n"))
        if argv == ["stat", "-c", "%F|%u|%g|%a|%s",
                    "/opt/concord/certs", "/opt/concord/certs/coturn",
                    "/opt/concord/certs/coturn/cert.pem",
                    "/opt/concord/certs/coturn/key.pem"]:
            root = "directory|0|0|711|4096"
            coturn = "directory|0|0|711|4096"
            cert = "regular file|0|0|444|1024"
            key = "regular file|65534|65533|400|2048"
            if self.delivered_tls_metadata_variant == "root-owner":
                root = "directory|1000|0|711|4096"
            elif self.delivered_tls_metadata_variant == "root-mode":
                root = "directory|0|0|755|4096"
            elif self.delivered_tls_metadata_variant == "root-not-directory":
                root = "regular file|0|0|711|4096"
            elif self.delivered_tls_metadata_variant == "root-empty":
                root = "directory|0|0|711|0"
            elif self.delivered_tls_metadata_variant == "coturn-owner":
                coturn = "directory|0|1000|711|4096"
            elif self.delivered_tls_metadata_variant == "cert-owner":
                cert = "regular file|1000|0|444|1024"
            elif self.delivered_tls_metadata_variant == "cert-mode":
                cert = "regular file|0|0|644|1024"
            elif self.delivered_tls_metadata_variant == "key-owner":
                key = "regular file|0|0|400|2048"
            elif self.delivered_tls_metadata_variant == "key-mode":
                key = "regular file|65534|65533|600|2048"
            elif self.delivered_tls_metadata_variant == "not-regular":
                cert = "symbolic link|0|0|444|1024"
            elif self.delivered_tls_metadata_variant == "empty":
                key = "regular file|65534|65533|400|0"
            elif self.delivered_tls_metadata_variant == "malformed":
                cert = "unexpected stat output"
            value = "\n".join((root, coturn, cert, key)) + "\n"
            self.events.append(("delivered-tls-metadata", self.delivered_tls_metadata_variant,
                                tuple(argv), value))
            return finish(self._result(stdout=value))
        raise AssertionError(f"fake executor has no source-backed response for argv: {argv!r}")



class AcceptanceRunnerTests(unittest.TestCase):
    BLACKSMITH_PROFILE = {"RUNNER_ENVIRONMENT": "self-hosted",
                          "SELFHOST_ACCEPTANCE_RUNNER_PROFILE": "blacksmith-4vcpu-ubuntu-2404",
                          "GITHUB_REPOSITORY": "Concord-Voice/Self-Hosted"}
    HOSTED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
              "RUNNER_OS": "Linux", "GITHUB_EVENT_NAME": "pull_request",
              "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "run-2505"}

    def setUp(self, *, public_only=False):
        # Runner fixtures model hosted Ubuntu, independently of the test host.
        host_platform_patch = mock.patch.object(acceptance.platform, "system", return_value="Linux")
        host_platform_patch.start()
        self.addCleanup(host_platform_patch.stop)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.evidence_scenario = 0
        # The runner receives an owned checkout-shaped workspace. Source files
        # are copied as inert fixtures and are never executed by this fake.
        for relative in ("docker-compose.yml", "docker-compose.production.yml",
                         "docker-compose.selfhost.yml", "infrastructure/deploy/install-selfhost.sh",
                         "infrastructure/deploy/concord-selfhost",
                         "infrastructure/deploy/concord-ctl.sh",
                         "infrastructure/deploy/provision-cert.sh",
                         "infrastructure/deploy/provision-production.sh",
                         "infrastructure/deploy/nginx/concordvoice.conf",
                         "infrastructure/deploy/selfhost-storage.sh",
                         "infrastructure/deploy/selfhost-tls.sh",
                         "infrastructure/deploy/selfhost-tls.py",
                         "services/media-plane/Dockerfile"):
            if public_only and relative == "infrastructure/deploy/provision-production.sh":
                continue
            destination = self.workspace / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / relative).read_bytes())
        self.executor = _OwnedExecutor(self.workspace)

    def test_subprocess_executor_does_not_inject_ambient_compose_project(self):
        program = "import json,os,sys; print(json.dumps({'input':sys.stdin.read(),'compose':os.getenv('COMPOSE_PROJECT_NAME'),'cwd':os.getcwd()}))"
        with mock.patch.dict(os.environ, {"COMPOSE_PROJECT_NAME": "ambient-foreign-project"}):
            result = acceptance.SubprocessExecutor(self.workspace).run(
                [sys.executable, "-c", program], timeout=5, input_text="owned input")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"input": "owned input", "compose": None,
                                                    "cwd": str(self.workspace)})

    def test_subprocess_executor_renames_workspace_from_stable_parent(self):
        # The archive switch and the rollback move the workspace away and
        # another tree into its place: the second rename must still start.
        executor = acceptance.SubprocessExecutor(self.workspace)
        staged = self.workspace.parent / "staged-tree"
        prior = self.workspace.parent / "prior-tree"
        staged.mkdir()
        (staged / "marker").write_text("candidate")
        for argv in (["mv", "-T", "--", str(self.workspace), str(prior)],
                     ["mv", "-T", "--", str(staged), str(self.workspace)],
                     ["mv", "-T", "--", str(self.workspace), str(staged)],
                     ["mv", "-T", "--", str(prior), str(self.workspace)]):
            self.assertEqual(executor.run(argv, timeout=5).returncode, 0, argv)
        self.assertEqual((staged / "marker").read_text(), "candidate")
        self.assertFalse((self.workspace / "marker").exists())
        self.assertFalse(prior.exists())

    def test_real_docker_version_subprocess_preserves_invalid_bytes_and_runner_refuses(self):
        stub_bin = self.root / "docker-version-bin"
        stub_bin.mkdir()
        docker = stub_bin / "docker"
        for payload in (b"29.8.2\r\n", b"29.8.2\x00\n"):
            docker.write_text(
                "#!" + sys.executable + "\nimport sys\n"
                "if sys.argv[1:] != ['version', '--format', '{{.Server.Version}}']: "
                "raise SystemExit(97)\n"
                "sys.stdout.buffer.write(" + repr(payload) + ")\n")
            docker.chmod(0o700)
            with mock.patch.dict(os.environ, {"PATH": str(stub_bin) + os.pathsep + TEST_PATH}):
                result = acceptance.SubprocessExecutor(self.workspace).run(
                    ["docker", "version", "--format", "{{.Server.Version}}"], timeout=5)
            self.assertEqual(result.returncode, 0)
            with self.subTest(payload=payload, boundary="subprocess capture"):
                self.assertEqual(result.stdout, payload.decode("ascii"),
                                 "Docker version capture must retain bytes needed for strict admission")
            with self.subTest(payload=payload, boundary="runner admission"):
                self.reset_install_state()
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.docker_version_result = result
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "TOOL_VERSION_INVALID")
                self.assert_failure_evidence("TOOL_VERSION_INVALID")
                self.assert_no_mutations()

    def test_installer_strict_shell_refuses_nul_status_forgery_from_failed_docker_query(self):
        stub_bin = self.root / "installer-docker-bin"
        stub_bin.mkdir()
        docker = stub_bin / "docker"
        cases = ((b"29.8.2\n", 0, True),
                 (b"29.8.2\x000\x00", 42, False),
                 (b"29.8.2\x000\x00", 0, False))
        for payload, query_status, admitted in cases:
            with self.subTest(payload=payload, query_status=query_status):
                docker.write_text(
                    "#!" + sys.executable + "\nimport sys\n"
                    "args = sys.argv[1:]\n"
                    "if args in (['compose', 'version'], ['compose', 'version', '--short']):\n"
                    " print('2.33.1'); raise SystemExit(0)\n"
                    "if args != ['version', '--format', '{{.Server.Version}}']: raise SystemExit(97)\n"
                    "sys.stdout.buffer.write(" + repr(payload) + ")\n"
                    "raise SystemExit(" + repr(query_status) + ")\n")
                docker.chmod(0o700)
                # The shell executes the guard as a plain command: wrapping it in
                # an if/|| context would disable the errexit defect under test.
                result = subprocess.run(
                    [TEST_BASH, "-e", "-c", 'source "$1"; preflight_docker; printf "INSTALLER_ADMITTED\\n"',
                     "installer-strict-query", str(ROOT / "infrastructure/deploy/install-selfhost.sh")],
                    cwd=self.workspace, env={"PATH": str(stub_bin) + os.pathsep + TEST_PATH},
                    text=True, capture_output=True, timeout=10)
                if admitted:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("INSTALLER_ADMITTED", result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertNotIn("INSTALLER_ADMITTED", result.stdout)
                    self.assertNotIn("✓ docker", result.stdout)

    def test_executor_timeout_stops_owned_grandchild_activity(self):
        activity = self.root / "owned-child-activity"
        pid_file = self.root / "owned-child-pid"
        child = ("import pathlib,time; p=pathlib.Path(" + repr(str(activity)) + "); "
                 "\nwhile True:\n with p.open('a') as out: out.write('owned\\n'); out.flush()\n time.sleep(0.02)\n")
        parent = ("import pathlib,subprocess,sys,time; "
                  "p=subprocess.Popen([sys.executable,'-c'," + repr(child) + "],"
                  "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); "
                  "pathlib.Path(" + repr(str(pid_file)) + ").write_text(str(p.pid)); time.sleep(30)")
        try:
            result = acceptance.SubprocessExecutor(self.workspace).run([sys.executable, "-c", parent], timeout=1)
            self.assertEqual(result.returncode, 124)
            self.assertTrue(pid_file.is_file())
            self.assertTrue(activity.is_file(), "owned descendant must run before cancellation")
            before = activity.read_bytes()
            time.sleep(0.15)
            self.assertEqual(activity.read_bytes(), before, "no descendant activity after executor returns timeout")
        finally:
            if pid_file.is_file():
                try:
                    os.kill(int(pid_file.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    # The descendant already exited, so there is nothing left to clean up.
                    pass

    def runner(self):
        return acceptance.AcceptanceRunner(self.executor, self.workspace, self.evidence)

    def test_privileged_foreground_commands_are_supervised_inside_sudo(self):
        clock = mock.Mock()
        clock.monotonic.return_value = 0.0
        with mock.patch.object(acceptance, "time", clock):
            result = self.run_admitted()
        privileged = [call for call in self.executor.calls if call[:2] == ["sudo", "-n"]]
        self.assertTrue(privileged)
        for call in privileged:
            self.assertEqual(call[:5], ["sudo", "-n", "/usr/bin/python3", "-I", "-c"])
            self.assertEqual(call[5], acceptance._PRIVILEGED_SUPERVISOR)
            self.assertEqual(float(call[6]), 30)
        self.assertTrue(any("provision-cert.sh" in " ".join(call[7:]) for call in privileged))
        self.assertTrue(any("provision-production.sh" in " ".join(call[7:]) for call in privileged))
        self.assertTrue(any(call[7] == "nginx" for call in privileged))
        self.assertTrue(any(call[7] == "systemctl" for call in privileged))
        self.assertTrue(all(check["status"] == "PASS" for check in result["checks"]))

    def test_privileged_supervision_clips_inner_duration_and_refuses_missing_reserve(self):
        for remaining, code in ((24, 0), (24, 17), (10, 0), (9, 0)):
            with self.subTest(remaining=remaining, code=code):
                executor = mock.Mock()
                executor.run.return_value = acceptance.CommandResult(code, "", "PRIVATE_ROOT_CHILD_OUTPUT")
                runner = acceptance.AcceptanceRunner(executor, self.workspace, self.evidence)
                runner.deadline = remaining
                clock = mock.Mock()
                clock.monotonic.return_value = 0
                command = ["sudo", "-n", "nginx", "-t"]
                with mock.patch.object(acceptance, "time", clock):
                    if code or remaining <= 10:
                        with self.assertRaises(acceptance.AcceptanceError) as caught:
                            runner._run(command, timeout=30)
                        self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                        self.assertEqual(caught.exception.returncode, 124 if remaining <= 10 else code)
                        self.assertNotIn("PRIVATE_ROOT_CHILD_OUTPUT", str(caught.exception))
                    else:
                        self.assertEqual(runner._run(command, timeout=30).returncode, 0)
                if remaining <= 10:
                    executor.run.assert_not_called()
                else:
                    call = executor.run.call_args
                    self.assertEqual(call.args[0][:5], ["sudo", "-n", "/usr/bin/python3", "-I", "-c"])
                    self.assertEqual(call.args[0][5], acceptance._PRIVILEGED_SUPERVISOR)
                    self.assertEqual(call.args[0][7:], ["nginx", "-t"])
                    self.assertEqual(float(call.args[0][6]), 24)
                    self.assertEqual(call.kwargs["timeout"], 24)

    def test_privileged_launcher_recomputes_budget_after_privilege_transition(self):
        command = ["nginx", "-t"]
        for deadline, current in (("24", 0), ("24", 8)):
            with self.subTest(deadline=deadline, current=current):
                with mock.patch.object(sys, "argv", ["owned-root-launcher", deadline, *command]), \
                     mock.patch.object(time, "monotonic", return_value=current), \
                     mock.patch.object(os, "execv") as execute:
                    exec(acceptance._PRIVILEGED_SUPERVISOR, {"__name__": "__main__"})
                execute.assert_called_once()
                binary, arguments = execute.call_args.args
                self.assertEqual(binary, "/usr/bin/timeout")
                self.assertEqual(arguments[:4], ["/usr/bin/timeout", "--signal=TERM", "--kill-after=5s", "--"])
                self.assertTrue(arguments[4].endswith("s"))
                self.assertEqual(float(arguments[4][:-1]), 14 - current)
                self.assertEqual(arguments[5:], command)

    def test_privileged_launcher_refuses_invalid_or_expired_budget_without_exec(self):
        for arguments, current in ((["24", "nginx", "-t"], 14),
                                   (["24", "nginx", "-t"], 15),
                                   (["nan", "nginx"], 0), (["inf", "nginx"], 0),
                                   (["invalid-private-value", "nginx"], 0),
                                   (["24"], 0), ([], 0)):
            with self.subTest(arguments=arguments, current=current):
                with mock.patch.object(sys, "argv", ["owned-root-launcher", *arguments]), \
                     mock.patch.object(time, "monotonic", return_value=current), \
                     mock.patch.object(os, "execv") as execute:
                    with self.assertRaises(SystemExit) as caught:
                        exec(acceptance._PRIVILEGED_SUPERVISOR, {"__name__": "__main__"})
                self.assertEqual(caught.exception.code, 124)
                execute.assert_not_called()

    def test_shared_run_deadline_clips_later_startup_and_rejects_late_completion(self):
        for final_code in (0, 37):
            with self.subTest(final_code=final_code):
                self.executor = _OwnedExecutor(self.workspace)
                self.reset_install_state()
                now = [0.0]
                startup_budgets = []
                original = self.executor.run
                clock = mock.Mock()
                clock.monotonic.side_effect = lambda: now[0]
                clock.sleep.side_effect = lambda seconds: now.__setitem__(0, now[0] + seconds)

                def child(argv, timeout, input_text=None):
                    self.assertLess(now[0], 2580, "no next command after shared deadline")
                    self.assertGreater(timeout, 0)
                    self.assertLessEqual(timeout, 2580 - now[0])
                    result = original(argv, timeout, input_text)
                    if ("concord-selfhost" in " ".join(argv) and "up" in argv and
                            self.executor.log_boundary and self.executor.tls_ready):
                        startup_budgets.append(timeout)
                        if len(startup_budgets) < 3:
                            now[0] += 900
                        else:
                            now[0] += timeout
                            return acceptance.CommandResult(final_code, "PRIVATE_LATE_COMPLETION", "")
                    return result

                with mock.patch.object(acceptance, "time", clock, create=True), \
                     mock.patch.object(self.executor, "run", side_effect=child):
                    with self.assertRaises(acceptance.AcceptanceError) as caught:
                        self.run_admitted()
                self.assertEqual(startup_budgets, [2580, 1680, 780])
                self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                self.assertEqual(caught.exception.returncode, 124 if final_code == 0 else final_code)
                record = self.assert_failure_evidence("COMMAND_FAILED")
                self.assertNotIn("PRIVATE_LATE_COMPLETION", json.dumps(record))
                self.assertFalse(any(check["assertion"] == "plain_down_preserves_volumes" and check["status"] == "PASS"
                                     for check in record["checks"]))

    def test_valid_caller_can_complete_after_35_minutes_within_shared_budget(self):
        now = [0.0]
        startup_budgets = []
        original = self.executor.run
        clock = mock.Mock()
        clock.monotonic.side_effect = lambda: now[0]
        clock.sleep.side_effect = lambda seconds: now.__setitem__(0, now[0] + seconds)

        def child(argv, timeout, input_text=None):
            self.assertLess(now[0], 2580)
            self.assertLessEqual(timeout, 2580 - now[0])
            result = original(argv, timeout, input_text)
            if ("concord-selfhost" in " ".join(argv) and "up" in argv and
                    self.executor.log_boundary and self.executor.tls_ready):
                startup_budgets.append(timeout)
                # Three successful bounded starts consume 36 minutes total.
                now[0] += 720
            return result

        with mock.patch.object(acceptance, "time", clock), \
             mock.patch.object(self.executor, "run", side_effect=child):
            result = self.run_admitted()
        self.assertEqual(now[0], 2160)
        self.assertEqual(startup_budgets, [2580, 1860, 1140])
        self.assertTrue(all(check["status"] == "PASS" for check in result["checks"]))
        self.assertTrue(any(check["stage"] == "privacy" and check["assertion"] == "evidence_safety"
                            and check["status"] == "PASS" for check in result["checks"]))
        self.assertTrue(any(check["assertion"] == "plain_down_preserves_volumes" and check["status"] == "PASS"
                            for check in result["checks"]))
        self.assertEqual(result["public_checks"], "UNVERIFIED")

    def test_long_initial_startup_uses_remaining_run_budget_without_false_timeout(self):
        now = [0.0]
        budgets = []
        original = self.executor.run
        clock = mock.Mock()
        clock.monotonic.side_effect = lambda: now[0]

        def child(argv, timeout, input_text=None):
            self.assertLess(now[0], 2580)
            self.assertLessEqual(timeout, 2580 - now[0])
            result = original(argv, timeout, input_text)
            if ("concord-selfhost" in " ".join(argv) and "up" in argv and
                    self.executor.log_boundary and self.executor.tls_ready):
                budgets.append(timeout)
                required = 1860 if len(budgets) == 1 else 60
                # Model the executor's timeout boundary, rather than accepting
                # a successful result whose elapsed time exceeds its budget.
                now[0] += min(required, timeout)
                if required > timeout:
                    return acceptance.CommandResult(124, "", "owned startup timed out")
            return result

        with mock.patch.object(acceptance, "time", clock), \
             mock.patch.object(self.executor, "run", side_effect=child):
            result = self.run_admitted()
        self.assertEqual(now[0], 1980)
        self.assertEqual(budgets, [2580, 720, 660])
        self.assertTrue(all(check["status"] == "PASS" for check in result["checks"]))
        self.assertTrue(any(check["stage"] == "privacy" and check["status"] == "PASS" for check in result["checks"]))

    def test_valid_full_caller_finishes_after_38_minutes_before_43_minute_deadline(self):
        now = [0.0]
        budgets = []
        original = self.executor.run
        clock = mock.Mock()
        clock.monotonic.side_effect = lambda: now[0]

        def child(argv, timeout, input_text=None):
            self.assertLess(now[0], 2580, "no command after the shared deadline")
            self.assertLessEqual(timeout, 2580 - now[0])
            result = original(argv, timeout, input_text)
            if ("concord-selfhost" in " ".join(argv) and "up" in argv and
                    self.executor.log_boundary and self.executor.tls_ready):
                budgets.append(timeout)
                now[0] += min(800, timeout)
                if timeout < 800:
                    return acceptance.CommandResult(124, "", "owned startup exhausted its budget")
            return result

        with mock.patch.object(acceptance, "time", clock), \
             mock.patch.object(self.executor, "run", side_effect=child):
            result = self.run_admitted()
        self.assertEqual(now[0], 2400)
        self.assertEqual(budgets, [2580, 1780, 980])
        self.assertTrue(all(check["status"] == "PASS" for check in result["checks"]))
        self.assertTrue(any(check["assertion"] == "plain_down_preserves_volumes" and check["status"] == "PASS"
                            for check in result["checks"]))
        self.assertTrue(any(check["stage"] == "privacy" and check["status"] == "PASS" for check in result["checks"]))
        self.assertEqual(result["public_checks"], "UNVERIFIED")

    def test_executor_timeout_retains_finite_phase_after_private_capture_prefix(self):
        program = ("import sys,time; sys.stdout.write('PRIVATE_CAPTURE_PREFIX'*4096+'\\n'); "
                   "sys.stdout.write('voice-enforcement-rollout: starting the control-plane in compatibility mode\\n'); "
                   "sys.stdout.flush(); time.sleep(30)")
        result = acceptance.SubprocessExecutor(self.workspace).run([sys.executable, "-c", program], timeout=0.5)
        self.assertEqual(result.returncode, 124)
        self.assertLessEqual(len(result.stdout.encode()), 65536)
        self.assertEqual(result.startup_phase, "startup_cp_ready")
        self.assertNotIn("voice-enforcement-rollout", result.stdout)

    def test_startup_timeout_adds_only_closed_phase_evidence(self):
        cases = [("", "startup_cp_ready", "startup_cp_ready"),
                 ("voice-enforcement-rollout: building the new media-plane image", None, "startup_mp_build"),
                 ("PRIVATE_UNKNOWN_OUTPUT", "PRIVATE_SUSPICIOUS_HINT", None),
                 ("PRIVATE_UNKNOWN_OUTPUT", "startup_mp_diag_command", None),
                 ("PRIVATE_UNKNOWN_OUTPUT", "evidence_safety", None),
                 ("prefix voice-enforcement-rollout: building the new media-plane image", None, None),
                 ("rebuild: starting the remaining services: coturn PRIVATE_SERVICE", None, None)]
        cases = [(*case, False) for case in cases] + [("", "startup_cp_ready", "startup_cp_ready", True)]
        for stdout, hint, phase, expires in cases:
            with self.subTest(hint=hint, phase=phase, expires=expires):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.fail_startup = True
                self.executor.startup_returncode = 124
                self.executor.startup_stdout = stdout
                self.executor.startup_phase = hint
                self.reset_install_state()
                now = [0.0]
                clock = mock.Mock()
                clock.monotonic.side_effect = lambda: now[0]
                original = self.executor.run

                def child(argv, timeout, input_text=None):
                    self.assertLess(now[0], 2580, "no child after timeout consumes shared deadline")
                    result = original(argv, timeout, input_text)
                    if expires and result.returncode == 124:
                        now[0] = 2580
                    return result

                with mock.patch.object(acceptance, "time", clock), \
                     mock.patch.object(self.executor, "run", side_effect=child):
                    with self.assertRaises(acceptance.AcceptanceError) as caught:
                        self.run_admitted()
                self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                self.assertEqual(caught.exception.returncode, 124)
                record = self.assert_failure_evidence("COMMAND_FAILED")
                expected = [{"stage": "observe", "assertion": "startup_timeout", "status": "FAIL", "code": "COMMAND_FAILED"}]
                if phase:
                    expected.insert(0, {"stage": "observe", "assertion": phase, "status": "FAIL", "code": "COMMAND_FAILED"})
                self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"], expected)
                for private in ("PRIVATE_UNKNOWN_OUTPUT", "PRIVATE_SUSPICIOUS_HINT", "PRIVATE_SERVICE", self.executor.failure_sentinel):
                    self.assertNotIn(private, json.dumps(record))
                self.assertFalse(any(check["stage"] == "observe" and check["status"] == "PASS" for check in record["checks"]))

    def test_entire_tracked_source_inventory_is_preserved_without_following_symlinks(self):
        external = self.root / "unreadable-external-owned"
        external.write_text("PRIVATE_OUTSIDE_TARGET")
        external.chmod(0)
        link = self.workspace / "owned-tracked-link"
        link.symlink_to(external)
        self.executor.tracked_paths.append("owned-tracked-link")
        original_open = Path.open

        def owned_open(path, *args, **kwargs):
            if path in {link, external}:
                raise AssertionError("tracked symlink inventory must not read its target")
            return original_open(path, *args, **kwargs)

        try:
            with mock.patch.object(Path, "open", new=owned_open):
                self.assertEqual(self.run_admitted()["public_checks"], "UNVERIFIED")
        finally:
            external.chmod(0o600)
        for variant in ("outside-old-list", "mode", "new-tracked-path", "symlink-target", "index-dirty"):
            with self.subTest(variant=variant):
                self.reset_install_state()
                # Restore the owned input so each case starts with a clean fixture.
                dockerfile = self.workspace / "services/media-plane/Dockerfile"
                dockerfile.write_bytes((ROOT / "services/media-plane/Dockerfile").read_bytes())
                dockerfile.chmod(0o644)
                if link.is_symlink():
                    link.unlink()
                link.symlink_to(external)
                self.executor = _OwnedExecutor(self.workspace)

                def mutate(executor):
                    if variant == "outside-old-list":
                        dockerfile.write_text("PRIVATE_TRACKED_MUTATION")
                    elif variant == "mode":
                        dockerfile.chmod(0o755)
                    elif variant == "new-tracked-path":
                        path = self.workspace / "new-owned-tracked-input"
                        path.write_text("PRIVATE_NEW_TRACKED_INPUT")
                        executor.tracked_paths.append(path.name)
                    elif variant == "symlink-target":
                        link.unlink()
                        link.symlink_to(self.root / "another-owned-target")
                    else:
                        executor.git_dirty = True

                self.executor.source_mutation = mutate
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "EVIDENCE_INVALID")
                record = self.assert_failure_evidence("EVIDENCE_INVALID")
                self.assertNotIn("PRIVATE_TRACKED_MUTATION", json.dumps(record))
                self.assertNotIn("PRIVATE_OUTSIDE_TARGET", json.dumps(record))

    def test_dirty_initial_index_refuses_before_installer(self):
        self.executor.git_dirty = True
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "EVIDENCE_INVALID")
        self.assertFalse(any(event[0].startswith("installer-") for event in self.executor.events))

    def test_final_source_chunk_cannot_finish_after_shared_deadline(self):
        runner = self.runner()
        runner.deadline = 10
        now = [0.0]
        clock = mock.Mock()
        clock.monotonic.side_effect = lambda: now[0]
        original_hash = acceptance.hashlib.sha256

        class SlowOwnedHash:
            def __init__(self):
                self.digest = original_hash()

            def update(self, content):
                self.digest.update(content)
                now[0] = 10

            def hexdigest(self):
                return self.digest.hexdigest()

        with mock.patch.object(acceptance, "time", clock), \
             mock.patch.object(acceptance.hashlib, "sha256", side_effect=SlowOwnedHash):
            with self.assertRaises(acceptance.AcceptanceError) as caught:
                runner._source_identity("services/media-plane/Dockerfile")
        self.assertEqual(caught.exception.code, "COMMAND_FAILED")
        self.assertEqual(caught.exception.returncode, 124)

    def test_late_final_inventory_never_publishes_privacy_success(self):
        now = [0.0]
        clock = mock.Mock()
        clock.monotonic.side_effect = lambda: now[0]
        original = acceptance.AcceptanceRunner._source_identity
        final_reads = []

        def identity(runner, name):
            result = original(runner, name)
            if runner.source_bytes:
                final_reads.append(name)
                if len(final_reads) == len(runner.source_bytes):
                    now[0] = 2580
            return result

        with mock.patch.object(acceptance, "time", clock), \
             mock.patch.object(acceptance.AcceptanceRunner, "_source_identity", new=identity):
            with self.assertRaises(acceptance.AcceptanceError) as caught:
                self.run_admitted()
        self.assertTrue(final_reads)
        self.assertEqual(caught.exception.code, "COMMAND_FAILED")
        self.assertEqual(caught.exception.returncode, 124)
        record = self.assert_failure_evidence("COMMAND_FAILED")
        self.assertFalse(any(check["stage"] == "privacy" and check["status"] == "PASS"
                             for check in record["checks"]))

    def test_shipped_log_wrapper_preserves_options_and_specific_refusal(self):
        model = self.root / "owned-log-model.json"
        model.write_text(json.dumps({"services": {"postgres": {}, "pgadmin": {"profiles": ["tools"]}}}))
        calls = self.root / "owned-log-calls"
        config_calls = self.root / "owned-log-calls.config"
        program = '''source "$1"
MODEL="$2"
CALLS="$3"
CONFIG_RC="$4"
LOG_RC="$5"
shift 5
compose() {
  local -a original=("$@")
  if [[ "${1:-}" == --profile ]]; then
    [[ "${2:-}" == '*' ]] || return 99
    shift 2
  fi
  if [[ "$1" == config ]]; then
    printf '%s\\0' "${original[@]}" > "${CALLS}.config"
    if [[ "$CONFIG_RC" != 0 ]]; then return "$CONFIG_RC"; fi
    cat "$MODEL"
  elif [[ "$1" == logs ]]; then
    printf '%s\\0' "${original[@]}" > "$CALLS"
    return "$LOG_RC"
  else
    return 99
  fi
}
verb_logs "$@"
'''
        cases = [(["--no-follow", "--tail=20", "postgres"], 0, 0,
                  ["--profile", "*", "logs", "--tail=20", "postgres"], False),
                 (["--index", "1", "postgres"], 0, 0,
                  ["--profile", "*", "logs", "-f", "--index", "1", "postgres"], False),
                 (["postgres"], 0, 0, ["--profile", "*", "logs", "-f", "postgres"], False),
                 ([], 0, 0, ["logs", "-f"], False),
                 (["unknown-owned-service"], 0, 0, None, True),
                 # Declared inactive-profile services remain valid read-only
                 # recovery targets; logs does not activate their profile.
                 (["pgadmin"], 0, 0, ["--profile", "*", "logs", "-f", "pgadmin"], False),
                 (["postgres"], 17, 0, None, False),
                 (["postgres"], 0, 18, ["--profile", "*", "logs", "-f", "postgres"], False)]
        conflicting_flags = ("-f", "--follow", "--follow=true", "--follow=false", "-tf", "-ft")
        cases += [(["--no-follow", flag, "postgres"], 0, 1, None, False) for flag in conflicting_flags]
        for option, value in (("--since", "-f"), ("--until", "--follow")):
            cases.append((["--no-follow", option, value, "postgres"], 0, 0,
                          ["--profile", "*", "logs", option, value, "postgres"], False))
        cases.append((["--follow", "postgres"], 0, 0,
                      ["--profile", "*", "logs", "-f", "--follow", "postgres"], False))
        for arguments, config_rc, logs_rc, expected_call, specific in cases:
            with self.subTest(arguments=arguments, config_rc=config_rc, logs_rc=logs_rc):
                calls.unlink(missing_ok=True)
                config_calls.unlink(missing_ok=True)
                child = subprocess.run(["bash", "-c", program, "owned-wrapper-test",
                                        str(ROOT / "infrastructure/deploy/concord-selfhost"), str(model), str(calls),
                                        str(config_rc), str(logs_rc), *arguments],
                                       env={"PATH": os.environ["PATH"], "HOME": str(self.root)},
                                       text=True, capture_output=True, timeout=5, check=False)
                self.assertEqual(child.returncode, 1 if specific else config_rc or logs_rc)
                self.assertEqual("selfhost-storage: unknown log service" in child.stderr, specific)
                conflict = bool(arguments and arguments[0] == "--no-follow" and arguments[1] in conflicting_flags)
                if conflict:
                    self.assertFalse(config_calls.exists(), "conflict must refuse before even querying Compose")
                    self.assertIn("selfhost-storage: conflicting log follow options", child.stderr)
                else:
                    self.assertEqual(config_calls.read_bytes().decode().split("\0")[:-1],
                                     ["--profile", "*", "config", "--format", "json"])
                if expected_call is None:
                    self.assertFalse(calls.exists())
                else:
                    self.assertEqual(calls.read_bytes().decode().split("\0")[:-1], expected_call)

    def test_project_state_requires_complete_unambiguous_missing_container_response(self):
        names = [CONTAINER_NAMES[service] for service in sorted(SERVICES)]
        modern = [f"Error response from daemon: No such container: {name}" for name in names]
        legacy = [f"Error: No such object: {name}" for name in names]

        def state(result):
            runner = self.runner()
            runner.project = PROJECT
            empty = acceptance.CommandResult(0, "", "")
            with mock.patch.object(self.executor, "run", side_effect=[empty, empty, result]) as child:
                value = runner._project_state()
            self.assertEqual(child.call_args_list[-1].args[0][-len(names):], names)
            return value

        for lines in (modern, legacy):
            with self.subTest(valid_response=lines[0]):
                self.assertEqual(state(acceptance.CommandResult(1, "", "\n".join(lines))), ("", ""))

        invalid = {
            "partial stdout": acceptance.CommandResult(1, '{"Id":"existing-container"}\n', "\n".join(modern)),
            "only one missing name": acceptance.CommandResult(1, "", modern[0]),
            "duplicate instead of complete names": acceptance.CommandResult(1, "", "\n".join(modern[:-1] + [modern[0]])),
            "unrequested missing name": acceptance.CommandResult(1, "", "\n".join(modern[:-1] + ["Error response from daemon: No such container: unrelated-owned-name"])),
            "unrelated daemon error": acceptance.CommandResult(1, "", "\n".join(modern + ["Error response from daemon: permission denied"])),
            "missing phrase in unrelated error": acceptance.CommandResult(1, "", "transport failed: No such object"),
            "wrong return code": acceptance.CommandResult(2, "", "\n".join(modern)),
            "empty error": acceptance.CommandResult(1, "", ""),
        }
        for label, result in invalid.items():
            with self.subTest(invalid_response=label):
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    state(result)
                self.assertEqual(caught.exception.code, "COMMAND_FAILED")

    def run_admitted(self, *, env: dict | None = None, uid: int = 1000):
        with mock.patch.dict(os.environ, env or self.HOSTED, clear=True), \
             mock.patch.object(acceptance.os, "getuid", return_value=uid):
            return self.runner().run()

    def test_docker_security_floor_and_metadata_produce_canonical_evidence(self):
        for stdout, canonical in (("29.8.2", "29.8.2"), ("29.8.2\n", "29.8.2"),
                                  ("29.8.2+dfsg1\n", "29.8.2"),
                                  ("29.8.3\n", "29.8.3"), ("30.0.0\n", "30.0.0")):
            with self.subTest(stdout=stdout):
                self.reset_install_state()
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.docker_version_result = acceptance.CommandResult(0, stdout, "")
                result = self.run_admitted()
                self.assertEqual(result["tool_versions"], {"docker": canonical, "compose": "2.33.1"})
                recorded = json.loads((self.evidence / "evidence.json").read_text())
                self.assertEqual(recorded["tool_versions"]["docker"], canonical)

    def test_docker_below_floor_malformed_and_failed_queries_refuse_before_mutation(self):
        invalid = ["29.8.1\n", "29.8.1+dfsg1\n", "28.3.3\n", "", "garbage\n",
                   "v29.8.2\n", "029.8.2\n", "29.08.2\n", "29.8.02\n", "29.8\n",
                   "29.8.2-rc1\n", "29.8.2~rc1\n", "29.8.2+\n", "29.8.2+bad_metadata\n",
                   " 29.8.2\n", "29.8.2 \n", "29.8.2\r\n", "29.8.2\n\n",
                   "29.8.2\n29.8.3\n", "29.8.2 REGISTRY_SENTINEL\n"]
        cases = [(0, stdout) for stdout in invalid] + [(42, "29.8.2\n")]
        for status, stdout in cases:
            with self.subTest(status=status, stdout=stdout):
                self.reset_install_state()
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.docker_version_result = acceptance.CommandResult(status, stdout, "REGISTRY_SENTINEL")
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "TOOL_VERSION_INVALID")
                record = self.assert_failure_evidence("TOOL_VERSION_INVALID")
                self.assertNotIn("REGISTRY_SENTINEL", json.dumps(record))
                self.assert_no_mutations()

    def test_compose_gateway_priority_floor_refuses_before_mutation(self):
        for value in ("2.24.5\n", "2.33.0\n", "garbage\n"):
            with self.subTest(compose=value):
                self.reset_install_state()
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.compose_version_result = acceptance.CommandResult(0, value, "")
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "TOOL_VERSION_INVALID")
                self.assert_no_mutations()

    def test_nginx_activation_failure_uses_finite_boundary_context(self):
        for boundary in ("nginx_vhost", "nginx_config"):
            with self.subTest(boundary=boundary):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.nginx_failure = boundary
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                record = self.assert_failure_evidence("COMMAND_FAILED")
                failures = [check for check in record["checks"] if check["status"] == "FAIL"]
                self.assertEqual(failures, [{"stage": "render", "assertion": boundary,
                                            "status": "FAIL", "code": "COMMAND_FAILED"}])
                self.assertNotIn("owned", json.dumps(record))
                self.assertFalse(any(check["status"] == "PASS" and
                                     check["assertion"].startswith("nginx_")
                                     for check in record["checks"]))
                self.assertFalse(any(event[0] == "wrapper" and event[1] == "up"
                                     for event in self.executor.events))

    def test_nginx_activation_validates_fixed_isolated_configuration_before_start(self):
        runner = self.runner()
        rendered = self.workspace / "infrastructure/deploy/nginx/concordvoice.rendered.conf"
        rendered.write_text("owned inert rendered-vhost fixture\n", encoding="utf-8")
        with mock.patch.object(runner, "_run", return_value=acceptance.CommandResult(0, "", "")) as command:
            runner._activate_nginx()
        self.assertEqual([call.args[0] for call in command.call_args_list], [
            ["sudo", "-n", "install", "-o", "root", "-g", "root", "-m", "0644",
             str(rendered), "/etc/nginx/conf.d/concordvoice.conf"],
            ["sudo", "-n", "systemctl", "enable", "nginx"],
            ["sudo", "-n", "nginx", "-t", "-c", "/etc/nginx/concord-selfhost-ci.conf"],
            ["sudo", "-n", "systemctl", "start", "nginx"],
            ["sudo", "-n", "systemctl", "is-active", "--quiet", "nginx"],
            ["sudo", "-n", "systemctl", "reload", "nginx"],
        ], "nginx activation must validate fixed CI configuration before unchanged service lifecycle")

    def test_owned_nginx_command_model_refuses_default_or_wrong_configuration(self):
        for arguments in (["nginx", "-t"], ["nginx", "-t", "-c", "/etc/nginx/nginx.conf"],
                          ["nginx", "-t", "-c", "/etc/nginx/concord-selfhost-ci.conf.bak"]):
            with self.subTest(arguments=arguments):
                with self.assertRaisesRegex(AssertionError, "nginx syntax must use isolated"):
                    self.executor.run(["sudo", "-n", *arguments], timeout=5)
        self.assertEqual(self.executor.run(["sudo", "-n", "nginx", "-t", "-c",
                                           "/etc/nginx/concord-selfhost-ci.conf"], timeout=5).returncode, 0)

    def test_nginx_service_failures_name_exact_operation_and_stop_before_observation(self):
        operations = (
            ("nginx_service_enable", 41, ["sudo", "-n", "systemctl", "enable", "nginx"]),
            ("nginx_service_start", 42, ["sudo", "-n", "systemctl", "start", "nginx"]),
            ("nginx_service_active", 43, ["sudo", "-n", "systemctl", "is-active", "--quiet", "nginx"]),
            ("nginx_service_reload", 44, ["sudo", "-n", "systemctl", "reload", "nginx"]),
        )
        for index, (assertion, child_exit, command) in enumerate(operations):
            with self.subTest(operation=assertion):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.nginx_failure = assertion
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                self.assertEqual(caught.exception.returncode, child_exit)
                attempted = []
                known_children = [row[2][2:] for row in operations]
                for call in self.executor.calls:
                    if call[7:] in known_children:
                        self.assertEqual(call[:5], ["sudo", "-n", "/usr/bin/python3", "-I", "-c"])
                        self.assertEqual(call[5], acceptance._PRIVILEGED_SUPERVISOR)
                        self.assertTrue(math.isfinite(float(call[6])))
                        attempted.append(["sudo", "-n", *call[7:]])
                    elif call[:3] == ["sudo", "-n", "systemctl"] and call[-1] == "nginx":
                        self.fail("nginx service operation bypassed privileged supervisor")
                self.assertEqual(attempted, [row[2] for row in operations[:index + 1]])
                self.assertEqual(attempted[-1], command)
                record = self.assert_failure_evidence("COMMAND_FAILED")
                self.assertEqual([row for row in record["checks"] if row["status"] == "FAIL"],
                                 [{"stage": "render", "assertion": assertion,
                                   "status": "FAIL", "code": "COMMAND_FAILED"}])
                self.assertFalse(any(row["stage"] in {"observe", "lifecycle"} for row in record["checks"]))
                self.assertFalse(any(event[0] == "wrapper" and event[1] == "up"
                                     for event in self.executor.events))
                self.assertEqual(record["public_checks"], "UNVERIFIED")
                serialized = json.dumps(record)
                for private in ("PRIVATE_NGINX_STDOUT", "PRIVATE_NGINX_ENV", "opaque",
                                "sudo", "systemctl", str(self.workspace)):
                    self.assertNotIn(private, serialized)

    def test_failed_startup_records_only_last_exact_owned_progress_context(self):
        markers = [
            ("rebuild: starting the voice services' dependencies: postgres redis nats", "startup_dependencies"),
            ("voice-enforcement-rollout: building the new control-plane image", "startup_cp_build"),
            ("voice-enforcement-rollout: starting the control-plane in compatibility mode", "startup_cp_ready"),
            ("voice-enforcement-rollout: building the new media-plane image", "startup_mp_build"),
            ("voice-enforcement-rollout: starting the new media-plane", "startup_mp_ready"),
            ("voice-enforcement-rollout: waiting for media-plane liveness", "startup_mp_liveness"),
            ("voice-enforcement-rollout: waiting for media-plane protocol 3 readiness", "startup_mp_protocol"),
            ("voice-enforcement-rollout: activating durable enforcement", "startup_enforcement"),
            ("rebuild: starting the remaining services: coturn minio ops-agent", "startup_remainder"),
            ("voice-enforcement-rollout: completed", "startup_postcheck"),
        ]
        cases = [("\n".join(line for line, _ in markers[:index + 1]), context, 37)
                 for index, (_line, context) in enumerate(markers)]
        # Observations follow output order, rather than an invented phase rank.
        cases += [(markers[-1][0] + "\n" + markers[0][0], "startup_dependencies", 37),
                  (markers[1][0], "startup_timeout", 124),
                  ("", "selected_stack", 37)]
        decoys = ["prefix " + markers[1][0], markers[1][0] + " altered",
                  "rebuild: starting the voice services' dependencies: postgres unknown-service",
                  "rebuild: starting the remaining services: coturn secret-value",
                  "voice-enforcement-rollout: unrecognized phase"]
        cases += [(line, "selected_stack", 37) for line in decoys]
        cases.append((markers[2][0] + "\n" + "\n".join(decoys), "startup_cp_ready", 37))
        media_liveness = markers[5][0]
        media_protocol = markers[6][0]
        media_protocol_v4 = "voice-enforcement-rollout: waiting for media-plane protocol 4 transport capability"
        cases += [(media_liveness + "\n" + media_protocol_v4, "startup_mp_protocol", 37),
                  (media_protocol_v4 + " altered", "selected_stack", 37)]
        # Exact observations distinguish Compose liveness from the controller's
        # subsequent protocol gate, while legacy output keeps its old context.
        media_decoys = ["prefix " + media_liveness, media_liveness + " altered",
                        "prefix " + media_protocol, media_protocol + " altered"]
        cases += [(line, "selected_stack", 37) for line in media_decoys]
        cases += [(markers[4][0] + "\n" + "\n".join(media_decoys), "startup_mp_ready", 37),
                  (media_protocol + "\n" + media_liveness, "startup_mp_liveness", 37),
                  (media_liveness + "\n" + media_protocol, "startup_mp_protocol", 37),
                  (media_protocol + "\n" + "\n".join(media_decoys), "startup_mp_protocol", 37)]
        # The default fake has unavailable diagnostics (a nonzero inspect), so
        # media liveness now reports that finite diagnostic boundary explicitly.
        cases = [(stdout, "startup_mp_diag_command" if context == "startup_mp_liveness" else context, rc)
                 for stdout, context, rc in cases]
        for stdout, context, returncode in cases:
            with self.subTest(context=context, stdout=stdout, returncode=returncode):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.fail_startup = True
                self.executor.startup_stdout = stdout
                self.executor.startup_returncode = returncode
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                record = self.assert_failure_evidence("COMMAND_FAILED")
                expected_failures = [{"stage": "observe", "assertion": context,
                                      "status": "FAIL", "code": "COMMAND_FAILED"}]
                if returncode == 124:
                    expected_failures.insert(0, {"stage": "observe", "assertion": "startup_cp_build",
                                                 "status": "FAIL", "code": "COMMAND_FAILED"})
                self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"], expected_failures)
                serialized = json.dumps(record)
                self.assertNotIn(self.executor.failure_sentinel, serialized)
                self.assertNotIn("secret-value", serialized)
                self.assertFalse(any(check["status"] == "PASS" and
                                     (check["stage"] == "observe" or
                                      check["assertion"].startswith("startup_"))
                                     for check in record["checks"]))
                self.assertFalse(any(event[0] == "route" for event in self.executor.events))
                self.assertEqual(self.executor.guard_count, {"log": 1, "tls": 1})

    def test_media_liveness_failure_diagnostics_are_owned_bounded_and_private(self):
        def projection(**changes):
            state = {"Status": "running", "Running": True, "Restarting": False,
                     "OOMKilled": False, "ExitCode": 0, "Health": {"Status": "healthy"}}
            state.update(changes)
            return {"project": PROJECT, "service": "media-plane", "state": state}

        def inspect(value, code=0):
            return acceptance.CommandResult(code, json.dumps(value), "")

        def fatal(code, **changes):
            record = {"message": "Fatal error during startup", "error": {"code": code},
                      "private": "PRIVATE_DIAGNOSTIC_SENTINEL"}
            record.update(changes)
            return json.dumps(record)

        cases = [
            ("oom", inspect(projection(OOMKilled=True)), fatal("EACCES"), "startup_mp_oom"),
            ("unhealthy", inspect(projection(Health={"Status": "unhealthy"})), "", "startup_mp_unhealthy"),
            ("restarting", inspect(projection(Status="restarting", Running=True, Restarting=True)), "", "startup_mp_restarting"),
            ("exited", inspect(projection(Status="exited", Running=False, ExitCode=1)), "", "startup_mp_exited"),
            ("created", inspect(projection(Status="created", Running=False)), "", "startup_mp_created"),
            ("running", inspect(projection()), "", "startup_mp_running"),
        ]
        mapping = {"EACCES": "permission", "EROFS": "readonly", "ENOENT": "missing_file",
                   "MODULE_NOT_FOUND": "missing_module", "ERR_MODULE_NOT_FOUND": "missing_module",
                   "ERR_DLOPEN_FAILED": "native_load", "ENOMEM": "memory",
                   "EAGAIN": "resource", "EMFILE": "resource", "ENFILE": "resource"}
        cases += [(code, inspect(projection()), fatal(code), "startup_mp_log_" + context)
                  for code, context in mapping.items()]
        cases += [
            ("last fatal", inspect(projection()), fatal("EACCES") + "\n" + fatal("ENOENT"), "startup_mp_log_missing_file"),
            ("nonfatal", inspect(projection()), fatal("EACCES", message="Routine startup event"), "startup_mp_running"),
            ("embedded", inspect(projection()), "prefix " + fatal("EACCES"), "startup_mp_running"),
            ("unknown", inspect(projection()), fatal("UNKNOWN_PRIVATE_CODE"), "startup_mp_running"),
            ("invalid code type", inspect(projection()), fatal(["EACCES"]), "startup_mp_running"),
            ("invalid json", inspect(projection()), "{PRIVATE_DIAGNOSTIC_SENTINEL", "startup_mp_running"),
            ("wrong project", inspect(dict(projection(), project="foreign-project")), fatal("EACCES"), "startup_mp_diag_identity"),
            ("wrong service", inspect(dict(projection(), service="control-plane")), fatal("EACCES"), "startup_mp_diag_identity"),
            ("invalid bool", inspect(projection(Running="true")), fatal("EACCES"), "startup_mp_diag_invalid"),
            ("invalid exit code", inspect(projection(ExitCode=True)), fatal("EACCES"), "startup_mp_diag_invalid"),
            ("invalid health", inspect(projection(Health={"Status": 3})), fatal("EACCES"), "startup_mp_diag_invalid"),
            ("invalid oom type", inspect(projection(OOMKilled=1)), fatal("EACCES"), "startup_mp_diag_invalid"),
            ("invalid restarting type", inspect(projection(Restarting="false")), fatal("EACCES"), "startup_mp_diag_invalid"),
            ("invalid status type", inspect(projection(Status=False)), fatal("EACCES"), "startup_mp_diag_invalid"),
            ("invalid shape", inspect([]), fatal("EACCES"), "startup_mp_diag_invalid"),
            ("malformed projection", acceptance.CommandResult(0, "{PRIVATE_DIAGNOSTIC_SENTINEL", ""), "", "startup_mp_diag_invalid"),
            ("inspect failed", acceptance.CommandResult(1, "", "PRIVATE_DIAGNOSTIC_SENTINEL"), fatal("EACCES"), "startup_mp_diag_command"),
            ("inspect timeout", acceptance.CommandResult(124, "", "PRIVATE_DIAGNOSTIC_SENTINEL"), "", "startup_mp_diag_timeout"),
            ("inspect exception", RuntimeError("PRIVATE_DIAGNOSTIC_SENTINEL"), "", "startup_mp_diag_unavailable"),
            ("oversized inspect", acceptance.CommandResult(0, "X" * 65537, ""), "", "startup_mp_diag_limit"),
            ("oversized combined output", inspect(projection()), "X" * 65537, "startup_mp_running"),
            ("logs exception", inspect(projection()), RuntimeError("PRIVATE_DIAGNOSTIC_SENTINEL"), "startup_mp_running"),
            ("logs command failure", inspect(projection()), acceptance.CommandResult(19, "", "PRIVATE_DIAGNOSTIC_SENTINEL"), "startup_mp_running"),
            ("missing container", acceptance.CommandResult(1, "", "Error response from daemon: No such container: concordvoice-media-plane\n"), "", "startup_mp_diag_missing"),
            ("legacy missing container", acceptance.CommandResult(1, "", "Error: No such object: concordvoice-media-plane\n"), "", "startup_mp_diag_missing"),
            ("wrong missing target", acceptance.CommandResult(1, "", "Error response from daemon: No such container: unrelated-owned-name"), "", "startup_mp_diag_command"),
            ("mixed missing error", acceptance.CommandResult(1, "", "Error response from daemon: No such container: concordvoice-media-plane\npermission denied"), "", "startup_mp_diag_command"),
            ("missing with partial stdout", acceptance.CommandResult(1, "partial PRIVATE_DIAGNOSTIC_SENTINEL", "Error response from daemon: No such container: concordvoice-media-plane"), "", "startup_mp_diag_command"),
            ("embedded missing", acceptance.CommandResult(1, "", "prefix Error response from daemon: No such container: concordvoice-media-plane"), "", "startup_mp_diag_command"),
            ("daemon unavailable", acceptance.CommandResult(1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"), "", "startup_mp_diag_daemon"),
            ("daemon inaccessible", acceptance.CommandResult(1, "", "permission denied while trying to connect to the docker API at unix:///var/run/docker.sock"), "", "startup_mp_diag_daemon"),
            ("embedded daemon phrase", acceptance.CommandResult(1, "", "unrelated: Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"), "", "startup_mp_diag_command"),
            ("mixed daemon error", acceptance.CommandResult(1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\nunrelated error"), "", "startup_mp_diag_command"),
        ]
        for label, inspected, logs, expected in cases:
            with self.subTest(scenario=label):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.fail_startup = True
                self.executor.startup_stdout = "voice-enforcement-rollout: waiting for media-plane liveness"
                self.executor.startup_inspect_result = inspected
                self.executor.startup_logs_result = (acceptance.CommandResult(0, logs, "")
                                                     if isinstance(logs, str) else logs)
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                self.assertEqual(caught.exception.returncode, 37)
                record = self.assert_failure_evidence("COMMAND_FAILED")
                self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                                 [{"stage": "observe", "assertion": expected,
                                   "status": "FAIL", "code": "COMMAND_FAILED"}])
                serialized = json.dumps(record)
                for private in (self.executor.failure_sentinel, "PRIVATE_DIAGNOSTIC_SENTINEL",
                                "UNKNOWN_PRIVATE_CODE", "foreign-project"):
                    self.assertNotIn(private, serialized)
                self.assertFalse(any(check["status"] == "PASS" and check["stage"] == "observe"
                                     for check in record["checks"]))
                self.assertFalse(any(event[0] == "route" for event in self.executor.events))
                self.assertEqual(self.executor.guard_count, {"log": 1, "tls": 1})
                self.assertTrue(any(event == ("startup-diagnostic", "inspect")
                                    for event in self.executor.events))
                self.assertFalse(any(event[0] == "wrapper" and event[1] in {"stop", "down"}
                                     for event in self.executor.events))

    def test_selected_model_cpu_capacity_refuses_before_any_startup(self):
        # The shipped basic selection must fit a two-CPU private hosted runner;
        # managed production's three-worker quota is not this selected model.
        model = rendered_model()
        self.assertEqual(model["services"]["media-plane"]["deploy"]["resources"]["limits"]["cpus"], "2")
        self.assertEqual(model["services"]["media-plane"]["environment"]["NUM_WORKERS"], "2")
        self.executor.daemon_cpus = 2
        self.assertEqual(self.run_admitted()["public_checks"], "UNVERIFIED")

        def set_quota(service, value):
            return lambda model: model["services"][service]["deploy"]["resources"]["limits"].__setitem__("cpus", value)

        def set_workers(value):
            return lambda model: model["services"]["media-plane"]["environment"].__setitem__("NUM_WORKERS", value)

        def original_production(model):
            set_quota("media-plane", "3")(model)
            set_workers("3")(model)

        mutations = [("original production 3/3", original_production),
                     ("non-media quota over capacity", set_quota("postgres", "2.5")),
                     ("missing quota", lambda model: model["services"]["media-plane"]["deploy"]["resources"]["limits"].pop("cpus")),
                     ("missing workers", lambda model: model["services"]["media-plane"]["environment"].pop("NUM_WORKERS"))]
        mutations += [(f"invalid quota {value!r}", set_quota("media-plane", value))
                      for value in (None, True, 0, -1, "", "not-a-number", "NaN", "Infinity", [], {})]
        mutations += [(f"invalid workers {value!r}", set_workers(value))
                      for value in (None, True, 0, -1, "0", "3", "1.5", "", "not-an-integer", [], {})]
        for label, mutation in mutations:
            with self.subTest(scenario=label):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.capacity_model_mutation = mutation
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "HOST_CAPACITY_INVALID")
                record = self.assert_failure_evidence("HOST_CAPACITY_INVALID")
                self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                                 [{"stage": "render", "assertion": "host_capacity",
                                   "status": "FAIL", "code": "HOST_CAPACITY_INVALID"}])
                self.assertFalse(any("concord-selfhost" in " ".join(call) and "up" in call
                                     for call in self.executor.calls))
                self.assertFalse(any("docker" in call and "build" in call for call in self.executor.calls))
                self.assertFalse(any(event[0] == "route" for event in self.executor.events))

    def test_daemon_cpu_capacity_requires_strict_integer_host_floor(self):
        for value in (None, True, False, 0, 1, -1, "2", 2.0, [], {}):
            with self.subTest(ncpu=value):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.daemon_cpus = value
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "HOST_FLOOR_INVALID")
                self.assert_failure_evidence("HOST_FLOOR_INVALID")
                self.assert_no_mutations()

    def assert_failure_evidence(self, code: str):
        path = self.evidence / "evidence.json"
        self.assertTrue(path.is_file())
        record = json.loads(path.read_text(encoding="utf-8"))
        self.assertTrue(any(check["status"] == "FAIL" and check["code"] == code
                            for check in record["checks"]))
        return record

    def assert_no_mutations(self):
        verbs = {"up", "stop", "down", "restart", "rebuild", "freshstart", "create",
                 "start", "rm", "remove", "prune", "exec"}
        for call in self.executor.calls:
            if "concord-selfhost" in " ".join(call) or "docker" in call and "compose" in call:
                self.assertFalse(any(token in verbs for token in call), call)
            self.assertFalse(any(name in " ".join(call) for name in
                                 ("install-selfhost.sh", "provision-cert.sh",
                                  "provision-production.sh")), call)

    def project_snapshot(self):
        return (self.executor.preexisting_project, self.executor.stack,
                self.executor.volumes_present,
                tuple(sorted((self.workspace / ".env").read_bytes()
                             if (self.workspace / ".env").exists() else b"")))

    def reset_install_state(self):
        (self.workspace / ".env").unlink(missing_ok=True)
        # Each independent refusal gets a fresh evidence directory so a
        # previous artifact cannot satisfy the next scenario's assertion.
        self.evidence_scenario += 1
        self.evidence = self.root / f"evidence-{self.evidence_scenario}"
        self.evidence.mkdir()

    def test_refuses_non_hosted_non_linux_or_root_execution(self):
        non_hosted = dict(self.HOSTED, RUNNER_ENVIRONMENT="self-hosted")
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted(env=non_hosted)
        self.assertEqual(caught.exception.code, "HOST_FLOOR_INVALID")
        self.assert_failure_evidence("HOST_FLOOR_INVALID")
        self.assert_no_mutations()
        self.executor = _OwnedExecutor(self.workspace)
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted(uid=0)
        self.assertEqual(caught.exception.code, "HOST_FLOOR_INVALID")
        self.assert_failure_evidence("HOST_FLOOR_INVALID")
        self.assert_no_mutations()

        self.executor = _OwnedExecutor(self.workspace)
        with mock.patch.object(acceptance.platform, "system", return_value="Darwin"), \
             self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "HOST_FLOOR_INVALID")
        self.assert_failure_evidence("HOST_FLOOR_INVALID")
        self.assert_no_mutations()

    def test_blocked_public_prerequisites_write_sanitized_evidence(self):
        runner_temp = self.root / "runner-temp"
        runner_temp.mkdir()
        evidence = runner_temp / "selfhost-acceptance-evidence"
        env = dict(self.HOSTED, RUNNER_TEMP=str(runner_temp))
        executor = mock.Mock()
        executor.run.return_value = acceptance.CommandResult(0, self.HOSTED["GITHUB_SHA"] + "\n", "")
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(Path, "cwd", return_value=self.workspace), \
             mock.patch.object(acceptance.os, "getuid", return_value=1000), \
             mock.patch.object(acceptance, "SubprocessExecutor", return_value=executor):
            result = acceptance.main(["--blocked-prerequisite", "host-packages",
                                      "--evidence-dir", str(evidence)])
        self.assertEqual(result, 0)
        self.assertEqual(executor.run.call_args.args[0], ["git", "rev-parse", "HEAD"])
        self.assertEqual(evidence.stat().st_mode & 0o777, 0o700)
        artifact = evidence / "evidence.json"
        self.assertTrue(artifact.is_file(),
                        "an apt prerequisite failure must leave evidence for the always-upload step")
        record = json.loads(artifact.read_text(encoding="utf-8"))
        self.assertEqual(record, {
            "schema": 1,
            "candidate_sha": self.HOSTED["GITHUB_SHA"],
            "run_id": self.HOSTED["GITHUB_RUN_ID"],
            "runner_os": "ubuntu-24.04",
            "tool_versions": {"docker": "unavailable", "compose": "unavailable"},
            "local_only": True,
            "checks": [{"stage": "host", "assertion": "host_floors",
                        "status": "BLOCKED", "code": "HOST_PREREQUISITES_FAILED"}],
            "public_checks": "UNVERIFIED",
        })
        self.assertEqual({entry.name for entry in evidence.iterdir()}, {"evidence.json"})

    def test_blacksmith_jit_profile_runs_original_pr_checks_and_schema1(self):
        result = self.run_admitted(env=dict(self.HOSTED, **self.BLACKSMITH_PROFILE))
        self.assertEqual(result["schema"], 1)
        self.assertEqual(result["candidate_sha"], self.HOSTED["GITHUB_SHA"])
        self.assertEqual(result["runner_os"], "ubuntu-24.04")
        self.assertEqual(result["public_checks"], "UNVERIFIED")
        self.assertEqual(Counter((row["stage"], row["assertion"]) for row in result["checks"]),
                         PublicBundleAcceptanceTests.REQUIRED)
        self.assertTrue(all(row["status"] == "PASS" and row["code"] == "OK" for row in result["checks"]))
        self.assertEqual([event[1] for event in self.executor.events if event[0] == "db-read"],
                         ["owned-row", "owned-row", "owned-row"])

    def test_runner_profile_closed_pairs_refuse_before_executor_calls(self):
        changes = (
            {"SELFHOST_ACCEPTANCE_RUNNER_PROFILE": None},
            {"SELFHOST_ACCEPTANCE_RUNNER_PROFILE": ""},
            {"SELFHOST_ACCEPTANCE_RUNNER_PROFILE": "blacksmith-2vcpu-ubuntu-2404"},
            {"SELFHOST_ACCEPTANCE_RUNNER_PROFILE": "unknown"},
            {"GITHUB_REPOSITORY": "untrusted/fixture"}, {"GITHUB_REPOSITORY": None},
            {"GITHUB_REPOSITORY": "Concord-Voice/Self-Hosted-fork"},
            {"GITHUB_REPOSITORY": "concord-voice/self-hosted"},
            {"GITHUB_REPOSITORY": "Concord-Voice/Self-Hosted "},
            {"RUNNER_ENVIRONMENT": "unknown"}, {"RUNNER_ENVIRONMENT": "github-hosted"},
            {"RUNNER_ENVIRONMENT": "github-hosted", "SELFHOST_ACCEPTANCE_RUNNER_PROFILE": ""},
        )
        for change in changes:
            with self.subTest(change=change):
                self.setUp()
                env = dict(self.HOSTED, **self.BLACKSMITH_PROFILE)
                for key, value in change.items():
                    if value is None:
                        env.pop(key, None)
                    else:
                        env[key] = value
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted(env=env)
                self.assertEqual(caught.exception.code, "HOST_FLOOR_INVALID")
                self.assertEqual(self.executor.calls, [], "profile refusal must precede all owned host calls")
                self.assert_no_mutations()

    def test_blacksmith_pr_blocked_recorder_obeys_the_same_closed_profile_pair(self):
        for case in ("valid", "missing", "unknown", "wrong-repository", "inconsistent-environment", "blank-legacy-profile"):
            with self.subTest(case=case):
                self.setUp()
                env = dict(self.HOSTED, **self.BLACKSMITH_PROFILE, RUNNER_TEMP=str(self.root))
                if case == "missing":
                    env.pop("SELFHOST_ACCEPTANCE_RUNNER_PROFILE")
                elif case == "unknown":
                    env["SELFHOST_ACCEPTANCE_RUNNER_PROFILE"] = "unknown"
                elif case == "wrong-repository":
                    env["GITHUB_REPOSITORY"] = "untrusted/fixture"
                elif case == "inconsistent-environment":
                    env["RUNNER_ENVIRONMENT"] = "github-hosted"
                elif case == "blank-legacy-profile":
                    env["RUNNER_ENVIRONMENT"] = "github-hosted"
                    env["SELFHOST_ACCEPTANCE_RUNNER_PROFILE"] = ""
                with mock.patch.dict(os.environ, env, clear=True), \
                     mock.patch.object(Path, "cwd", return_value=self.workspace), \
                     mock.patch.object(acceptance.os, "getuid", return_value=1000), \
                     mock.patch.object(acceptance, "SubprocessExecutor", return_value=self.executor):
                    result = acceptance.main(["--blocked-prerequisite", "host-packages",
                                              "--evidence-dir", str(self.evidence)])
                self.assertEqual(result, 0 if case == "valid" else 1)
                self.assert_no_mutations()
                if case == "valid":
                    record = json.loads((self.evidence / "evidence.json").read_text())
                    self.assertEqual(record["schema"], 1)
                    self.assertEqual(record["public_checks"], "UNVERIFIED")
                    self.assertEqual(record["checks"], [{"stage": "host", "assertion": "host_floors",
                                                        "status": "BLOCKED", "code": "HOST_PREREQUISITES_FAILED"}])
                else:
                    self.assertEqual(self.executor.calls, [])
                    self.assertFalse((self.evidence / "evidence.json").exists())

    def test_blocked_prerequisite_identity_failures_do_not_claim_apt_failure(self):
        for case, child_result, expected_artifact in (
                ("sha-mismatch", acceptance.CommandResult(0, "b" * 40 + "\n", ""), True),
                ("sha-command-failure", acceptance.CommandResult(128, "", "PRIVATE_APT_SENTINEL"), True),
                ("non-hosted", acceptance.CommandResult(0, self.HOSTED["GITHUB_SHA"] + "\n", ""), False),
                ("outside-runner-temp", acceptance.CommandResult(0, self.HOSTED["GITHUB_SHA"] + "\n", ""), False),
                ("invalid-github-sha", acceptance.CommandResult(0, self.HOSTED["GITHUB_SHA"] + "\n", ""), False)):
            with self.subTest(case=case):
                runner_temp = self.root / f"runner-temp-{case}"
                runner_temp.mkdir()
                evidence = runner_temp / "evidence"
                env = dict(self.HOSTED, RUNNER_TEMP=str(runner_temp))
                if case == "non-hosted":
                    env["RUNNER_ENVIRONMENT"] = "self-hosted"
                if case == "outside-runner-temp":
                    evidence = self.root / "outside-runner-temp-evidence"
                elif case == "invalid-github-sha":
                    env["GITHUB_SHA"] = "not-a-commit"
                executor = mock.Mock()
                executor.run.return_value = child_result
                with mock.patch.dict(os.environ, env, clear=True), \
                     mock.patch.object(Path, "cwd", return_value=self.workspace), \
                     mock.patch.object(acceptance.os, "getuid", return_value=1000), \
                     mock.patch.object(acceptance, "SubprocessExecutor", return_value=executor):
                    result = acceptance.main(["--blocked-prerequisite", "host-packages",
                                              "--evidence-dir", str(evidence)])
                self.assertEqual(result, 1)
                if not expected_artifact:
                    self.assertFalse(evidence.exists())
                    executor.run.assert_not_called()
                    continue
                record = json.loads((evidence / "evidence.json").read_text(encoding="utf-8"))
                self.assertEqual(record["checks"], [{
                    "stage": "host", "assertion": "host_floors", "status": "BLOCKED",
                    "code": "HOST_FLOOR_INVALID",
                }])
                self.assertNotIn("PRIVATE_APT_SENTINEL",
                                 (evidence / "evidence.json").read_text(encoding="utf-8"))

    def test_blocked_prerequisite_cli_refuses_root_without_git_or_evidence(self):
        runner_temp = self.root / "root-cli-runner-temp"
        runner_temp.mkdir()
        evidence = runner_temp / "evidence"
        env = dict(self.HOSTED, RUNNER_TEMP=str(runner_temp))
        executor = mock.Mock()
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(Path, "cwd", return_value=self.workspace), \
             mock.patch.object(acceptance.os, "getuid", return_value=0), \
             mock.patch.object(acceptance, "SubprocessExecutor", return_value=executor):
            result = acceptance.main(["--blocked-prerequisite", "host-packages", "--evidence-dir", str(evidence)])
        self.assertEqual(result, 1)
        executor.run.assert_not_called()
        self.assertFalse(evidence.exists())

    def test_cli_blocked_prerequisite_mode_is_exclusive(self):
        with self.assertRaises(SystemExit):
            acceptance.main(["--fresh-host", "--blocked-prerequisite", "host-packages",
                             "--evidence-dir", str(self.root / "evidence")])

    def test_refuses_existing_environment_or_project(self):
        (self.workspace / ".env").write_text("owned synthetic fixture\n", encoding="utf-8")
        before = (self.workspace / ".env").read_bytes()
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "HOST_FLOOR_INVALID")
        self.assert_failure_evidence("HOST_FLOOR_INVALID")
        self.assertEqual((self.workspace / ".env").read_bytes(), before)
        self.assert_no_mutations()
        (self.workspace / ".env").unlink()
        self.reset_install_state()
        self.executor.preexisting_project = True
        before_project = self.project_snapshot()
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "LIVE_IDENTITY_INVALID")
        self.assert_failure_evidence("LIVE_IDENTITY_INVALID")
        self.assertTrue(any("docker" in call and "ps" in call for call in self.executor.calls))
        self.assertTrue(any("docker" in call and "volume" in call for call in self.executor.calls))
        self.assertEqual(self.project_snapshot(), before_project)
        self.assert_no_mutations()

    def test_invalid_answers_never_publish_environment(self):
        result = self.run_admitted()
        invalid = next(event for event in self.executor.events if event[0] == "installer-invalid")
        self.assertEqual(invalid[1], "False")
        self.assertLess(self.executor.events.index(invalid),
                        next(i for i, event in enumerate(self.executor.events)
                             if event[0] == "installer-valid"))
        invalid_result = next(item for item in self.executor.results
                               if "install-selfhost.sh" in " ".join(item[0])
                               and item[2] != 0)
        self.assertIn("invalid", invalid_result[4])
        first_publication = next(event for event in self.executor.events
                                 if event[0] == "installer-valid")
        published, published_mode = first_publication[1], first_publication[2]
        self.assertIn(b"DOMAIN=ci-selfhost.example.test\n", published)
        self.assertEqual(published_mode, 0o600)
        installer_calls = [item for item in self.executor.results
                           if "install-selfhost.sh" in " ".join(item[0])]
        self.assertGreaterEqual(len(installer_calls), 3,
                                "runner must rerun the shipped installer after successful publication")
        self.assertNotEqual(installer_calls[-1][2], 0)
        self.assertIn("selfhost-storage: existing installation refused", installer_calls[-1][4])
        rerun = next(event for event in self.executor.events if event[0] == "installer-rerun")
        self.assertEqual(rerun[1], published)
        self.assertEqual(rerun[2], published_mode)
        self.assertEqual(rerun[3], published)
        self.assertEqual(rerun[4], published_mode)
        rerun_at = self.executor.events.index(rerun)
        first_up = next(i for i, event in enumerate(self.executor.events)
                        if event[0] == "wrapper" and event[1] == "up")
        self.assertLess(rerun_at, first_up)
        self.assertEqual(result["public_checks"], "UNVERIFIED")

        self.executor = _OwnedExecutor(self.workspace)
        self.executor.invalid_answer_zero = True
        self.reset_install_state()
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "GUARD_INSTALL_INVALID")
        self.assertFalse((self.workspace / ".env").exists())
        self.assert_failure_evidence("GUARD_INSTALL_INVALID")

    def test_observation_accepts_optional_health_only_for_unchecked_services(self):
        for omit_health in (False, True):
            with self.subTest(omit_health=omit_health):
                self.executor = _OwnedExecutor(self.workspace)
                self.reset_install_state()
                original = self.executor.docker_inspect_fixture

                def inspect_rows():
                    rows = original()
                    for row in rows:
                        service = row["Config"]["Labels"]["com.docker.compose.service"]
                        if service in {"minio", "ops-agent"}:
                            if omit_health:
                                row["State"].pop("Health", None)
                            else:
                                row["State"]["Health"] = None
                    return rows

                with mock.patch.object(self.executor, "docker_inspect_fixture", side_effect=inspect_rows):
                    result = self.run_admitted()
                self.assertTrue(any(check["stage"] == "observe" and
                                    check["assertion"] == "selected_stack" and check["status"] == "PASS"
                                    for check in result["checks"]))

        for health in (None, {"Status": "starting"}, {"Status": "unhealthy"}):
            with self.subTest(required_health=health):
                self.executor = _OwnedExecutor(self.workspace)
                self.reset_install_state()
                original = self.executor.docker_inspect_fixture

                def invalid_rows():
                    rows = original()
                    for row in rows:
                        if row["Config"]["Labels"]["com.docker.compose.service"] == "control-plane":
                            row["State"]["Health"] = health
                    return rows

                with mock.patch.object(self.executor, "docker_inspect_fixture", side_effect=invalid_rows):
                    with self.assertRaises(acceptance.AcceptanceError) as caught:
                        self.run_admitted()
                self.assertEqual(caught.exception.code, "LIVE_STATE_INVALID")
                record = self.assert_failure_evidence("LIVE_STATE_INVALID")
                self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                                 [{"stage": "observe", "assertion": "live_control_plane_state",
                                   "status": "FAIL", "code": "LIVE_STATE_INVALID"}])
                self.assertFalse(any(event[0] == "route" for event in self.executor.events))

    def test_observed_state_attribution_never_exports_unvalidated_identity(self):
        fixed_assertions = {"postgres": "live_postgres_state", "redis": "live_redis_state",
                            "nats": "live_nats_state", "coturn": "live_coturn_state",
                            "minio": "live_minio_state", "ops-agent": "live_ops_agent_state",
                            "control-plane": "live_control_plane_state", "media-plane": "live_media_plane_state"}
        cases = [(service, "LIVE_STATE_INVALID", assertion)
                 for service, assertion in fixed_assertions.items()]
        cases += [("invalid-service", "LIVE_SERVICE_SET_INVALID", "selected_stack"),
                  ("invalid-name", "LIVE_IDENTITY_INVALID", "selected_stack")]
        for variant, code, assertion in cases:
            with self.subTest(variant=variant):
                self.executor = _OwnedExecutor(self.workspace)
                self.reset_install_state()
                original = self.executor.docker_inspect_fixture

                def changed_rows():
                    rows = original()
                    row = next(row for row in rows if row["Config"]["Labels"]["com.docker.compose.service"] ==
                               (variant if variant in fixed_assertions else "control-plane"))
                    if variant in fixed_assertions and variant != "ops-agent":
                        row["State"]["Status"] = "PRIVATE_STATE_SENTINEL"
                    elif variant == "ops-agent":
                        row["State"]["ExitCode"] = 19
                    elif variant == "invalid-service":
                        row["Config"]["Labels"]["com.docker.compose.service"] = "PRIVATE_SERVICE_SENTINEL"
                    else:
                        row["Name"] = "/PRIVATE_CONTAINER_NAME_SENTINEL"
                    return rows

                with mock.patch.object(self.executor, "docker_inspect_fixture", side_effect=changed_rows):
                    with self.assertRaises(acceptance.AcceptanceError) as caught:
                        self.run_admitted()
                self.assertEqual(caught.exception.code, code)
                self.assertIsNone(caught.exception.returncode)
                record = self.assert_failure_evidence(code)
                self.assertEqual(set(record), {"schema", "candidate_sha", "run_id", "runner_os",
                                                "tool_versions", "local_only", "public_checks", "checks"})
                expected_failures = [{"stage": "observe", "assertion": assertion, "status": "FAIL", "code": code}]
                if variant == "coturn":
                    expected_failures.insert(0, {"stage": "observe", "assertion": "live_coturn_not_running",
                                                 "status": "FAIL", "code": code})
                self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"], expected_failures)
                for sentinel in ("PRIVATE_STATE_SENTINEL", "PRIVATE_SERVICE_SENTINEL", "PRIVATE_CONTAINER_NAME_SENTINEL"):
                    self.assertNotIn(sentinel, json.dumps(record))
                self.assertFalse(any(event[0] == "route" for event in self.executor.events))

    def test_coturn_starting_converges_with_bounded_owned_probes(self):
        scenarios = [
            ("converges", "starting", None, 0, None),
            ("deadline", "starting", None, 0, "live_coturn_starting"),
            ("slow inspect", "starting", None, 181, "live_coturn_starting"),
            ("late healthy", "starting", None, 181, "live_coturn_starting"),
            ("retry command failure", "starting", None, 0, None),
            ("unhealthy", "unhealthy", None, 0, "live_coturn_unhealthy"),
            ("invalid health", "PRIVATE_HEALTH_SENTINEL", None, 0, "live_coturn_health_invalid"),
            ("not running", "healthy", "exited", 0, "live_coturn_not_running"),
            ("other service", "healthy", "other-service", 0, None),
            ("invalid identity", "healthy", "identity", 0, None),
            ("starting plus other unhealthy", "starting", "other-service", 0, None),
            ("starting plus missing port", "starting", "missing-port", 0, None),
            ("starting plus extra port", "starting", "extra-port", 0, None),
        ]
        for label, health, mutation, delay, terminal in scenarios:
            with self.subTest(scenario=label):
                self.executor = _OwnedExecutor(self.workspace)
                self.reset_install_state()
                now = [0.0]
                probes = []
                sleeps = []
                original = self.executor.run
                observing = [False]
                original_observe = acceptance.AcceptanceRunner._observe_live

                def observe(runner, rendered):
                    observing[0] = True
                    try:
                        return original_observe(runner, rendered)
                    finally:
                        observing[0] = False

                def sleep(seconds):
                    self.assertGreater(seconds, 0)
                    self.assertLessEqual(seconds, 2)
                    self.assertLessEqual(seconds, 180 - now[0])
                    sleeps.append(seconds)
                    now[0] += seconds

                clock = mock.Mock()
                clock.monotonic.side_effect = lambda: now[0]
                clock.sleep.side_effect = sleep

                def child(argv, timeout, input_text=None):
                    result = original(argv, timeout, input_text)
                    if (observing[0] and argv[:2] == ["docker", "inspect"] and
                            "--format" in argv and
                            len(argv[argv.index("--format") + 2:]) == 8 and
                            set(argv[argv.index("--format") + 2:]) == set(CONTAINER_NAMES.values())):
                        if label != "converges":
                            self.assertLess(now[0], 180, "no probe may start after its deadline")
                        self.assertLessEqual(timeout, 8)
                        self.assertGreater(timeout, 0)
                        self.assertLessEqual(timeout, 180 - now[0])
                        probes.append(now[0])
                        if label == "retry command failure" and len(probes) == 2:
                            return acceptance.CommandResult(43, "", "PRIVATE_RETRY_COMMAND_SENTINEL")
                        now[0] += delay if label != "late healthy" or len(probes) >= 2 else 0
                        rows = json.loads(result.stdout)
                        coturn = next(row for row in rows if row["Config"]["Labels"]["com.docker.compose.service"] == "coturn")
                        coturn["State"]["Health"] = {"Status": "healthy" if label == "converges" and len(probes) >= 3 else health}
                        if label == "late healthy" and len(probes) >= 2:
                            coturn["State"]["Health"] = {"Status": "healthy"}
                        if mutation == "exited":
                            coturn["State"].update(Status="exited", Running=False)
                        elif mutation == "other-service":
                            row = next(row for row in rows if row["Config"]["Labels"]["com.docker.compose.service"] == "control-plane")
                            row["State"]["Health"] = {"Status": "unhealthy"}
                        elif mutation == "identity":
                            coturn["Name"] = "/PRIVATE_IDENTITY_SENTINEL"
                        elif mutation in {"missing-port", "extra-port"}:
                            row = next(row for row in rows if row["Config"]["Labels"]["com.docker.compose.service"] == "control-plane")
                            if mutation == "missing-port":
                                row["NetworkSettings"]["Ports"].pop("8080/tcp")
                            else:
                                row["NetworkSettings"]["Ports"]["9999/tcp"] = [{"HostIp": "127.0.0.1", "HostPort": "9999"}]
                        return acceptance.CommandResult(0, json.dumps(rows), "")
                    if any(event[0] == "route" for event in self.executor.events) and label == "converges":
                        self.assertGreaterEqual(len(probes), 3)
                    return result

                with mock.patch.object(acceptance, "time", clock, create=True), \
                     mock.patch.object(acceptance.AcceptanceRunner, "_observe_live", new=observe), \
                     mock.patch.object(self.executor, "run", side_effect=child):
                    if label == "converges":
                        result = self.run_admitted()
                        self.assertTrue(any(check["stage"] == "observe" and check["assertion"] == "selected_stack" and
                                            check["status"] == "PASS" for check in result["checks"]))
                    else:
                        with self.assertRaises(acceptance.AcceptanceError) as caught:
                            self.run_admitted()
                        code = {"identity": "LIVE_IDENTITY_INVALID", "missing-port": "LIVE_PORT_MISSING",
                                "extra-port": "LIVE_PORT_EXTRA"}.get(mutation, "LIVE_STATE_INVALID")
                        if label == "retry command failure":
                            code = "COMMAND_FAILED"
                        self.assertEqual(caught.exception.code, code)
                        self.assertEqual(caught.exception.returncode, 43 if label == "retry command failure" else None)
                        result = self.assert_failure_evidence(code)
                        failures = [check["assertion"] for check in result["checks"] if check["status"] == "FAIL"]
                        if terminal:
                            self.assertIn("live_coturn_state", failures)
                            self.assertIn(terminal, failures)
                        else:
                            self.assertEqual(len(failures), 1)
                            if label == "retry command failure":
                                self.assertEqual(failures, ["live_coturn_state"])
                        self.assertFalse(any(check["stage"] == "observe" and check["status"] == "PASS"
                                             for check in result["checks"]))
                        self.assertFalse(any(event[0] == "route" for event in self.executor.events))
                        self.assertNotIn("PRIVATE_HEALTH_SENTINEL", json.dumps(result))
                        self.assertNotIn("PRIVATE_IDENTITY_SENTINEL", json.dumps(result))
                        self.assertNotIn("PRIVATE_RETRY_COMMAND_SENTINEL", json.dumps(result))
                if label == "converges":
                    self.assertGreaterEqual(len(probes), 3)
                    self.assertGreaterEqual(len(sleeps), 2)
                elif label == "deadline":
                    self.assertEqual(now[0], 180)
                    self.assertGreater(len(probes), 1)
                elif label == "late healthy":
                    self.assertEqual(len(probes), 2)
                    self.assertEqual(len(sleeps), 1)
                    self.assertGreater(now[0], 180)
                elif label == "retry command failure":
                    self.assertEqual(len(probes), 2)
                    self.assertEqual(len(sleeps), 1)
                else:
                    self.assertEqual(len(probes), 1)
                    self.assertEqual(sleeps, [])

    def test_exact_compose_selection_live_validation_and_host_identity(self):
        result = self.run_admitted()
        evidence = json.loads((self.evidence / "evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence, result)
        observe_checks = [check for check in evidence["checks"]
                          if check["stage"] == "observe"]
        for assertion in ("delivered_tls_metadata", "served_tls_leaf"):
            with self.subTest(tls_assertion=assertion):
                matches = [check for check in observe_checks
                           if check["assertion"] == assertion]
                self.assertEqual(matches, [{"stage": "observe", "assertion": assertion,
                                            "status": "PASS", "code": "OK"}])
        configs = [event for event in self.executor.events if event[0] == "compose-config"]
        self.assertTrue(any(event[1] == ("docker-compose.yml", "docker-compose.production.yml")
                            and event[2] and event[4] for event in configs))
        selected = next(event for event in configs if event[1] ==
                        ("docker-compose.yml", "docker-compose.production.yml",
                         "docker-compose.selfhost.yml"))
        self.assertFalse(selected[2])
        self.assertTrue(selected[3] and selected[4])
        selected_at = self.executor.events.index(selected)
        first_up = next(i for i, event in enumerate(self.executor.events)
                        if event[0] == "wrapper" and event[1] == "up")
        self.assertLess(selected_at, first_up)
        identity_event = next(event for event in self.executor.events
                              if event[0] == "project-identity")
        first_project_scan = next(i for i, event in enumerate(self.executor.events)
                                  if event[0] == "project-state-scan")
        self.assertEqual(identity_event[1], PROJECT)
        self.assertEqual(identity_event[2],
                         ("docker", "compose", "--project-directory", str(self.workspace),
                          "--env-file", "/dev/null", "-f", "-", "config", "--format", "json"))
        self.assertEqual(identity_event[3], "services:\n  identity:\n    image: scratch\n")
        self.assertLess(self.executor.events.index(identity_event), first_project_scan)
        rendered_identity = next(event for event in self.executor.events
                                 if event[0] == "selected-model")
        self.assertEqual(rendered_identity, ("selected-model", PROJECT, PROJECT))
        live_inspect = next(result for result in self.executor.results
                            if result[0][:2] == ["docker", "inspect"] and result[2] == 0)
        live_rows = json.loads(live_inspect[3])
        self.assertTrue(all(row["Config"]["Labels"]["com.docker.compose.project"] == PROJECT
                            for row in live_rows))
        for call in self.executor.calls:
            if "docker" in call and "compose" in call and "exec" in call:
                self.assertEqual(call[call.index("-p") + 1], PROJECT)
        for route in ("control-local", "control-ready", "media-local", "media-ready",
                      "nginx-api", "nginx-owned", "nginx-media"):
            self.assertTrue(any(event[0] == "route" and event[1] == route
                                for event in self.executor.events), route)
        activation = [event[0] for event in self.executor.events
                      if event[0] in {"nginx-vhost-install", "nginx-enable",
                                      "nginx-config-test", "nginx-start", "nginx-active", "nginx-reload"}]
        self.assertEqual(activation, ["nginx-vhost-install", "nginx-enable",
                                      "nginx-config-test", "nginx-start", "nginx-active", "nginx-reload"])
        first_up = next(i for i, event in enumerate(self.executor.events)
                        if event[0] == "wrapper" and event[1] == "up")
        self.assertLess(next(i for i, event in enumerate(self.executor.events)
                             if event[0] == "nginx-reload"), first_up)
        first_https = next(i for i, event in enumerate(self.executor.events)
                           if event[0] == "route" and event[2].startswith("https://"))
        self.assertLess(max(i for i, event in enumerate(self.executor.events)
                            if event[0] in {"nginx-vhost-install", "nginx-enable",
                                            "nginx-config-test", "nginx-start", "nginx-active", "nginx-reload"}),
                        first_https)
        media_response = next(item[3] for item in self.executor.results
                             if "curl" in item[0] and "socket.io" in " ".join(item[0]))
        open_packet = media_response.splitlines()[1]
        self.assertTrue(open_packet.startswith("0"))
        engineio = json.loads(open_packet[1:])
        self.assertRegex(engineio["sid"], r"^fixture-owned-session-[1-9][0-9]*$")
        self.assertIn("websocket", engineio["upgrades"])
        self.assertEqual(engineio["pingInterval"], 25000)
        self.assertEqual(engineio["pingTimeout"], 20000)
        self.assertGreater(engineio["maxPayload"], 0)
        select_calls = [call for call in self.executor.calls
                        if "psql" in call and any("SELECT id FROM selfhost_acceptance_2505" in arg
                                                   for arg in call)]
        self.assertGreaterEqual(len(select_calls), 3)
        for call in select_calls:
            self.assertIn("-t", call)
            self.assertIn("-A", call)
        self.assertTrue(any("docker" in call and "info" in call for call in self.executor.calls))
        self.assertTrue(any("docker" in call and "context" in call and "inspect" in call
                            for call in self.executor.calls))
        self.assertTrue(any("rev-parse" in call and "HEAD" in call for call in self.executor.calls))
        log_sample = next(result for result in self.executor.results
                          if any("concord-selfhost" in arg for arg in result[0])
                          and "logs" in result[0]
                          and "not-a-service" not in result[0])
        self.assertIn("--tail=20", log_sample[0])
        self.assertEqual(log_sample[2], 0)
        self.assertTrue(log_sample[3].strip())
        source_fingerprint = next(event for event in self.executor.events
                                  if event[0] == "leaf-fingerprint" and event[1] == "source")
        served_fingerprint = next(event for event in self.executor.events
                                  if event[0] == "leaf-fingerprint" and event[1] == "served")
        self.assertEqual(source_fingerprint[2], served_fingerprint[2])
        self.assertEqual(source_fingerprint[4], None)
        self.assertIn("-in", source_fingerprint[3])
        self.assertEqual(source_fingerprint[3][source_fingerprint[3].index("-in") + 1],
                         "/etc/letsencrypt/live/ci-selfhost.example.test/fullchain.pem")
        self.assertEqual(served_fingerprint[4], "SYNTHETIC_SERVED_CERTIFICATE_2505\n")
        metadata = next(event for event in self.executor.events
                        if event[0] == "delivered-tls-metadata")
        self.assertEqual(metadata[1], None)
        self.assertEqual(metadata[2], ("stat", "-c", "%F|%u|%g|%a|%s",
                                       "/opt/concord/certs",
                                       "/opt/concord/certs/coturn",
                                       "/opt/concord/certs/coturn/cert.pem",
                                       "/opt/concord/certs/coturn/key.pem"))
        self.assertEqual(metadata[3],
                         "directory|0|0|711|4096\ndirectory|0|0|711|4096\n"
                         "regular file|0|0|444|1024\nregular file|65534|65533|400|2048\n")
        self.assertLess(self.executor.events.index(metadata),
                        next(index for index, event in enumerate(self.executor.events)
                             if event[0] == "route"))
        probe = next(event for event in self.executor.events if event[0] == "served-leaf-probe")
        probe_argv = probe[1]
        self.assertEqual(probe_argv[probe_argv.index("-connect") + 1], "127.0.0.1:5349")
        self.assertEqual(probe_argv[probe_argv.index("-servername") + 1],
                         "turn.ci-selfhost.example.test")
        self.assertEqual(probe_argv[probe_argv.index("-verify_hostname") + 1],
                         "turn.ci-selfhost.example.test")
        self.assertEqual(probe_argv[probe_argv.index("-CAfile") + 1],
                         "/etc/letsencrypt/live/ci-selfhost.example.test/fullchain.pem")
        self.assertTrue(any("s_client" in call for call in self.executor.calls),
                        "runner must probe the certificate actually served on the local endpoint")
        self.assertTrue(any("-fingerprint" in call and "x509" in call for call in self.executor.calls))

        for variant in ("missing-control-plane", "nonzero-exited-agent", "sha-mismatch",
                        "served-leaf-mismatch", "remote-daemon", "non-linux-engine",
                        "bad-engineio", "bad-nginx-health", "bad-control-ready",
                        "bad-media-ready", "wrong-rendered-project", "wrong-live-project",
                        "rendered-model-invalid", "rendered-service-invalid",
                        "tls-root-owner", "tls-root-mode", "tls-root-not-directory",
                        "tls-root-empty", "tls-coturn-owner",
                        "tls-cert-owner", "tls-cert-mode", "tls-key-owner", "tls-key-mode",
                        "tls-not-regular", "tls-empty", "tls-malformed"):
            with self.subTest(variant=variant):
                self.reset_install_state()
                self.executor = _OwnedExecutor(self.workspace)
                if variant == "missing-control-plane":
                    self.executor.live_variant = variant
                elif variant == "nonzero-exited-agent":
                    self.executor.ops_agent_exit_code = 1
                elif variant == "sha-mismatch":
                    self.executor.sha_mismatch = True
                elif variant == "served-leaf-mismatch":
                    self.executor.served_leaf_mismatch = True
                elif variant == "remote-daemon":
                    self.executor.daemon_endpoint = "tcp://192.0.2.55:2376"
                elif variant == "non-linux-engine":
                    self.executor.engine_os = "windows"
                elif variant == "bad-engineio":
                    self.executor.route_variant = "nginx-media"
                elif variant == "bad-nginx-health":
                    self.executor.route_variant = "nginx-owned"
                elif variant == "bad-control-ready":
                    self.executor.route_variant = "control-ready"
                elif variant == "bad-media-ready":
                    self.executor.route_variant = "media-ready"
                elif variant == "wrong-rendered-project":
                    self.executor.rendered_project = "foreign-rendered-project"
                elif variant == "wrong-live-project":
                    self.executor.live_project = "foreign-live-project"
                elif variant == "rendered-model-invalid":
                    self.executor.rendered_variant = "model-invalid"
                elif variant == "rendered-service-invalid":
                    self.executor.rendered_variant = "service-invalid"
                elif variant.startswith("tls-"):
                    self.executor.delivered_tls_metadata_variant = variant[4:]
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                expected = {
                    "missing-control-plane": "LIVE_PORT_MISSING",
                    "nonzero-exited-agent": "LIVE_STATE_INVALID",
                    "sha-mismatch": "HOST_FLOOR_INVALID",
                    "remote-daemon": "HOST_FLOOR_INVALID",
                    "non-linux-engine": "HOST_FLOOR_INVALID",
                    "served-leaf-mismatch": "TLS_LEAF_INVALID",
                    "bad-engineio": "ROUTE_INVALID",
                    "bad-nginx-health": "ROUTE_INVALID",
                    "bad-control-ready": "ROUTE_INVALID",
                    "bad-media-ready": "ROUTE_INVALID",
                    "wrong-rendered-project": "RENDERED_IDENTITY_INVALID",
                    "wrong-live-project": "LIVE_IDENTITY_INVALID",
                    "rendered-model-invalid": "RENDERED_MODEL_INVALID",
                    "rendered-service-invalid": "RENDERED_SERVICE_INVALID",
                    "tls-root-owner": "TLS_LEAF_INVALID",
                    "tls-root-mode": "TLS_LEAF_INVALID",
                    "tls-root-not-directory": "TLS_LEAF_INVALID",
                    "tls-root-empty": "TLS_LEAF_INVALID",
                    "tls-coturn-owner": "TLS_LEAF_INVALID",
                    "tls-cert-owner": "TLS_LEAF_INVALID",
                    "tls-cert-mode": "TLS_LEAF_INVALID",
                    "tls-key-owner": "TLS_LEAF_INVALID",
                    "tls-key-mode": "TLS_LEAF_INVALID",
                    "tls-not-regular": "TLS_LEAF_INVALID",
                    "tls-empty": "TLS_LEAF_INVALID",
                    "tls-malformed": "TLS_LEAF_INVALID",
                }[variant]
                self.assertEqual(caught.exception.code, expected)
                failure_record = self.assert_failure_evidence(caught.exception.code)
                if variant.startswith("tls-"):
                    self.assertTrue(any(event[0] == "delivered-tls-metadata"
                                        for event in self.executor.events),
                                    "metadata mutants must reach the independent delivered-file check")
                    self.assertTrue(any(check["stage"] == "observe" and
                                        check["assertion"] == "delivered_tls_metadata" and
                                        check["status"] == "FAIL" and
                                        check["code"] == "TLS_LEAF_INVALID"
                                        for check in failure_record["checks"]))
                    self.assertFalse(any(check["assertion"] in
                                         {"delivered_tls_metadata", "served_tls_leaf"} and
                                         check["status"] == "PASS"
                                         for check in failure_record["checks"]))
                elif variant == "served-leaf-mismatch":
                    self.assertTrue(any(check["stage"] == "observe" and
                                        check["assertion"] == "delivered_tls_metadata" and
                                        check["status"] == "PASS" and check["code"] == "OK"
                                        for check in failure_record["checks"]))
                    self.assertTrue(any(check["stage"] == "observe" and
                                        check["assertion"] == "served_tls_leaf" and
                                        check["status"] == "FAIL" and
                                        check["code"] == "TLS_LEAF_INVALID"
                                        for check in failure_record["checks"]))
                    self.assertFalse(any(check["assertion"] == "served_tls_leaf" and
                                         check["status"] == "PASS"
                                         for check in failure_record["checks"]))
                if variant in {"remote-daemon", "non-linux-engine"}:
                    self.assert_no_mutations()
                    self.assertFalse((self.workspace / ".env").exists())

    def test_guarded_missing_log_and_tls_do_not_start(self):
        result = self.run_admitted()
        self.assertEqual(result["public_checks"], "UNVERIFIED")
        self.assertEqual(self.executor.guard_count, {"log": 1, "tls": 1})
        self.assertEqual(self.executor.stack, "running")
        for guard, provision in (("guard-log", "provision-log"),
                                 ("guard-tls", "provision-tls")):
            refusal = next(event for event in self.executor.events if event[0] == guard)
            self.assertEqual(refusal[1], "1")
            expected_reason = ("security-event log boundary missing: /var/log/concord-security"
                               if guard == "guard-log" else "self-host TLS material refused")
            self.assertEqual(refusal[2], expected_reason)
            self.assertEqual(refusal[3], refusal[4], "expected refusal must not mutate project state")
            guard_at = next(i for i, event in enumerate(self.executor.events) if event[0] == guard)
            provision_at = next(i for i, event in enumerate(self.executor.events)
                                if event[0] == provision)
            self.assertLess(guard_at, provision_at)
        evidence = json.loads((self.evidence / "evidence.json").read_text(encoding="utf-8"))
        self.assertTrue(evidence["checks"])
        self.assertTrue(any(check["status"] == "PASS" for check in evidence["checks"]))

        for variant in ("log-zero", "log-wrong", "log-mutate",
                        "tls-zero", "tls-wrong", "tls-mutate"):
            with self.subTest(variant=variant):
                self.reset_install_state()
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.malformed_guard = variant
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                expected_code = "GUARD_LOG_INVALID" if variant.startswith("log-") else "GUARD_TLS_INVALID"
                self.assertEqual(caught.exception.code, expected_code)
                self.assert_failure_evidence(caught.exception.code)

    def test_child_failure_is_not_completion_and_redacts_output(self):
        self.executor.fail_startup = True
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "COMMAND_FAILED")
        self.assertEqual(caught.exception.returncode, 37)
        self.assertNotIn(self.executor.failure_sentinel, str(caught.exception))
        record = self.assert_failure_evidence("COMMAND_FAILED")
        self.assertTrue(any(check["stage"] == "observe" and
                            check["assertion"] == "selected_stack" and
                            check["status"] == "FAIL" and
                            check["code"] == "COMMAND_FAILED"
                            for check in record["checks"]))
        self.assertFalse(any(check["stage"] == "observe" and
                             check["assertion"] == "selected_stack" and
                             check["status"] == "PASS"
                             for check in record["checks"]))
        self.assertNotIn(self.executor.failure_sentinel,
                         (self.evidence / "evidence.json").read_text(encoding="utf-8"))

    def test_health_after_stop(self):
        self.run_admitted()
        wrapper_results = []
        for index, (argv, _input, returncode, stdout, stderr) in enumerate(self.executor.results):
            if "concord-selfhost" in " ".join(argv):
                token = next((item for item in argv
                              if item in {"up", "health", "status", "logs", "stop", "down"}), "")
                wrapper_results.append((index, token, returncode, stdout + stderr))
        stop_at = next(index for index, verb, _rc, _text in wrapper_results if verb == "stop")
        self.assertTrue(any(verb == "health" and index < stop_at
                            for index, verb, _rc, _text in wrapper_results))
        health_at, _verb, health_rc, health_text = next(item for item in wrapper_results
                                                        if item[1] == "health" and item[0] > stop_at)
        self.assertGreater(health_at, stop_at)
        self.assertNotEqual(health_rc, 0)
        self.assertIn("unhealthy", health_text)

        self.executor = _OwnedExecutor(self.workspace)
        self.reset_install_state()
        self.executor.zero_lifecycle = "health-after-stop"
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "LIFECYCLE_HEALTH_INVALID")
        self.assert_failure_evidence(caught.exception.code)

    def test_guard_refusals_require_completed_expected_diagnostics(self):
        paths = [
            ("installer-invalid", "installer: invalid domain", "GUARD_INSTALL_INVALID", "render", "port_posture"),
            ("installer-rerun", "selfhost-storage: existing installation refused", "GUARD_INSTALL_INVALID", "render", "port_posture"),
            ("guard-log", "security-event log boundary missing: /var/log/concord-security", "GUARD_LOG_INVALID", "render", "local_only"),
            ("guard-tls", "self-host TLS material refused", "GUARD_TLS_INVALID", "render", "coturn_mount"),
            ("wrapper-logs", "selfhost-storage: unknown log service", "LIFECYCLE_LOGS_INVALID", "lifecycle", "evidence_safety"),
            ("wrapper-unknown", "unknown verb: unknown", "LIFECYCLE_UNKNOWN_INVALID", "lifecycle", "evidence_safety"),
        ]
        cases = [(event, acceptance.CommandResult(returncode, "", diagnostic + "\nPRIVATE_REFUSAL_SENTINEL"), code, stage, assertion)
                 for event, diagnostic, code, stage, assertion in paths
                 for returncode in (124, -15, -9)]
        cases += [("installer-invalid", acceptance.CommandResult(1, "", reason), "GUARD_INSTALL_INVALID", "render", "port_posture")
                  for reason in ("", "installer: unrelated invalid input", "PRIVATE_REFUSAL_SENTINEL")]
        for event, child_result, code, stage, assertion in cases:
            with self.subTest(event=event, diagnostic=child_result.stderr):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.refusal_result_override = (event, child_result)
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(caught.exception.returncode, child_result.returncode)
                record = self.assert_failure_evidence(code)
                self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                                 [{"stage": stage, "assertion": assertion, "status": "FAIL", "code": code}])
                self.assertFalse(any(check["assertion"] == "plain_down_preserves_volumes" and check["status"] == "PASS"
                                     for check in record["checks"]))
                self.assertNotIn("PRIVATE_REFUSAL_SENTINEL", json.dumps(record))
                self.assertTrue(any(item[0] == event for item in self.executor.events))
                if stage == "render":
                    self.assertFalse(any(item == ("wrapper", "up") for item in self.executor.events))
                    self.assertFalse(any(item[0] == "route" for item in self.executor.events))

    def test_timed_out_stopped_health_is_not_completed_refusal(self):
        for returncode in (124, -15, -9):
            with self.subTest(returncode=returncode):
                self.executor = _OwnedExecutor(self.workspace)
                self.reset_install_state()
                self.executor.stopped_health_timeout = returncode
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "LIFECYCLE_HEALTH_INVALID")
                self.assertEqual(caught.exception.returncode, returncode)
                record = self.assert_failure_evidence("LIFECYCLE_HEALTH_INVALID")
                self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                                 [{"stage": "lifecycle", "assertion": "stopped_health",
                                   "status": "FAIL", "code": "LIFECYCLE_HEALTH_INVALID"}])
                self.assertFalse(any(check["assertion"] in {"stopped_health", "plain_down_preserves_volumes"} and
                                     check["status"] == "PASS" for check in record["checks"]))
                self.assertNotIn(self.executor.failure_sentinel, json.dumps(record))
                self.assertTrue(any(event == ("wrapper", "stop") for event in self.executor.events))
                self.assertFalse(any(event == ("wrapper", "down") for event in self.executor.events))
                self.assertEqual(sum(event == ("wrapper", "up") for event in self.executor.events), 1)
                health_results = [item for item in self.executor.results
                                 if "concord-selfhost" in " ".join(item[0]) and "health" in item[0]]
                self.assertEqual([item[2] for item in health_results], [0, returncode])

    def test_unknown_verb_and_invalid_logs_service(self):
        self.run_admitted()
        sample = next(call for call in self.executor.calls
                      if "concord-selfhost" in " ".join(call) and "logs" in call and "postgres" in call)
        self.assertEqual(sample[-4:], ["logs", "--no-follow", "--tail=20", "postgres"])
        self.assertTrue(any(event[0] == "wrapper-unknown" and event[1] == "1"
                            and "unknown verb" in event[2] for event in self.executor.events))
        self.assertTrue(any(event[0] == "wrapper-logs" and event[1] == "1"
                            and event[2] == "selfhost-storage: unknown log service"
                            for event in self.executor.events))
        for refusal in ("unknown", "logs"):
            with self.subTest(refusal=refusal):
                self.reset_install_state()
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.zero_lifecycle = refusal
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                expected_code = ("LIFECYCLE_UNKNOWN_INVALID" if refusal == "unknown"
                                 else "LIFECYCLE_LOGS_INVALID")
                self.assertEqual(caught.exception.code, expected_code)
                self.assert_failure_evidence(caught.exception.code)

    def test_bounded_log_sample_requires_nonempty_output(self):
        self.executor.log_sample_timeout_empty = True
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "LIFECYCLE_LOGS_INVALID")
        self.assert_failure_evidence("LIFECYCLE_LOGS_INVALID")
        self.assertTrue(any(event == ("wrapper-log-sample", "124", "")
                            for event in self.executor.events))
        log_call = next(call for call in self.executor.calls
                        if any("concord-selfhost" in arg for arg in call) and "logs" in call
                        and "not-a-service" not in call)
        self.assertIn("--tail=20", log_call)
        self.assertIn("--no-follow", log_call)

    def test_log_sample_requires_completed_stdout_and_specific_service_refusal(self):
        for child in (acceptance.CommandResult(124, "owned partial", ""),
                      acceptance.CommandResult(-15, "owned partial", ""),
                      acceptance.CommandResult(1, "owned partial", ""),
                      acceptance.CommandResult(0, "", "PRIVATE_STDERR_ONLY")):
            with self.subTest(returncode=child.returncode):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.log_sample_result = child
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "LIFECYCLE_LOGS_INVALID")
                self.assertEqual(caught.exception.returncode, child.returncode)
                record = self.assert_failure_evidence("LIFECYCLE_LOGS_INVALID")
                self.assertNotIn("PRIVATE_STDERR_ONLY", json.dumps(record))
                self.assertFalse(any(check["assertion"] == "plain_down_preserves_volumes" and check["status"] == "PASS"
                                     for check in record["checks"]))
        self.executor = _OwnedExecutor(self.workspace)
        self.executor.invalid_logs_diagnostic = "selfhost-storage: Compose command failed"
        self.reset_install_state()
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_admitted()
        self.assertEqual(caught.exception.code, "LIFECYCLE_LOGS_INVALID")

    def test_refusal_snapshots_ignore_age_order_but_detect_inventory_changes(self):
        self.executor.inventory_variant = "benign"
        result = self.run_admitted()
        self.assertEqual(result["public_checks"], "UNVERIFIED")
        self.assertTrue(any(check["assertion"] == "plain_down_preserves_volumes" and
                            check["status"] == "PASS" for check in result["checks"]))
        inventory_calls = [call for call in self.executor.calls if call[:2] == ["docker", "ps"]]
        self.assertTrue(inventory_calls)
        self.assertTrue(all("--no-trunc" in call for call in inventory_calls))
        for variant in ("id-change", "state-change", "health-change", "volume-add", "volume-delete",
                        "duplicate-id", "invalid-id", "invalid-state", "invalid-json"):
            with self.subTest(variant=variant):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.inventory_variant = variant
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                expected_code = ("LIVE_IDENTITY_INVALID" if variant in
                                 {"duplicate-id", "invalid-id", "invalid-state", "invalid-json"} else "LIFECYCLE_LOGS_INVALID")
                self.assertEqual(caught.exception.code, expected_code)
                record = self.assert_failure_evidence(expected_code)
                self.assertFalse(any(check["assertion"] == "plain_down_preserves_volumes" and
                                     check["status"] == "PASS" for check in record["checks"]))
                self.assertNotIn("PRIVATE INVALID ID", json.dumps(record))
                self.assertNotIn("PRIVATE_INVALID_STATE", json.dumps(record))

    def test_row_survives_each_restart(self):
        down_pass_observations = []
        original_record = acceptance.AcceptanceRunner._record

        def record(runner, stage, assertion, status, *args, **kwargs):
            if assertion == "plain_down_preserves_volumes" and status == "PASS":
                down_pass_observations.append(tuple(self.executor.events))
            return original_record(runner, stage, assertion, status, *args, **kwargs)

        with mock.patch.object(acceptance.AcceptanceRunner, "_record", new=record):
            result = self.run_admitted()
        self.assertEqual(sum(check["assertion"] == "plain_down_preserves_volumes" and
                             check["status"] == "PASS" for check in result["checks"]), 1)
        self.assertEqual(len(down_pass_observations), 1)
        self.assertEqual(sum(check["assertion"] == "stopped_health" and check["status"] == "PASS"
                             for check in result["checks"]), 1)
        observed_events = down_pass_observations[0]
        observed_down = next(i for i, event in enumerate(observed_events)
                             if event == ("wrapper", "down"))
        observed_restart = next(i for i, event in enumerate(observed_events)
                                if i > observed_down and event == ("wrapper", "up"))
        self.assertTrue(any(event == ("db-read", "owned-row")
                            for event in observed_events[observed_restart + 1:]))
        insert_at = next(i for i, event in enumerate(self.executor.events) if event[0] == "db" and event[1] == "insert")
        initial_read = next(i for i, event in enumerate(self.executor.events)
                            if event[0] == "db-read")
        first_stop = next(i for i, event in enumerate(self.executor.events)
                          if event[0] == "wrapper" and event[1] == "stop")
        self.assertLess(insert_at, initial_read)
        self.assertLess(initial_read, first_stop)
        for lifecycle_verb in ("stop", "down"):
            lifecycle_index = next(i for i, event in enumerate(self.executor.events)
                                   if event[0] == "wrapper" and event[1] == lifecycle_verb)
            subsequent = self.executor.events[lifecycle_index + 1:]
            restart_index = next(i for i, event in enumerate(subsequent)
                                 if event[0] == "wrapper" and event[1] == "up")
            readback = next(event for event in subsequent[restart_index + 1:]
                            if event[0] == "db-read")
            self.assertEqual(readback[1], "owned-row")
        for lifecycle_verb in ("stop", "down"):
            with self.subTest(lost_readback=lifecycle_verb):
                self.reset_install_state()
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.lost_readback = lifecycle_verb
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "DATA_SURVIVAL_INVALID")
                failure_record = self.assert_failure_evidence("DATA_SURVIVAL_INVALID")
                self.assertTrue(any(check["status"] == "FAIL" and
                                    check["assertion"] == "data_survives_restart"
                                    for check in failure_record["checks"]))
                self.assertFalse(any(check["status"] == "PASS" and
                                     check["assertion"] == "plain_down_preserves_volumes"
                                     for check in failure_record["checks"]))
                readbacks = [event[1] for event in self.executor.events if event[0] == "db-read"]
                wrappers = [event[1] for event in self.executor.events if event[0] == "wrapper"]
                self.assertEqual(readbacks[0], "owned-row", "initial baseline must succeed")
                if lifecycle_verb == "stop":
                    self.assertEqual(readbacks, ["owned-row", "missing"])
                    self.assertNotIn("down", wrappers)
                else:
                    self.assertEqual(readbacks, ["owned-row", "owned-row", "missing"])
                    self.assertEqual(wrappers.count("up"), 3)
                    self.assertIn("down", wrappers)

    def test_shutdown_budget_admits_slow_stop_and_down_without_expanding_other_calls(self):
        # A valid graceful shutdown can exceed the former 30-second child cap.
        # The fake models that budget boundary without sleeping or invoking Docker.
        self.executor.required_shutdown_seconds = 60
        clock = mock.Mock()
        clock.monotonic.return_value = 0.0
        with mock.patch.object(acceptance, "time", clock):
            result = self.run_admitted()
        shutdowns = [(verb, timeout) for verb, timeout in self.executor.wrapper_timeouts if verb in {"stop", "down"}]
        self.assertEqual(shutdowns, [("stop", 360), ("down", 360)])
        for verb, timeout in self.executor.wrapper_timeouts:
            if verb in {"health", "status", "unknown"}:
                self.assertEqual(timeout, 30)
            elif verb == "logs":
                self.assertIn(timeout, (8, 30))
        up_budgets = [timeout for verb, timeout in self.executor.wrapper_timeouts if verb == "up"]
        self.assertEqual(up_budgets, [30, 30, 2580, 2580, 2580])
        self.assertEqual([timeout for verb, timeout in self.executor.wrapper_timeouts if verb == "logs"], [8, 30])
        self.assertEqual(sum(check["assertion"] == "plain_down_preserves_volumes" and check["status"] == "PASS"
                             for check in result["checks"]), 1)

    def test_shutdown_failure_keeps_original_code_and_never_claims_retention(self):
        for verb in ("stop", "down"):
            for code in (1, 124):
                with self.subTest(verb=verb, returncode=code):
                    self.executor = _OwnedExecutor(self.workspace)
                    self.executor.shutdown_failure = (verb, code)
                    self.reset_install_state()
                    with self.assertRaises(acceptance.AcceptanceError) as caught:
                        self.run_admitted()
                    self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                    self.assertEqual(caught.exception.returncode, code)
                    record = self.assert_failure_evidence("COMMAND_FAILED")
                    expected = "stopped_health" if verb == "stop" else "plain_down_preserves_volumes"
                    cause = "timeout" if code == 124 else "other"
                    self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                                     [{"stage": "lifecycle", "assertion": f"wrapper_{verb}_{cause}",
                                       "status": "FAIL", "code": "COMMAND_FAILED"},
                                      {"stage": "lifecycle", "assertion": expected,
                                       "status": "FAIL", "code": "COMMAND_FAILED"}])
                    self.assertFalse(any(check["assertion"] == "plain_down_preserves_volumes" and
                                         check["status"] == "PASS" for check in record["checks"]))
                    self.assertNotIn(self.executor.failure_sentinel, json.dumps(record))

    def test_lifecycle_command_failure_never_claims_plain_down_survival(self):
        for verb, ordinal, expected in (("up", 2, "data_survives_restart"),
                                         ("down", 1, "plain_down_preserves_volumes"),
                                         ("up", 3, "data_survives_restart")):
            with self.subTest(verb=verb, ordinal=ordinal):
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.lifecycle_command_failure = (verb, ordinal)
                self.reset_install_state()
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_admitted()
                self.assertEqual(caught.exception.code, "COMMAND_FAILED")
                self.assertEqual(caught.exception.returncode, 43)
                record = self.assert_failure_evidence("COMMAND_FAILED")
                self.assertTrue(any(check["status"] == "FAIL" and check["assertion"] == expected
                                    for check in record["checks"]))
                self.assertFalse(any(check["status"] == "PASS" and
                                     check["assertion"] == "plain_down_preserves_volumes"
                                     for check in record["checks"]))
                self.assertNotIn(self.executor.failure_sentinel, json.dumps(record))

    def test_no_volume_delete(self):
        result = self.run_admitted()
        commands = [call for call in self.executor.calls]
        for call in commands:
            if "down" in call:
                self.assertNotIn("--volumes", call)
                self.assertNotIn("-v", call)
        self.assertEqual(result["public_checks"], "UNVERIFIED")

    def test_artifact_only_regular_allowlisted_file(self):
        self.run_admitted()
        artifact = self.evidence / "evidence.json"
        self.assertTrue(artifact.is_file())
        record = json.loads(artifact.read_text(encoding="utf-8"))
        self.assertTrue(record["checks"])
        self.assertTrue(all(check["status"] == "PASS" for check in record["checks"]))
        extra = self.evidence / ".hidden"
        extra.write_text("owned unexpected file", encoding="utf-8")
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            acceptance.write_evidence(self.evidence, record)
        self.assertEqual(caught.exception.code, "EVIDENCE_PATH_INVALID")
        extra.unlink()
        self.assertFalse(artifact.is_symlink())
        self.assertEqual({entry.name for entry in self.evidence.iterdir()}, {"evidence.json"})
        linked = self.root / "linked-evidence"
        linked.symlink_to(self.evidence, target_is_directory=True)
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            acceptance.write_evidence(linked, record)
        self.assertEqual(caught.exception.code, "EVIDENCE_PATH_INVALID")



class InstallerFailureEvidenceTests(unittest.TestCase):
    """Owned failed-installer results reach the real installer/evidence seam.

    No child script or host collector executes here. These fixtures establish
    the diagnostic contract, not the cause of a hosted acceptance failure.
    """

    HOSTED = AcceptanceRunnerTests.HOSTED
    runner = AcceptanceRunnerTests.runner
    run_admitted = AcceptanceRunnerTests.run_admitted
    reset_install_state = AcceptanceRunnerTests.reset_install_state
    assert_failure_evidence = AcceptanceRunnerTests.assert_failure_evidence

    def setUp(self):
        # Every case stops at the installer, before any managed provisioner.
        AcceptanceRunnerTests.setUp(self, public_only=True)

    PRIVATE = "PRIVATE_INSTALLER_FAILURE_CANARY"
    GUARDS = (
        ("installer: UDP socket inventory unavailable or unparseable", "installer_udp_inventory"),
        ("installer: required UDP ports already in use", "installer_udp_busy"),
        ("selfhost-storage: existing installation refused", "installer_existing_installation"),
        ("selfhost-storage: installation discovery unavailable", "installer_discovery_unavailable"),
    )

    def assert_failed_installer(self, stdout, stderr, expected, *, returncode=37):
        self.reset_install_state()
        self.executor = _OwnedExecutor(self.workspace)
        self.executor.valid_installer_result = acceptance.CommandResult(returncode, stdout, stderr)
        output, error = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", output), mock.patch("sys.stderr", error):
            with self.assertRaises(acceptance.AcceptanceError) as caught:
                self.run_admitted()
        self.assertEqual(caught.exception.code, "COMMAND_FAILED")
        self.assertEqual(caught.exception.returncode, returncode)
        record = self.assert_failure_evidence("COMMAND_FAILED")
        self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                         [{"stage": "render", "assertion": expected,
                           "status": "FAIL", "code": "COMMAND_FAILED"}])
        self.assertIn({"stage": "render", "assertion": "evidence_safety",
                       "status": "PASS", "code": "OK"}, record["checks"])
        public = output.getvalue() + error.getvalue() + str(caught.exception)
        serialized = json.dumps(record)
        for private in (self.PRIVATE, str(self.workspace), str(self.evidence)):
            self.assertNotIn(private, public)
            self.assertNotIn(private, serialized)
        for diagnostic, _assertion in self.GUARDS:
            self.assertNotIn(diagnostic, public)
            self.assertNotIn(diagnostic, serialized)
        for raw in (stdout, stderr):
            if raw.strip():
                self.assertNotIn(raw, public)
                self.assertNotIn(raw, serialized)
        self.assertFalse((self.workspace / ".env").exists())
        self.assertFalse((self.workspace / ".env").is_symlink())
        self.assertEqual(self.executor.events.count(("installer-invalid", "False")), 1)
        self.assertEqual(self.executor.events.count(("installer-failure", returncode)), 1)
        self.assertFalse(any(event[0] in {"installer-valid", "installer-rerun", "route",
                                         "provision-log", "provision-tls", "wrapper"}
                             for event in self.executor.events))
        self.assertEqual(self.executor.guard_count, {"log": 0, "tls": 0})
        installer_calls = [entry for entry in self.executor.results
                           if "install-selfhost.sh" in " ".join(entry[0])]
        self.assertEqual(len(installer_calls), 2)
        self.assertEqual(Path(installer_calls[1][0][-1]).name, "literal-private.answers")
        self.assertEqual(installer_calls[1][2:], (returncode, stdout, stderr))

    def test_fixed_guards_classify_actual_failed_installer_and_preserve_child_status(self):
        for diagnostic, expected in self.GUARDS:
            for returncode in (1, 2, 37, 124, -9):
                with self.subTest(assertion=expected, returncode=returncode):
                    self.assert_failed_installer(self.PRIVATE, diagnostic, expected,
                                                 returncode=returncode)

    def test_legacy_unclassified_timeout_keeps_generic_evidence(self):
        self.assert_failed_installer(self.PRIVATE, self.PRIVATE, "port_posture", returncode=124)

    def test_whole_stderr_lines_allow_one_unique_category_without_exporting_surroundings(self):
        for diagnostic, expected in self.GUARDS:
            for stderr in (diagnostic + "\n", self.PRIVATE + "\n" + diagnostic + "\n" + self.PRIVATE,
                           diagnostic + "\n" + diagnostic + "\n"):
                with self.subTest(assertion=expected, lines=len(stderr.split("\n"))):
                    self.assert_failed_installer(self.PRIVATE, stderr, expected)

    def test_actual_colored_preflight_output_keeps_plain_udp_guard_classification(self):
        stdout = ("\x1b[0;34mRunning preflight (no files written yet)...\x1b[0m\n"
                  "\x1b[0;32m✓ OS ubuntu 24.04\x1b[0m\n"
                  "\x1b[0;32m✓ docker 29.8.2 + compose 2.33.1 + python3\x1b[0m\n"
                  "\x1b[0;32m✓ resources ok\x1b[0m\n"
                  "\x1b[0;32m✓ logrotate\x1b[0m\n")
        aborted = "\x1b[0;31mPreflight failed — aborting before any change.\x1b[0m\n"
        for diagnostic, expected in self.GUARDS[:2]:
            with self.subTest(assertion=expected):
                self.assert_failed_installer(stdout, diagnostic + "\n" + aborted, expected,
                                             returncode=2)

    def test_only_producer_sgr_sequences_are_allowed_in_ancillary_output(self):
        diagnostic, expected = self.GUARDS[0]
        for sgr in ("\x1b[0;31m", "\x1b[0;32m", "\x1b[1;33m", "\x1b[0;34m", "\x1b[0m"):
            ancillary = sgr + self.PRIVATE + "\x1b[0m\n"
            for channel in ("stdout", "stderr"):
                with self.subTest(sequence=repr(sgr), ancillary_channel=channel):
                    self.assert_failed_installer(ancillary if channel == "stdout" else self.PRIVATE,
                                                 diagnostic if channel == "stdout" else ancillary + diagnostic,
                                                 expected)
            with self.subTest(sequence=repr(sgr), colored_guard=True):
                self.assert_failed_installer(self.PRIVATE, sgr + diagnostic + "\x1b[0m", "port_posture")

    def test_unknown_malformed_and_substring_decoys_retain_port_posture(self):
        diagnostic = self.GUARDS[0][0]
        cases = [
            ("empty", "", ""),
            ("unknown private output", self.PRIVATE, self.PRIVATE),
            ("stdout only", diagnostic, self.PRIVATE),
            ("different fixed refusal", self.PRIVATE, "installer: environment publication refused"),
            ("private prefix", self.PRIVATE, self.PRIVATE + ": " + diagnostic),
            ("private suffix", self.PRIVATE, diagnostic + ": " + self.PRIVATE),
            ("leading space", self.PRIVATE, " " + diagnostic),
            ("trailing space", self.PRIVATE, diagnostic + " "),
            ("changed case", self.PRIVATE, diagnostic.upper()),
            ("quoted message", self.PRIVATE, '"' + diagnostic + '"'),
            ("private path", self.PRIVATE, "/" + self.PRIVATE + "/" + diagnostic),
            ("TCP ANSI text", self.PRIVATE, "\x1b[0;31m✗ preflight: ports already in use: 3000\x1b[0m"),
            ("resource text", self.PRIVATE, "⚠ <2 vCPU (1)"),
            ("logrotate path text", self.PRIVATE, "✗ logrotate not found at /" + self.PRIVATE),
            ("CRLF", self.PRIVATE, diagnostic + "\r\n"),
            ("embedded carriage return", self.PRIVATE, self.PRIVATE + "\r" + diagnostic),
            ("NUL before known line", self.PRIVATE, "\x00\n" + diagnostic),
            ("escape before known line", self.PRIVATE, "\x1b\n" + diagnostic),
            ("vertical-tab separator", self.PRIVATE, self.PRIVATE + "\v" + diagnostic),
            ("form-feed separator", self.PRIVATE, self.PRIVATE + "\f" + diagnostic),
            ("control in stdout", self.PRIVATE + "\x00", diagnostic),
            ("unsupported SGR in stdout", "\x1b[31m" + self.PRIVATE + "\x1b[0m", diagnostic),
            ("unsupported SGR in stderr", self.PRIVATE, "\x1b[31m" + self.PRIVATE + "\x1b[0m\n" + diagnostic),
            ("non-SGR escape", "\x1b[2J" + self.PRIVATE, diagnostic),
            ("surrogate in stdout", self.PRIVATE + "\ud800", diagnostic),
            ("surrogate in stderr", self.PRIVATE, diagnostic + "\n\ud800"),
        ]
        for label, stdout, stderr in cases:
            with self.subTest(scenario=label):
                self.assert_failed_installer(stdout, stderr, "port_posture")

    def test_conflicting_categories_retain_port_posture(self):
        for position, (first, _assertion) in enumerate(self.GUARDS):
            for second, _other in self.GUARDS[position + 1:]:
                with self.subTest(first=position, second=second):
                    self.assert_failed_installer(self.PRIVATE, first + "\n" + second,
                                                 "port_posture")

    def test_other_category_as_substring_does_not_conflict_with_one_exact_line(self):
        for position, (diagnostic, expected) in enumerate(self.GUARDS):
            decoy = self.GUARDS[(position + 1) % len(self.GUARDS)][0]
            stderr = diagnostic + "\n" + self.PRIVATE + ": " + decoy
            with self.subTest(assertion=expected):
                self.assert_failed_installer(self.PRIVATE, stderr, expected)

    def test_combined_utf8_byte_bound_is_inclusive_and_refuses_oversize_output(self):
        diagnostic, expected = self.GUARDS[0]
        for padding in ("X", "é"):
            for size in (8191, 8192, 8193):
                with self.subTest(padding=padding, bytes=size):
                    prefix = self.PRIVATE + "\n"
                    remaining = size - len((prefix + diagnostic).encode("utf-8"))
                    width = len(padding.encode("utf-8"))
                    stdout = prefix + padding * (remaining // width) + "X" * (remaining % width)
                    self.assertEqual(len((stdout + diagnostic).encode("utf-8")), size)
                    self.assert_failed_installer(stdout, diagnostic,
                                                 expected if size <= 8192 else "port_posture")



class MediaLaunchFailureEvidenceTests(unittest.TestCase):
    """Owned daemon fixtures exercise failed up and its serialized evidence.

    These observations distinguish finite launch boundaries; they do not establish
    the cause of a real CI failure or execute Docker/container operations.
    """

    HOSTED = AcceptanceRunnerTests.HOSTED
    setUp = AcceptanceRunnerTests.setUp
    runner = AcceptanceRunnerTests.runner
    run_admitted = AcceptanceRunnerTests.run_admitted
    reset_install_state = AcceptanceRunnerTests.reset_install_state
    assert_failure_evidence = AcceptanceRunnerTests.assert_failure_evidence

    PRIVATE = "PRIVATE_DAEMON_START_CANARY"
    TASK_PREFIX = ("failed to create task for container: failed to create shim task: "
                   "OCI runtime create failed: runc create failed: unable to start "
                   "container process: error during container init: ")
    BIND_ERROR = ("failed to set up container networking: driver failed programming "
                  "external connectivity on endpoint concordvoice-media-plane (" + "a" * 64 +
                  "): Bind for 127.0.0.1:3000 failed: port is already allocated")

    @staticmethod
    def projection(**changes):
        state = {"Status": "created", "Running": False, "Restarting": False,
                 "OOMKilled": False, "ExitCode": 0, "Health": None, "Error": ""}
        state.update(changes)
        return {"project": PROJECT, "service": "media-plane", "state": state}

    def assert_failed_up(self, projection, expected, *, logs="", expect_logs=True,
                         returncode=37):
        self.executor = _OwnedExecutor(self.workspace)
        self.executor.fail_startup = True
        self.executor.startup_returncode = returncode
        self.executor.startup_stdout = "voice-enforcement-rollout: waiting for media-plane liveness"
        self.executor.startup_inspect_result = acceptance.CommandResult(
            0, json.dumps(projection), "")
        self.executor.startup_logs_result = acceptance.CommandResult(0, logs, "")
        self.reset_install_state()
        output, error = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", output), mock.patch("sys.stderr", error):
            with self.assertRaises(acceptance.AcceptanceError) as caught:
                self.run_admitted()
        self.assertEqual(caught.exception.code, "COMMAND_FAILED")
        self.assertEqual(caught.exception.returncode, returncode)
        record = self.assert_failure_evidence("COMMAND_FAILED")
        self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                         [{"stage": "observe", "assertion": expected,
                           "status": "FAIL", "code": "COMMAND_FAILED"}])
        serialized = json.dumps(record)
        public_output = output.getvalue() + error.getvalue()
        for private in (self.PRIVATE, self.executor.failure_sentinel, "foreign-owned-project",
                        "foreign-owned-service"):
            self.assertNotIn(private, serialized)
            self.assertNotIn(private, public_output)
        daemon_error = projection.get("state", {}).get("Error")
        if isinstance(daemon_error, str) and daemon_error.strip():
            self.assertFalse(daemon_error in serialized, "raw daemon error entered evidence")
            self.assertFalse(daemon_error in public_output, "raw daemon error entered caller output")
        self.assertFalse(any(check["status"] == "PASS" and check["stage"] == "observe"
                             for check in record["checks"]))
        self.assertFalse(any(event[0] == "route" for event in self.executor.events))
        self.assertEqual(self.executor.guard_count, {"log": 1, "tls": 1})
        self.assertEqual(self.executor.events.count(("startup-diagnostic", "inspect")), 1)
        self.assertEqual(self.executor.events.count(("startup-diagnostic", "logs")),
                         int(expect_logs))
        self.assertEqual(self.executor.events.count(("startup-failure", str(returncode))), 1)
        self.assertFalse(any(event[0] == "wrapper" and event[1] in {"stop", "down"}
                             for event in self.executor.events))

    def test_created_launch_errors_have_finite_daemon_categories(self):
        cases = [
            ("published port", self.BIND_ERROR, "startup_mp_daemon_bind"),
            ("permission", self.TASK_PREFIX + self.PRIVATE + ": permission denied: unknown",
             "startup_mp_daemon_permission"),
            ("missing executable", self.TASK_PREFIX +
             'exec: "node": executable file not found in $PATH: unknown', "startup_mp_daemon_oci"),
        ]
        cases += [(reason, self.TASK_PREFIX + self.PRIVATE + ": " + reason + ": unknown",
                   "startup_mp_daemon_resource")
                  for reason in ("resource temporarily unavailable", "cannot allocate memory",
                                 "no space left on device", "too many open files")]
        for label, daemon_error, expected in cases:
            with self.subTest(scenario=label):
                self.assert_failed_up(self.projection(Error=daemon_error), expected)

    def test_modern_daemon_bind_forms_validate_owned_port_tuples(self):
        # These complete owned fixtures use Moby 28.3.3's cfgPortBinding.String
        # spelling at the failed-up boundary, not a replay of a real CI error.
        prefix = ("failed to set up container networking: driver failed programming "
                  "external connectivity on endpoint concordvoice-media-plane (" + "b" * 64 + "): ")
        positives = {
            "IPv4 udp": "failed to bind host port for 0.0.0.0:40001:172.18.0.5:40001/udp",
            "chosen port in range": "failed to bind host port 40003 for 0.0.0.0:40001-40005:172.18.0.5:40001/udp",
            "IPv6 tcp": "failed to bind host port for [::]:40001:[2001:db8::5]:40001/tcp",
            "chosen IPv6 port": "failed to bind host port 40001 for [::1]:40001:[fd00::5]:40001/tcp",
        }
        for label, binding in positives.items():
            with self.subTest(valid_binding=label):
                self.assert_failed_up(self.projection(Error=prefix + binding + ": address already in use"),
                                      "startup_mp_daemon_bind")

        invalid = {
            "nonnumeric host": "failed to bind host port for example.invalid:40001:172.18.0.5:40001/udp",
            "invalid host IPv4": "failed to bind host port for 999.0.0.1:40001:172.18.0.5:40001/udp",
            "invalid container IPv4": "failed to bind host port for 0.0.0.0:40001:172.18.0.999:40001/udp",
            "invalid host IPv6": "failed to bind host port for [gg::1]:40001:[fd00::5]:40001/tcp",
            "invalid container IPv6": "failed to bind host port for [::]:40001:[2001:db8::gg]:40001/tcp",
            "unbracketed IPv6": "failed to bind host port for :::40001:fd00::5:40001/tcp",
            "nonnumeric host port": "failed to bind host port for 0.0.0.0:not-a-port:172.18.0.5:40001/udp",
            "zero host port": "failed to bind host port for 0.0.0.0:0:172.18.0.5:40001/udp",
            "overflow host port": "failed to bind host port for 0.0.0.0:65536:172.18.0.5:40001/udp",
            "zero container port": "failed to bind host port for 0.0.0.0:40001:172.18.0.5:0/udp",
            "overflow container port": "failed to bind host port for 0.0.0.0:40001:172.18.0.5:65536/udp",
            "nonnumeric chosen port": "failed to bind host port false for 0.0.0.0:40001:172.18.0.5:40001/udp",
            "chosen port outside range": "failed to bind host port 40006 for 0.0.0.0:40001-40005:172.18.0.5:40001/udp",
            "chosen port differs from singleton": "failed to bind host port 40002 for 0.0.0.0:40001:172.18.0.5:40001/udp",
            "reversed host range": "failed to bind host port 40003 for 0.0.0.0:40005-40001:172.18.0.5:40001/udp",
            "overflow range endpoint": "failed to bind host port 40003 for 0.0.0.0:40001-65536:172.18.0.5:40001/udp",
            "invalid protocol": "failed to bind host port for 0.0.0.0:40001:172.18.0.5:40001/icmp",
            "missing protocol": "failed to bind host port for 0.0.0.0:40001:172.18.0.5:40001",
            "missing container port": "failed to bind host port for 0.0.0.0:40001:172.18.0.5/udp",
        }
        for label, binding in invalid.items():
            with self.subTest(invalid_binding=label):
                self.assert_failed_up(self.projection(Error=prefix + binding + ": address already in use"),
                                      "startup_mp_created")
        known = prefix + positives["IPv4 udp"] + ": address already in use"
        for label, daemon_error in (("private prefix", self.PRIVATE + ": " + known),
                                    ("multiline", known + "\n" + self.PRIVATE),
                                    ("unrelated suffix", known + ": " + self.PRIVATE)):
            with self.subTest(decoy=label):
                self.assert_failed_up(self.projection(Error=daemon_error), "startup_mp_created")

    def test_empty_unknown_decoy_and_ambiguous_errors_preserve_created_state(self):
        missing = self.projection()
        del missing["state"]["Error"]
        cases = [("missing", missing), ("empty", self.projection()),
                 ("whitespace", self.projection(Error=" "))]
        decoys = {
            "unknown": self.PRIVATE + ": unknown launch failure",
            "keyword path": "/" + self.PRIVATE + "/permission denied/port is already allocated",
            "application record": json.dumps({"message": "Fatal error during startup",
                                                "error": {"code": "EACCES"}, "private": self.PRIVATE}),
            "prefixed daemon": self.PRIVATE + ": " + self.BIND_ERROR,
            "suffixed daemon": self.BIND_ERROR + ": " + self.PRIVATE,
            "multiline daemon": self.BIND_ERROR + "\n" + self.TASK_PREFIX +
                                self.PRIVATE + ": permission denied: unknown",
            "case changed": self.BIND_ERROR.upper(),
            "conflicting families": self.TASK_PREFIX + self.PRIVATE +
                                    ": permission denied: resource temporarily unavailable: unknown",
            "embedded unrelated failure": self.TASK_PREFIX + "/" + self.PRIVATE +
                                          "/permission denied: unrelated launch failure: unknown",
        }
        cases += [(label, self.projection(Error=daemon_error)) for label, daemon_error in decoys.items()]
        for label, projection in cases:
            with self.subTest(scenario=label):
                self.assert_failed_up(projection, "startup_mp_created")

    def test_daemon_error_types_and_utf8_bounds_fail_closed(self):
        for invalid in (None, True, 7, [self.PRIVATE], {"private": self.PRIVATE}, "\ud800"):
            with self.subTest(invalid_type=type(invalid).__name__, surrogate=isinstance(invalid, str)):
                self.assert_failed_up(self.projection(Error=invalid), "startup_mp_diag_invalid",
                                      expect_logs=False)
        for label, daemon_error, expected, expect_logs in (
                ("exact byte bound", "X" * 4096, "startup_mp_created", True),
                ("exceeds byte bound", "X" * 4097, "startup_mp_diag_limit", False),
                ("exact multibyte bound", "é" * 2048, "startup_mp_created", True),
                ("exceeds multibyte bound", "é" * 2049, "startup_mp_diag_limit", False)):
            with self.subTest(scenario=label):
                self.assert_failed_up(self.projection(Error=daemon_error), expected,
                                      expect_logs=expect_logs)

    def test_foreign_identity_prevents_daemon_error_interpretation(self):
        for key, value in (("project", "foreign-owned-project"),
                           ("service", "foreign-owned-service")):
            for daemon_error in (self.BIND_ERROR, {"private": self.PRIVATE}, "X" * 4097):
                with self.subTest(identity=key, error_type=type(daemon_error).__name__):
                    projection = self.projection(Error=daemon_error)
                    projection[key] = value
                    self.assert_failed_up(projection, "startup_mp_diag_identity", expect_logs=False)

    def test_daemon_error_does_not_reclassify_existing_state_or_oom(self):
        cases = [
            ("running", {"Status": "running", "Running": True}, "startup_mp_running", True),
            ("unhealthy", {"Status": "running", "Running": True,
                           "Health": {"Status": "unhealthy"}}, "startup_mp_unhealthy", True),
            ("restarting", {"Status": "restarting", "Running": True, "Restarting": True},
             "startup_mp_restarting", True),
            ("exited", {"Status": "exited", "ExitCode": 1}, "startup_mp_exited", True),
            ("oom", {"OOMKilled": True}, "startup_mp_oom", False),
            ("invalid created-running", {"Running": True}, "startup_mp_diag_invalid", False),
        ]
        for label, changes, expected, expect_logs in cases:
            for daemon_error in (self.BIND_ERROR, {"private": self.PRIVATE}, "X" * 4097):
                with self.subTest(scenario=label, error_type=type(daemon_error).__name__):
                    self.assert_failed_up(self.projection(Error=daemon_error, **changes), expected,
                                          expect_logs=expect_logs)

    def test_existing_fatal_log_precedence_and_original_failure_are_preserved(self):
        fatal = json.dumps({"message": "Fatal error during startup", "error": {"code": "ENOENT"},
                            "private": self.PRIVATE})
        self.assert_failed_up(self.projection(Error=self.BIND_ERROR), "startup_mp_log_missing_file",
                              logs=fatal, returncode=19)



class _PublicBundleAcceptanceFixture:
    """Real owned archive/manifest bytes; host effects remain at the existing fake seam.

    Removing bundle admission, digest binding, or the shared lifecycle must break
    these tests. No fixture establishes staging provenance or public-host proof.
    """

    attested = False
    # Attested bundles ship the database-role helper unless a test models an
    # earlier release without it.
    ships_db_roles = True
    ships_nats_credentials = True
    assert_no_mutations = AcceptanceRunnerTests.assert_no_mutations
    REQUIRED = Counter({
        ("host", "host_floors"): 2, ("tools", "tool_versions"): 1,
        ("render", "evidence_safety"): 1, ("render", "port_posture"): 1,
        ("render", "coturn_mount"): 2, ("render", "host_capacity"): 1,
        ("render", "local_only"): 2, ("observe", "selected_stack"): 1,
        ("observe", "port_posture"): 1, ("observe", "coturn_mount"): 1,
        ("observe", "disabled_agent"): 1, ("observe", "delivered_tls_metadata"): 1,
        ("observe", "served_tls_leaf"): 1, ("observe", "local_only"): 1,
        ("lifecycle", "selected_stack"): 2, ("lifecycle", "evidence_safety"): 3,
        ("lifecycle", "stopped_health"): 1, ("lifecycle", "data_survives_restart"): 2,
        ("lifecycle", "plain_down_preserves_volumes"): 1,
        ("render", "nats_credentials"): 1,
        ("privacy", "evidence_safety"): 2,
    })

    def setUp(self):
        AcceptanceRunnerTests.setUp(self, public_only=self.attested)

    def make_bundle(self, version="1.2.3"):
        attested = self.attested
        destination = self.root / f"concord-selfhost-{version}"
        self.workspace.rename(destination)
        self.workspace = destination
        if not attested:
            (self.workspace / "docker-compose.production.yml").write_bytes(
                (ROOT / "scripts/public-mirror/public-overlay/docker-compose.production.yml").read_bytes())
            (self.workspace / "infrastructure/deploy/provision-production.sh").unlink()
        helper = "infrastructure/deploy/selfhost-security-event-logging.sh"
        (self.workspace / helper).write_bytes((ROOT / helper).read_bytes())
        if attested and self.ships_db_roles:
            roles = "infrastructure/deploy/selfhost-db-roles.sh"
            (self.workspace / roles).write_bytes((ROOT / roles).read_bytes())
        if attested and self.ships_nats_credentials:
            for helper in (acceptance._NATS_CREDENTIALS_HELPER, acceptance._NATS_KEYS_HELPER):
                (self.workspace / helper).write_bytes((ROOT / helper).read_bytes())
        files = {str(path.relative_to(self.workspace)): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted(self.workspace.rglob("*")) if path.is_file()}
        manifest = {"version": version, "root": self.workspace.name, "profile": "services", "files": files}
        if attested:
            manifest.update(schema="selfhost-bundle/v2", tag=f"v{version}", source_sha="b" * 40)
        else:
            manifest.update(schema="selfhost-bundle/v1", tag=f"selfhost-v{version}",
                            alpha_sha="a" * 40, public_sha="b" * 40)
        inside = self.workspace / "selfhost-manifest.json"
        inside.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
        # Model the public producer's canonical archive modes independently of
        # the host umask: source copies created by write_bytes are not installs.
        executable_paths = {
            "infrastructure/deploy/install-selfhost.sh",
            "infrastructure/deploy/concord-selfhost",
            "infrastructure/deploy/concord-ctl.sh",
            "infrastructure/deploy/provision-cert.sh",
            "infrastructure/deploy/selfhost-storage.sh",
            "infrastructure/deploy/selfhost-tls.sh",
            "infrastructure/deploy/selfhost-tls.py",
            "infrastructure/deploy/selfhost-security-event-logging.sh",
            acceptance._NATS_CREDENTIALS_HELPER,
            acceptance._NATS_KEYS_HELPER,
        }
        self.workspace.chmod(0o755)
        for path in self.workspace.rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
            elif path.is_file():
                path.chmod(0o755 if str(path.relative_to(self.workspace)) in executable_paths else 0o644)
        self.manifest_path = self.root / "selfhost-manifest.json"
        self.manifest_path.write_bytes(inside.read_bytes())
        self.archive = self.root / f"{self.workspace.name}.tar.gz"
        with tarfile.open(self.archive, "w:gz") as archive:
            if attested:
                for relative in sorted(set(files) | {"selfhost-manifest.json"}):
                    archive.add(self.workspace / relative, arcname=f"{self.workspace.name}/{relative}")
            else:
                archive.add(self.workspace, arcname=self.workspace.name)
        self.identity = {
            "bundle_sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
            "archive_path": str(self.archive), "manifest_path": str(self.manifest_path),
        }
        if attested:
            self.sums = self.root / "SHA256SUMS"
            self.sbom = self.root / f"concord-selfhost-v{version}.cdx.json"
            manifest_sha = hashlib.sha256(self.manifest_path.read_bytes()).hexdigest()
            self.sums.write_bytes((f"{self.identity['bundle_sha256']}  {self.archive.name}\n"
                                   f"{manifest_sha}  {self.manifest_path.name}\n").encode("ascii"))
            self.sbom.write_text('{"bomFormat":"CycloneDX"}\n', encoding="utf-8")
            self.identity.update(
                schema="selfhost-bundle-identity/v2", tag=manifest["tag"], version=manifest["version"],
                source_sha=manifest["source_sha"], manifest_sha256=manifest_sha,
                sums_path=str(self.sums), sums_sha256=hashlib.sha256(self.sums.read_bytes()).hexdigest(),
                sbom_path=str(self.sbom), sbom_sha256=hashlib.sha256(self.sbom.read_bytes()).hexdigest(),
                build_run_id=701, build_run_attempt=1, artifact_id=703, acceptance_sha="e" * 40,
                acceptance_run_id=702, acceptance_run_attempt=2)
        else:
            self.identity.update(
                schema="selfhost-bundle-identity/v1", alpha_sha=manifest["alpha_sha"], public_sha=manifest["public_sha"],
                staging={"run_id": 701, "parent_sha": "c" * 40, "artifact_sha256": "d" * 64}, run_id=702)
        self.identity_path = self.root / "bundle-identity.json"
        self.save_identity()
        self.executor = _OwnedExecutor(self.workspace)
        self.executor.public_bundle = True
        self.executor.attested = attested
        if attested:
            self.executor.nginx_test = ["nginx", "-t"]

    def save_identity(self):
        self.identity_path.write_text(json.dumps(self.identity), encoding="utf-8")

    def invoke_bundle(self, *, blocked=False, env_changes=None, include_identity=True):
        env = dict(AcceptanceRunnerTests.HOSTED, GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_REF="refs/heads/main", GITHUB_REF_NAME="main",
                   GITHUB_SHA="e" * 40, GITHUB_RUN_ID="702", RUNNER_TEMP=str(self.root))
        if self.identity["schema"] == "selfhost-bundle-identity/v2":
            env.update(GITHUB_REPOSITORY="Concord-Voice/Self-Hosted", GITHUB_REF_PROTECTED="true",
                       GITHUB_RUN_ATTEMPT="2")
        env.update(env_changes or {})
        argv = (["--blocked-prerequisite", "host-packages"] if blocked else ["--fresh-host"])
        argv += ["--evidence-dir", str(self.evidence)]
        if include_identity:
            argv += ["--bundle-identity", str(self.identity_path)]
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(Path, "cwd", return_value=self.workspace), \
             mock.patch.object(acceptance.os, "getuid", return_value=1000), \
             mock.patch.object(acceptance, "SubprocessExecutor", return_value=self.executor):
            return acceptance.main(argv)

    def record(self):
        return json.loads((self.evidence / "evidence.json").read_text(encoding="utf-8"))

    def assert_before_preparation(self):
        self.assert_no_mutations()
        self.assertFalse(any("selfhost-security-event-logging.sh" in " ".join(call)
                             for call in self.executor.calls))
        self.assertFalse((self.workspace / ".env").exists())


class PublicBundleAcceptanceTests(_PublicBundleAcceptanceFixture, unittest.TestCase):
    def assert_bundle_record(self, record):
        self.assertEqual(set(record), {"schema", "alpha_sha", "public_sha", "bundle_sha256",
                                      "staging", "run_id", "runner_os", "tool_versions",
                                      "local_only", "checks", "public_checks"})
        self.assertEqual(record["schema"], "selfhost-bundle-acceptance/v2")
        for key in ("alpha_sha", "public_sha", "bundle_sha256", "staging", "run_id"):
            self.assertEqual(record[key], self.identity[key], key)
        self.assertEqual(record["runner_os"], "ubuntu-24.04")
        self.assertIs(record["local_only"], True)
        self.assertEqual(record["public_checks"], "UNVERIFIED")
        self.assertEqual({entry.name for entry in self.evidence.iterdir()}, {"evidence.json"})
        self.assertFalse((self.evidence / "evidence.json").is_symlink())

    def test_public_bundle_emits_exact_schema2_and_all_original_28_checks(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(), 0)
        record = self.record()
        self.assert_bundle_record(record)
        self.assertEqual(Counter((row["stage"], row["assertion"]) for row in record["checks"]),
                         self.REQUIRED)
        self.assertTrue(all(row["status"] == "PASS" and row["code"] == "OK"
                            for row in record["checks"]))
        self.assertFalse(any(call and call[0] == "git" for call in self.executor.calls),
                         "an unpacked archive has no Git HEAD identity")
        self.assertFalse((self.workspace / "infrastructure/deploy/provision-production.sh").exists())
        commands = [" ".join(call) for call in self.executor.calls]
        self.assertTrue(any("selfhost-security-event-logging.sh" in call for call in commands))
        self.assertFalse(any("provision-production.sh" in call for call in commands))
        self.assertIn(("provision-log", "security-event-logging"), self.executor.events)
        self.assertEqual([event[1] for event in self.executor.events if event[0] == "db-read"],
                         ["owned-row", "owned-row", "owned-row"])
        self.assertFalse(any("|| true" in command for command in commands))
        self.assertFalse(any("concordvoice-ops-agent" in call
                             for call in self.executor.calls if "inspect" in call))
        self.assertEqual((self.workspace / "docker-compose.production.yml").read_bytes(),
                         (ROOT / "scripts/public-mirror/public-overlay/docker-compose.production.yml").read_bytes())

    def test_public_bundle_preparation_reaches_real_logging_helper_argument_contract(self):
        self.make_bundle()
        helper = self.workspace / "infrastructure/deploy/selfhost-security-event-logging.sh"
        source = helper.read_text(encoding="utf-8")
        entry = re.search(r'(?ms)^if \[\[ "\$\{BASH_SOURCE\[0\]\}" == "\$0" \]\]; then\n.*\Z',
                          source)
        self.assertIsNotNone(entry, "the shipped logging helper direct-entry gate must be exercised")
        gate_source = entry.group()
        self.assertEqual(gate_source.count("[[ $EUID -ne 0 ]]"), 1,
                         "the owned gate must replace exactly one root identity check")
        gate_source = gate_source.replace("[[ $EUID -ne 0 ]]", '[[ "$OWNED_GATE_EUID" -ne 0 ]]')
        gate = self.root / "owned-logging-helper-entry.sh"
        receipt = self.root / "owned-logging-helper-install-receipt"
        # Keep the real verb, arity and root gate. Only its privileged install
        # effect is virtual: this harness cannot invoke host tools or paths.
        gate.write_text("install_security_event_logging() { "
                        "printf '%s\\n' prepared > \"$OWNED_GATE_RECEIPT\"; }\n" + gate_source,
                        encoding="utf-8")
        observed = []
        original_run = self.executor.run

        def execute_gate(arguments, uid="0"):
            return subprocess.run([TEST_BASH, str(gate), *arguments], cwd=self.root,
                                  env={"PATH": TEST_PATH, "LANG": "C", "LC_ALL": "C",
                                       "OWNED_GATE_EUID": uid, "OWNED_GATE_RECEIPT": str(receipt)},
                                  text=True, capture_output=True, timeout=5)

        def faithful_run(argv, timeout, input_text=None):
            actual = list(argv)
            if actual[:3] == ["sudo", "-n", "/usr/bin/python3"]:
                self.assertEqual(actual[3:5], ["-I", "-c"])
                self.assertEqual(actual[5], acceptance._PRIVILEGED_SUPERVISOR)
                actual = ["sudo", "-n", *actual[7:]]
            if str(helper) in actual:
                self.assertEqual(actual[:4], ["sudo", "-n", "bash", str(helper)])
                result = execute_gate(actual[4:])
                observed.append((actual, result))
                if result.returncode != 0:
                    return acceptance.CommandResult(result.returncode, result.stdout, result.stderr)
            return original_run(argv, timeout=timeout, input_text=input_text)

        with mock.patch.object(self.executor, "run", side_effect=faithful_run):
            result = self.invoke_bundle()
        self.assertEqual(len(observed), 1, "the admitted bundle caller must reach the direct helper once")
        actual, child = observed[0]
        self.assertEqual(child.returncode, 0, child.stdout + child.stderr)
        self.assertEqual(result, 0, "the helper contract must allow the full public acceptance lifecycle")
        self.assertEqual(actual[4:], ["security-event-logging"])
        self.assertEqual(receipt.read_text(), "prepared\n")
        self.assert_bundle_record(self.record())
        self.assertEqual(Counter((row["stage"], row["assertion"]) for row in self.record()["checks"]),
                         self.REQUIRED)
        # These controls spend the actual caller's suffix through the same gate;
        # no separately hand-authored valid invocation can hide a broken caller.
        for arguments, uid, diagnostic in ((actual[4:][1:], "0", "Usage:"),
                                            (actual[4:] + ["unexpected"], "0", "takes no arguments"),
                                            (actual[4:], "1000", "must be run as root")):
            with self.subTest(arguments=arguments, uid=uid):
                receipt.unlink(missing_ok=True)
                refused = execute_gate(arguments, uid)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(diagnostic, refused.stdout + refused.stderr)
                self.assertFalse(receipt.exists(), "refused helper invocation must not reach installation")

    def test_public_bundle_rejects_extra_project_service_metadata(self):
        for service in ("ops-agent", "foreign-service"):
            with self.subTest(service=service):
                self.setUp()
                self.make_bundle()
                self.executor.public_extra_service = service
                self.assertNotEqual(self.invoke_bundle(), 0)
                self.assertTrue(any(row["status"] == "FAIL" for row in self.record()["checks"]))
                self.assertFalse(any(row["assertion"] == "disabled_agent" and row["status"] == "PASS"
                                     for row in self.record()["checks"]))

    def test_substituted_bundle_identity_and_payload_refuse_before_preparation(self):
        cases = ("archive", "alpha", "public", "payload", "standalone-manifest",
                 "extra-payload", "managed-provisioner", "missing-helper", "linked-payload")
        for case in cases:
            with self.subTest(case=case):
                self.setUp()
                self.make_bundle()
                if case == "archive":
                    self.archive.write_bytes(b"substituted archive")
                elif case in {"alpha", "public"}:
                    self.identity[case + "_sha"] = "f" * 40
                    self.save_identity()
                elif case == "payload":
                    (self.workspace / "services/media-plane/Dockerfile").write_text("substituted payload\n")
                elif case == "standalone-manifest":
                    self.manifest_path.write_bytes(self.manifest_path.read_bytes() + b" ")
                elif case == "extra-payload":
                    (self.workspace / "unexpected-input").write_text("unlisted\n")
                elif case == "managed-provisioner":
                    (self.workspace / "infrastructure/deploy/provision-production.sh").write_text("managed\n")
                elif case == "missing-helper":
                    (self.workspace / "infrastructure/deploy/selfhost-security-event-logging.sh").unlink()
                else:
                    target = self.workspace / "services/media-plane/Dockerfile"
                    target.unlink()
                    target.symlink_to(ROOT / "services/media-plane/Dockerfile")
                self.assertNotEqual(self.invoke_bundle(), 0)
                self.assert_before_preparation()
                record = self.record()
                self.assertEqual(record["public_checks"], "UNVERIFIED")
                self.assertTrue(any(row["status"] == "FAIL" and row["code"] == "BUNDLE_IDENTITY_INVALID"
                                    for row in record["checks"]))
                self.assertFalse(any(row["status"] == "PASS" for row in record["checks"]))

    def test_missing_identity_cannot_turn_dispatch_into_pr_admission(self):
        self.make_bundle()
        self.assertNotEqual(self.invoke_bundle(include_identity=False), 0)
        self.assert_before_preparation()
        self.identity_path.unlink()
        self.assertNotEqual(self.invoke_bundle(), 0)
        self.assert_before_preparation()

    def test_unpacked_permission_drift_refuses_before_preparation(self):
        # The valid control is test_public_bundle_emits_exact_schema2_and_all_original_28_checks.
        # Neither payload bytes nor the pinned archive changes here: admission
        # must bind the unpacked filesystem mode to its corresponding tar member.
        for relative, change in (
                ("infrastructure/deploy/selfhost-security-event-logging.sh", "execute"),
                ("infrastructure/deploy/selfhost-security-event-logging.sh", "writable"),
                ("services/media-plane/Dockerfile", "writable")):
            with self.subTest(relative=relative, change=change):
                self.setUp()
                self.make_bundle()
                payload = self.workspace / relative
                original_bytes = payload.read_bytes()
                archive_digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
                with tarfile.open(self.archive, "r:gz") as archive:
                    original_mode = archive.getmember(self.workspace.name + "/" + relative).mode & 0o7777
                self.assertEqual(payload.stat().st_mode & 0o7777, original_mode)
                changed_mode = original_mode ^ (0o100 if change == "execute" else 0o002)
                payload.chmod(changed_mode)
                self.assertEqual(payload.read_bytes(), original_bytes)
                self.assertEqual(hashlib.sha256(self.archive.read_bytes()).hexdigest(), archive_digest)
                self.assertNotEqual(payload.stat().st_mode & 0o7777, original_mode)
                self.assertNotEqual(self.invoke_bundle(), 0)
                self.assert_before_preparation()
                record = self.record()
                self.assertEqual(record["public_checks"], "UNVERIFIED")
                self.assertTrue(any(row["status"] == "FAIL" and row["code"] == "BUNDLE_IDENTITY_INVALID"
                                    for row in record["checks"]))
                self.assertFalse(any(row["status"] == "PASS" for row in record["checks"]))

    def test_matching_archive_digest_does_not_admit_unsafe_member_inventory(self):
        for kind in ("traversal", "absolute", "symlink", "hardlink", "duplicate"):
            with self.subTest(kind=kind):
                self.setUp()
                self.make_bundle()
                with tarfile.open(self.archive, "w:gz") as archive:
                    archive.add(self.workspace, arcname=self.workspace.name)
                    if kind == "duplicate":
                        archive.add(self.workspace / "selfhost-manifest.json",
                                    arcname=self.workspace.name + "/selfhost-manifest.json")
                    else:
                        name = {"traversal": "../escaped", "absolute": "/escaped"}.get(
                            kind, self.workspace.name + "/unsafe-link")
                        member = tarfile.TarInfo(name)
                        if kind in {"symlink", "hardlink"}:
                            member.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
                            member.linkname = "../outside"
                            archive.addfile(member)
                        else:
                            member.size = 1
                            archive.addfile(member, io.BytesIO(b"x"))
                self.identity["bundle_sha256"] = hashlib.sha256(self.archive.read_bytes()).hexdigest()
                self.save_identity()
                self.assertNotEqual(self.invoke_bundle(), 0)
                self.assert_before_preparation()
                self.assertFalse((self.root / "escaped").exists())
                self.assertTrue(any(row["status"] == "FAIL" and row["code"] == "BUNDLE_IDENTITY_INVALID"
                                    for row in self.record()["checks"]))

    def test_identity_closed_shape_and_regular_paths_refuse_before_preparation(self):
        for case in ("schema1", "unknown", "missing-staging", "bool-run", "uppercase-sha",
                     "bad-digest", "duplicate-key", "linked-archive", "linked-manifest",
                     "linked-identity"):
            with self.subTest(case=case):
                self.setUp()
                self.make_bundle()
                if case == "schema1":
                    self.identity["schema"] = 1
                elif case == "unknown":
                    self.identity["verified"] = True
                elif case == "missing-staging":
                    del self.identity["staging"]
                elif case == "bool-run":
                    self.identity["staging"]["run_id"] = True
                elif case == "uppercase-sha":
                    self.identity["alpha_sha"] = "A" * 40
                elif case == "bad-digest":
                    self.identity["bundle_sha256"] = "a" * 63
                self.save_identity()
                if case == "duplicate-key":
                    text = self.identity_path.read_text()
                    self.identity_path.write_text(text[:-1] + ', "run_id": 702}')
                elif case.startswith("linked-"):
                    path = {"linked-archive": self.archive, "linked-manifest": self.manifest_path,
                            "linked-identity": self.identity_path}[case]
                    destination = self.root / (path.name + ".real")
                    path.rename(destination)
                    path.symlink_to(destination)
                self.assertNotEqual(self.invoke_bundle(), 0)
                self.assert_before_preparation()

    def test_bundle_hosted_claims_cannot_replace_explicit_release_mode(self):
        for changes in ({"GITHUB_EVENT_NAME": "pull_request"},
                        {"GITHUB_REF": "refs/heads/feature/unreviewed", "GITHUB_REF_NAME": "feature/unreviewed"},
                        {"GITHUB_RUN_ID": "703"}, {"RUNNER_ENVIRONMENT": "self-hosted"}):
            with self.subTest(changes=changes):
                self.setUp()
                self.make_bundle()
                self.assertNotEqual(self.invoke_bundle(env_changes=changes), 0)
                self.assert_before_preparation()

    def test_bundle_lifecycle_failure_keeps_schema2_without_public_pass(self):
        self.make_bundle()
        self.executor.lost_readback = "down"
        self.assertNotEqual(self.invoke_bundle(), 0)
        record = self.record()
        self.assert_bundle_record(record)
        self.assertTrue(any(row["code"] == "DATA_SURVIVAL_INVALID" and row["status"] == "FAIL"
                            for row in record["checks"]))
        self.assertFalse(any(row["assertion"] == "plain_down_preserves_volumes" and row["status"] == "PASS"
                             for row in record["checks"]))

    def test_blacksmith_jit_profile_runs_exact_bundle_schema2_checks(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(env_changes=AcceptanceRunnerTests.BLACKSMITH_PROFILE), 0)
        record = self.record()
        self.assert_bundle_record(record)
        self.assertEqual(Counter((row["stage"], row["assertion"]) for row in record["checks"]), self.REQUIRED)
        self.assertTrue(all(row["status"] == "PASS" and row["code"] == "OK" for row in record["checks"]))
        self.assertEqual([event[1] for event in self.executor.events if event[0] == "db-read"],
                         ["owned-row", "owned-row", "owned-row"])

    def test_blacksmith_bundle_fresh_and_blocked_modes_refuse_invalid_profile_pairs(self):
        for blocked in (False, True):
            for change in (None, {"SELFHOST_ACCEPTANCE_RUNNER_PROFILE": ""},
                           {"SELFHOST_ACCEPTANCE_RUNNER_PROFILE": "unknown"},
                           {"GITHUB_REPOSITORY": "untrusted/fixture"},
                           {"RUNNER_ENVIRONMENT": "github-hosted"}, {"RUNNER_ENVIRONMENT": "unknown"},
                           {"RUNNER_ENVIRONMENT": "github-hosted", "SELFHOST_ACCEPTANCE_RUNNER_PROFILE": ""}):
                with self.subTest(blocked=blocked, change=change):
                    self.setUp()
                    self.make_bundle()
                    env = dict(AcceptanceRunnerTests.BLACKSMITH_PROFILE, **(change or {}))
                    if change is None:
                        env.pop("SELFHOST_ACCEPTANCE_RUNNER_PROFILE")
                    self.assertEqual(self.invoke_bundle(blocked=blocked, env_changes=env), 1)
                    self.assertEqual(self.executor.calls, [])
                    self.assert_before_preparation()

    def test_blacksmith_bundle_blocked_recorder_preserves_schema2_identities(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(blocked=True, env_changes=AcceptanceRunnerTests.BLACKSMITH_PROFILE), 0)
        record = self.record()
        self.assert_bundle_record(record)
        self.assertEqual(record["checks"], [{"stage": "host", "assertion": "host_floors",
                                            "status": "BLOCKED", "code": "HOST_PREREQUISITES_FAILED"}])
        self.assertEqual(self.executor.calls, [])
        self.assert_before_preparation()

    def test_blocked_bundle_host_packages_emit_schema2_without_running_checks(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(blocked=True), 0)
        record = self.record()
        self.assert_bundle_record(record)
        self.assertEqual(record["checks"], [{"stage": "host", "assertion": "host_floors",
                                            "status": "BLOCKED", "code": "HOST_PREREQUISITES_FAILED"}])
        self.assert_before_preparation()
        self.assertFalse(any(call and call[0] == "git" for call in self.executor.calls))


class AttestedBundleAcceptanceTests(_PublicBundleAcceptanceFixture, unittest.TestCase):
    attested = True
    REQUIRED = _PublicBundleAcceptanceFixture.REQUIRED + Counter({
        ("render", "db_role_secrets"): 1,
        ("observe", "runtime_role_attributes"): 1,
        ("observe", "runtime_role_ddl_refused"): 1,
    })

    def fresh_bundle(self):
        # Each case gets its own owned workspace; make_bundle renames it.
        _PublicBundleAcceptanceFixture.setUp(self)
        self.make_bundle()

    def test_fresh_install_prepares_database_secrets_before_the_tls_guard(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(), 0)
        names = [event[0] for event in self.executor.events]
        guard = names.index("guard-db-roles")
        prepared = names.index("db-secrets")
        self.assertLess(names.index("provision-log"), guard)
        self.assertLess(guard, prepared)
        self.assertLess(prepared, names.index("provision-tls"))
        self.assertEqual(names.count("guard-db-roles"), 1)
        self.assertEqual(self.executor.events[guard][2],
                         "selfhost-db-roles: the database secret files are missing")
        init, = [call for call in self.executor.calls if "init-secrets" in call]
        self.assertEqual(init[:2], ["sudo", "-n"])
        self.assertEqual(init[-2:], [str(self.workspace / "infrastructure/deploy/selfhost-db-roles.sh"),
                                     "init-secrets"])
        self.assertEqual(Counter((row["stage"], row["assertion"]) for row in self.record()["checks"]),
                         self.REQUIRED)

    def test_fresh_install_runtime_role_has_no_elevated_attribute_and_no_ddl(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(), 0)
        query, = [call for call in self.executor.calls if any("pg_roles" in part for part in call)]
        sql = query[-1]
        for attribute in ("rolsuper", "rolcreaterole", "rolcreatedb", "rolreplication",
                          "rolbypassrls", "rolcanlogin"):
            self.assertIn(attribute, sql)
        self.assertIn(acceptance._RUNTIME_LOGIN_ROLE, sql)
        self.assertEqual(query[query.index("-U") + 1], "concord")
        (argv, stdin), = self.executor.ddl_probes
        self.assertEqual(stdin, _OwnedExecutor.APP_PASSWORD + "\n")
        self.assertFalse(any(_OwnedExecutor.APP_PASSWORD in part for part in argv))
        self.assertEqual(argv[argv.index("exec"):argv.index("exec") + 3], ["exec", "-T", "postgres"])
        self.assertEqual(argv[-1], acceptance._RUNTIME_LOGIN_ROLE)
        self.assertIn("VERBOSITY=verbose", " ".join(argv))
        receipt = (self.evidence / "evidence.json").read_text(encoding="utf-8")
        self.assertNotIn(_OwnedExecutor.APP_PASSWORD, receipt)

    def test_fresh_install_refuses_an_elevated_runtime_role(self):
        for attributes in ("t|f|f|f|f|t", "f|t|f|f|f|t", "f|f|t|f|f|t", "f|f|f|t|f|t",
                           "f|f|f|f|t|t", "f|f|f|f|f|f", "", "f|f|f|f|f|t\nf|f|f|f|f|t"):
            with self.subTest(attributes=attributes):
                self.fresh_bundle()
                self.executor.role_attributes = attributes
                self.assertEqual(self.invoke_bundle(), 1)
                self.assertEqual(self.record()["checks"][-1],
                                 {"stage": "observe", "assertion": "runtime_role_attributes",
                                  "status": "FAIL", "code": "DB_ROLES_INVALID"})
                self.assertEqual(self.executor.ddl_probes, [])

    def test_fresh_install_refuses_ddl_that_is_not_an_insufficient_privilege_error(self):
        cases = (
            _OwnedExecutor._result(0, "CREATE TABLE\n", ""),
            _OwnedExecutor._result(1, "", "ERROR:  42P07: relation already exists\n"),
            _OwnedExecutor._result(124, "", "ERROR:  42501: permission denied\n"),
            _OwnedExecutor._result(2, "", "psql: error: connection refused\n"),
        )
        for result in cases:
            with self.subTest(result=result):
                self.fresh_bundle()
                self.executor.ddl_probe_result = result
                self.assertEqual(self.invoke_bundle(), 1)
                self.assertEqual(self.record()["checks"][-1],
                                 {"stage": "observe", "assertion": "runtime_role_ddl_refused",
                                  "status": "FAIL", "code": "DB_ROLES_INVALID"})

    def test_fresh_install_refuses_a_missing_or_malformed_runtime_password(self):
        for lines in ("POSTGRES_PASSWORD=owner-password-in-secret-file\nPOSTGRES_APP_PASSWORD=short\n",  # pragma: allowlist secret
                      "POSTGRES_PASSWORD=owner-password-in-secret-file\n",  # pragma: allowlist secret
                      "POSTGRES_PASSWORD=owner-password-in-secret-file\n"  # pragma: allowlist secret
                      f"POSTGRES_APP_PASSWORD={'5' * 64}\nPOSTGRES_APP_PASSWORD={'6' * 64}\n",
                      f"POSTGRES_PASSWORD=owner-password-in-secret-file\nexport POSTGRES_APP_PASSWORD={'5' * 64}\n"):
            with self.subTest(lines=lines):
                self.fresh_bundle()
                self.executor.env_db_lines = lines
                self.assertEqual(self.invoke_bundle(), 1)
                self.assertEqual(self.record()["checks"][-1],
                                 {"stage": "observe", "assertion": "runtime_role_ddl_refused",
                                  "status": "FAIL", "code": "DB_ROLES_INVALID"})
                self.assertEqual(self.executor.ddl_probes, [])

    def test_release_without_the_database_role_helper_skips_the_role_checks(self):
        self.ships_db_roles = False
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(), 0)
        names = [event[0] for event in self.executor.events]
        for name in ("guard-db-roles", "db-secrets", "role-attributes"):
            self.assertNotIn(name, names)
        self.assertEqual(self.executor.ddl_probes, [])
        self.assertEqual(Counter((row["stage"], row["assertion"]) for row in self.record()["checks"]),
                         _PublicBundleAcceptanceFixture.REQUIRED)
    DEPENDENCY_MARKER = "rebuild: starting the voice services' dependencies: postgres redis nats"

    def test_media_build_progress_accepts_only_complete_owned_build_lines(self):
        marker = "voice-enforcement-rollout: building the new media-plane image\n"
        cases = (
            ("#6 [builder 5/8] RUN npm ci\n", "startup_mp_progress_npm_ci"),
            ("media-plane #7 [builder 6/8] RUN npm run build\n", "startup_mp_progress_typescript"),
            ("#8 [builder 7/8] RUN npm prune --omit=dev\n", "startup_mp_progress_prune"),
            ("#9 exporting to image\n", "startup_mp_progress_export"),
            ("#9 exporting to image\n#9 DONE 4.2s\n", "startup_mp_progress_export_done"),
            ("#9 exporting to image\n#10 DONE 4.2s\n", "startup_mp_progress_export"),
        )
        for lines, expected in cases:
            with self.subTest(lines=lines):
                self.assertEqual(acceptance._media_build_progress(marker + lines), expected)
        rejected = (
            "voice-enforcement-rollout: building the new control-plane image\n#6 [builder 5/8] RUN npm ci\n",
            marker + "control-plane #6 [builder 5/8] RUN npm ci\n",
            marker + "#6 1.24 package RUN npm ci\n",
            marker + "#6 [builder 9/8] RUN npm ci\n",
            marker + marker + "#6 [builder 5/8] RUN npm ci\n",
            marker + "#6 [builder 5/8] RUN npm ci",
            marker + "X" * 65537 + "\n#6 [builder 5/8] RUN npm ci\n",
            marker + "#6 [builder 5/8] RUN npm ci\nvoice-enforcement-rollout: waiting for media-plane liveness\n",
        )
        for output in rejected:
            with self.subTest(output=output[:140]):
                self.assertIsNone(acceptance._media_build_progress(output))

    def test_attested_media_build_timeout_keeps_progress_and_original_failure(self):
        self.make_bundle()
        self.executor.fail_startup = True
        self.executor.startup_returncode = 124
        self.executor.startup_stdout = ("voice-enforcement-rollout: building the new media-plane image\n"
                                        "#6 [builder 5/8] RUN npm ci\nPRIVATE_STARTUP_OUTPUT\n")
        errors = []
        run = acceptance.AcceptanceRunner.run

        def observe_failure(runner):
            try:
                return run(runner)
            except acceptance.AcceptanceError as error:
                errors.append((error.code, error.returncode))
                raise

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(acceptance.AcceptanceRunner, "run", observe_failure), \
             mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            self.assertEqual(self.invoke_bundle(), 1)
        self.assertEqual(errors, [("COMMAND_FAILED", 124)])
        record = self.record()
        self.assertEqual([row["assertion"] for row in record["checks"] if row["status"] == "FAIL"],
                         ["startup_mp_build", "startup_mp_progress_npm_ci", "startup_timeout"])
        self.assertNotIn("PRIVATE_STARTUP_OUTPUT", json.dumps(record) + stdout.getvalue() + stderr.getvalue())
        self.assertNotIn(self.executor.failure_sentinel, json.dumps(record) + stdout.getvalue() + stderr.getvalue())

    def test_real_subprocess_timeout_projects_build_progress_before_return(self):
        program = ("import sys,time; print('voice-enforcement-rollout: building the new media-plane image'); "
                   "print('#6 [builder 5/8] RUN npm ci'); print('PRIVATE_BUILD_OUTPUT'); "
                   "sys.stdout.flush(); time.sleep(30)")
        result = acceptance.SubprocessExecutor(self.workspace).run([sys.executable, "-c", program], timeout=0.5)
        self.assertEqual(result.returncode, 124)
        self.assertEqual(result.startup_phase, "startup_mp_build")
        self.assertEqual(result.media_build_progress, "startup_mp_progress_npm_ci")
        executor = mock.Mock()
        executor.run.return_value = result
        runner = acceptance.AcceptanceRunner(executor, self.workspace, self.evidence)
        runner.bundle_identity = {"schema": "selfhost-bundle-identity/v2"}
        runner.stage = "observe"
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            runner._wrapper("up", timeout=acceptance._START_TIMEOUT)
        self.assertEqual(caught.exception.returncode, 124)
        self.assertEqual([row["assertion"] for row in runner.checks],
                         ["startup_mp_build", "startup_mp_progress_npm_ci"],
                         "validated real executor projection must survive the wrapper boundary")
        self.assertEqual(runner.assertion, "startup_timeout")

    def test_expired_deadline_preserves_validated_media_build_progress(self):
        result = acceptance.CommandResult(124, "PRIVATE_BUILD_OUTPUT", "PRIVATE_ERROR_OUTPUT",
                                          "startup_mp_build", "startup_mp_progress_npm_ci")
        clock = 10.0
        executor = mock.Mock()

        def consume_deadline(*_args, **_kwargs):
            nonlocal clock
            clock = 100.0
            return result

        executor.run.side_effect = consume_deadline
        runner = acceptance.AcceptanceRunner(executor, self.workspace, self.evidence)
        runner.bundle_identity = {"schema": "selfhost-bundle-identity/v2"}
        runner.stage = "observe"
        runner.deadline = 100.0
        with mock.patch.object(acceptance.time, "monotonic", side_effect=lambda: clock), \
             self.assertRaises(acceptance.AcceptanceError) as caught:
            runner._wrapper("up", timeout=acceptance._START_TIMEOUT)
        self.assertEqual(caught.exception.returncode, 124)
        self.assertEqual(caught.exception.media_build_progress, "startup_mp_progress_npm_ci",
                         "expired deadline must carry the validated progress projection")
        self.assertEqual([row["assertion"] for row in runner.checks],
                         ["startup_mp_build", "startup_mp_progress_npm_ci"])
        self.assertEqual(runner.assertion, "startup_timeout")
        self.assertEqual(executor.run.call_count, 1, "deadline expiry must not start another command")
        self.assertNotIn("PRIVATE_BUILD_OUTPUT", json.dumps(runner.checks))

    def test_oversized_timeout_output_cannot_be_reclassified_after_truncation(self):
        program = ("import sys,time; print('voice-enforcement-rollout: building the new media-plane image'); "
                   "print('#6 [builder 5/8] RUN npm ci'); print('X'*66000); "
                   "sys.stdout.flush(); time.sleep(30)")
        result = acceptance.SubprocessExecutor(self.workspace).run([sys.executable, "-c", program], timeout=0.5)
        self.assertEqual(result.returncode, 124)
        self.assertEqual(result.startup_phase, "startup_mp_build")
        self.assertIsNone(result.media_build_progress,
                          "oversized full output must not supply a progress projection")
        executor = mock.Mock()
        executor.run.return_value = result
        runner = acceptance.AcceptanceRunner(executor, self.workspace, self.evidence)
        runner.bundle_identity = {"schema": "selfhost-bundle-identity/v2"}
        runner.stage = "observe"
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            runner._wrapper("up", timeout=acceptance._START_TIMEOUT)
        self.assertEqual(caught.exception.returncode, 124)
        self.assertEqual([row["assertion"] for row in runner.checks], ["startup_mp_build"],
                         "a missing full-output projection cannot be rebuilt from truncated text")

    def test_media_build_progress_is_limited_to_attested_initial_observe(self):
        output = ("voice-enforcement-rollout: building the new media-plane image\n"
                  "#6 [builder 5/8] RUN npm ci\n")
        for stage, identity in (("observe", None),
                                ("observe", {"schema": "selfhost-bundle-identity/v1"}),
                                ("lifecycle", {"schema": "selfhost-bundle-identity/v2"})):
            with self.subTest(stage=stage, identity=identity):
                executor = mock.Mock()
                executor.run.return_value = acceptance.CommandResult(124, output, "PRIVATE_MEDIA_OUTPUT")
                runner = acceptance.AcceptanceRunner(executor, self.workspace, self.evidence)
                runner.bundle_identity = identity
                runner.stage = stage
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    runner._wrapper("up", timeout=acceptance._START_TIMEOUT)
                self.assertEqual(caught.exception.returncode, 124)
                self.assertEqual([row["assertion"] for row in runner.checks], ["startup_mp_build"])
                self.assertEqual(runner.assertion, "startup_timeout")

    def test_attested_local_tls_gets_bounded_180_second_phase(self):
        self.make_bundle()
        child_run = self.executor.run
        observed = []

        def delayed_tls(argv, *, timeout, input_text=None):
            if any(Path(part).name == "provision-cert.sh" for part in argv):
                observed.append((argv, timeout))
                if timeout < 31:
                    return acceptance.CommandResult(124, "", "PRIVATE_TLS_OUTPUT")
            return child_run(argv, timeout=timeout, input_text=input_text)

        with mock.patch.object(acceptance.time, "monotonic", return_value=10.0), \
             mock.patch.object(self.executor, "run", side_effect=delayed_tls):
            result = self.invoke_bundle()
        self.assertEqual([timeout for _argv, timeout in observed], [180],
                         "attested local TLS provisioning must receive a 180-second phase budget")
        self.assertEqual(observed[0][0][:6],
                         ["sudo", "-n", "/usr/bin/python3", "-I", "-c",
                          acceptance._PRIVILEGED_SUPERVISOR])
        self.assertEqual(float(observed[0][0][6]), 190.0)
        self.assertEqual(result, 0)

    def test_attested_local_tls_timeout_and_command_failure_keep_fixed_private_evidence(self):
        self.make_bundle()
        for failure, assertion in ((acceptance.CommandResult(124, "PRIVATE_TLS_OUTPUT", "PRIVATE_TLS_OUTPUT"),
                                    "tls_provision_timeout"),
                                   (acceptance.AcceptanceError("COMMAND_FAILED", 124),
                                    "tls_provision_timeout"),
                                   (acceptance.CommandResult(37, "PRIVATE_TLS_OUTPUT", "PRIVATE_TLS_OUTPUT"),
                                    "tls_provision_command")):
            with self.subTest(failure=failure, assertion=assertion):
                AcceptanceRunnerTests.reset_install_state(self)
                (self.workspace / "infrastructure/deploy/nginx/concordvoice.rendered.conf").unlink(missing_ok=True)
                self.executor = _OwnedExecutor(self.workspace)
                self.executor.public_bundle = self.executor.attested = True
                self.executor.nginx_test = ["nginx", "-t"]
                child_run = self.executor.run
                errors = []
                original_runner = acceptance.AcceptanceRunner.run

                def fail_tls(argv, *, timeout, input_text=None):
                    if any(Path(part).name == "provision-cert.sh" for part in argv):
                        if isinstance(failure, acceptance.AcceptanceError):
                            raise failure
                        return failure
                    return child_run(argv, timeout=timeout, input_text=input_text)

                def observe(runner):
                    try:
                        return original_runner(runner)
                    except acceptance.AcceptanceError as error:
                        errors.append((error.code, error.returncode))
                        raise

                stdout, stderr = io.StringIO(), io.StringIO()
                with mock.patch.object(self.executor, "run", side_effect=fail_tls), \
                     mock.patch.object(acceptance.AcceptanceRunner, "run", observe), \
                     mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
                    self.assertEqual(self.invoke_bundle(), 1)
                self.assertEqual(errors, [("COMMAND_FAILED", failure.returncode)])
                record = self.record()
                self.assertEqual(record["checks"][-1],
                                 {"stage": "render", "assertion": assertion,
                                  "status": "FAIL", "code": "COMMAND_FAILED"})
                self.assertNotIn("PRIVATE_TLS_OUTPUT", json.dumps(record) + stdout.getvalue() + stderr.getvalue())
                self.assertNotIn(str(self.workspace), json.dumps(record))
                self.assertFalse(any(event[0] in {"provision-tls", "route", "wrapper"}
                                     for event in self.executor.events),
                                 "failed TLS provisioning must stop before runtime checks")
                for change in ({"stage": "observe"}, {"status": "PASS"}, {"code": "OK"}):
                    with self.subTest(change=change), self.assertRaisesRegex(acceptance.AcceptanceError, "EVIDENCE_INVALID"):
                        acceptance._validate_evidence(record | {"checks": [record["checks"][-1] | change]})
                legacy = {"schema": 1, "candidate_sha": "a" * 40, "run_id": "702",
                          "runner_os": "ubuntu-24.04", "tool_versions": record["tool_versions"],
                          "local_only": True, "checks": [record["checks"][-1]],
                          "public_checks": "UNVERIFIED"}
                with self.assertRaisesRegex(acceptance.AcceptanceError, "EVIDENCE_INVALID"):
                    acceptance._validate_evidence(legacy)

    def test_attested_local_tls_budget_is_clipped_to_remaining_deadline(self):
        self.make_bundle()
        clock = 10.0
        child_run = self.executor.run
        observed = []

        def consume_budget(argv, *, timeout, input_text=None):
            nonlocal clock
            result = child_run(argv, timeout=timeout, input_text=input_text)
            if any(Path(part).name == "selfhost-security-event-logging.sh" for part in argv):
                clock += 9000 - 45
            if any(Path(part).name == "provision-cert.sh" for part in argv):
                observed.append(timeout)
            return result

        with mock.patch.object(acceptance.time, "monotonic", side_effect=lambda: clock), \
             mock.patch.object(self.executor, "run", side_effect=consume_budget):
            self.invoke_bundle()
        self.assertEqual(observed, [45], "local TLS phase must respect the shared deadline")

    def test_legacy_local_tls_keeps_existing_budget_and_failure_assertion(self):
        for identity in (None, {"schema": "selfhost-bundle-identity/v1"}):
            with self.subTest(profile=identity):
                self.executor = _OwnedExecutor(self.workspace)
                runner = acceptance.AcceptanceRunner(self.executor, self.workspace, self.evidence)
                runner.bundle_identity = identity
                child_run = self.executor.run
                observed = []

                def fail_tls(argv, *, timeout, input_text=None):
                    if any(Path(part).name == "provision-cert.sh" for part in argv):
                        observed.append(timeout)
                        return acceptance.CommandResult(37, "PRIVATE_TLS_OUTPUT", "PRIVATE_TLS_OUTPUT")
                    return child_run(argv, timeout=timeout, input_text=input_text)

                def refuse(_argv, _diagnostic, _code, stage, assertion, **_kwargs):
                    runner.stage, runner.assertion = stage, assertion

                with mock.patch.object(runner, "_expect_refusal", side_effect=refuse), \
                     mock.patch.object(self.executor, "run", side_effect=fail_tls), \
                     self.assertRaises(acceptance.AcceptanceError) as caught:
                    runner._guarded_preparation()
                self.assertEqual(observed, [30])
                self.assertEqual(caught.exception.returncode, 37)
                self.assertEqual(runner.assertion, "coturn_mount")

    def assert_dependency_snapshot(self, snapshot, expected, *, returncode=37):
        AcceptanceRunnerTests.reset_install_state(self)
        (self.workspace / "infrastructure/deploy/nginx/concordvoice.rendered.conf").unlink(missing_ok=True)
        self.executor = _OwnedExecutor(self.workspace)
        self.executor.public_bundle = self.executor.attested = True
        self.executor.nginx_test = ["nginx", "-t"]
        self.executor.fail_startup = True
        self.executor.startup_stdout = self.DEPENDENCY_MARKER + "\nPRIVATE_DEPENDENCY_OUTPUT"
        self.executor.startup_returncode = returncode
        self.executor.dependency_snapshot_result = snapshot

        errors = []
        run = acceptance.AcceptanceRunner.run

        def observe_failure(runner):
            try:
                return run(runner)
            except acceptance.AcceptanceError as error:
                errors.append((error.code, error.returncode))
                raise

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(acceptance.AcceptanceRunner, "run", observe_failure), \
             mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            self.assertEqual(self.invoke_bundle(), 1)
        self.assertEqual(errors, [("COMMAND_FAILED", returncode)])
        primary = "startup_dependencies" if returncode != 124 else "startup_timeout"
        failed = [expected, primary] if expected is not None else [primary]
        record = self.record()
        checks = [{"stage": "observe", "assertion": assertion,
                   "status": "FAIL", "code": "COMMAND_FAILED"} for assertion in failed]
        self.assertEqual([row for row in record["checks"] if row["status"] == "FAIL"], checks)
        self.assertEqual(record["checks"][-len(checks):], checks)
        self.assertEqual([event for event in self.executor.events if event[0] == "startup-diagnostic"],
                         [("startup-diagnostic", "dependencies", 8)] if snapshot is not None else [])
        serialized = json.dumps(record) + stdout.getvalue() + stderr.getvalue()
        for value in (self.executor.failure_sentinel, "PRIVATE_DEPENDENCY_OUTPUT",
                      self.executor.identity_project, "concordvoice-postgres", "1" * 64, "192.0.2.76"):
            self.assertNotIn(value, serialized)
        return record

    @staticmethod
    def dependency_row(service, index, *, state="running", health="healthy"):
        return {"id": str(index) * 64, "name": f"concordvoice-{service}", "project": PROJECT,
                "service": service, "state": state, "health": health}

    def test_attested_dependency_failure_retains_one_fixed_owned_snapshot(self):
        self.make_bundle()
        postgres = self.dependency_row("postgres", 1)
        redis = self.dependency_row("redis", 2)
        nats = self.dependency_row("nats", 3)
        minio = self.dependency_row("minio", 4, health="none")
        cases = (
            ([], "startup_dependencies_absent"),
            ([minio], "startup_dependencies_absent"),
            ([postgres, minio], "startup_dependencies_partial"),
            ([redis, nats, postgres, minio], None),
            ([postgres | {"health": "unhealthy"}, redis, nats], "startup_dependencies_postgres_not_ready"),
            ([postgres, redis | {"state": "exited", "health": ""}], "startup_dependencies_redis_not_ready"),
            ([postgres, redis, nats | {"health": "starting"}], "startup_dependencies_nats_not_ready"),
            ([postgres | {"state": "created", "health": ""}, redis | {"health": "starting"}],
             "startup_dependencies_multiple_not_ready"),
        )
        for rows, expected in cases:
            with self.subTest(expected=expected, rows=len(rows)):
                self.assert_dependency_snapshot(
                    acceptance.CommandResult(0, "".join(json.dumps(row) + "\n" for row in rows), ""), expected)

    def test_attested_dependency_snapshot_rejects_unavailable_or_unowned_evidence(self):
        self.make_bundle()
        postgres = self.dependency_row("postgres", 1)
        row = json.dumps(postgres)
        malformed = {
            "malformed line": row + "\nPRIVATE_DEPENDENCY_OUTPUT",
            "unexpected field": json.dumps(postgres | {"address": "192.0.2.76"}),
            "duplicate field": '{"state":"running",' + row[1:],
            "duplicate service": row + "\n" + json.dumps(postgres | {"id": "2" * 64}),
            "duplicate ID": row + "\n" + json.dumps(self.dependency_row("redis", 1)),
            "foreign project": json.dumps(postgres | {"project": "foreign"}),
            "foreign name": json.dumps(postgres | {"name": "foreign-postgres"}),
            "foreign service": json.dumps(self.dependency_row("foreign", 1)),
            "short ID": json.dumps(postgres | {"id": "1" * 12}),
            "unknown state": json.dumps(postgres | {"state": "unknown"}),
            "missing running health": json.dumps(postgres | {"health": ""}),
            "dependency with no healthcheck": json.dumps(postgres | {"health": "none"}),
            "unknown health": json.dumps(postgres | {"health": "unknown"}),
            "array": json.dumps([postgres]),
            "too many rows": "\n".join([row] * 8),
            "excess bytes": "é" * 4097 + "\n" + row,
        }
        cases = {name: acceptance.CommandResult(0, body, "") for name, body in malformed.items()}
        cases.update({
            "stderr on success": acceptance.CommandResult(0, row, "PRIVATE_DEPENDENCY_OUTPUT"),
            "command failure": acceptance.CommandResult(1, row, "PRIVATE_DEPENDENCY_OUTPUT"),
            "returned timeout": acceptance.CommandResult(124, row, ""),
            "raised timeout": acceptance.AcceptanceError("COMMAND_FAILED", 124),
        })
        for label, snapshot in cases.items():
            with self.subTest(label=label):
                self.assert_dependency_snapshot(snapshot, "startup_dependencies_diag_unavailable")

    def test_attested_dependency_startup_timeout_keeps_existing_evidence_without_probe(self):
        self.make_bundle()
        self.assert_dependency_snapshot(None, "startup_dependencies", returncode=124)

    def test_dependency_snapshot_is_attested_observe_failure_evidence_only(self):
        self.make_bundle()
        record = self.assert_dependency_snapshot(acceptance.CommandResult(0, "", ""),
                                                 "startup_dependencies_absent")
        row = record["checks"][-2]
        for change in ({"stage": "lifecycle"}, {"status": "PASS"}, {"code": "OK"}):
            with self.subTest(change=change), self.assertRaisesRegex(acceptance.AcceptanceError, "EVIDENCE_INVALID"):
                acceptance._validate_evidence(record | {"checks": [row | change]})
        legacy = {
            "schema": 1, "candidate_sha": "a" * 40, "run_id": "702", "runner_os": "ubuntu-24.04",
            "tool_versions": record["tool_versions"], "local_only": True, "checks": [row],
            "public_checks": "UNVERIFIED",
        }
        with self.assertRaisesRegex(acceptance.AcceptanceError, "EVIDENCE_INVALID"):
            acceptance._validate_evidence(legacy)

    def assert_installer_diagnostic(self, install, assertion, *, preflight=None):
        AcceptanceRunnerTests.reset_install_state(self)
        self.executor = _OwnedExecutor(self.workspace)
        self.executor.public_bundle = True
        self.executor.valid_installer_result = install
        self.executor.installer_preflight_result = preflight
        errors = []
        run = acceptance.AcceptanceRunner.run

        def observe_failure(runner):
            try:
                return run(runner)
            except acceptance.AcceptanceError as error:
                errors.append((error.code, error.returncode))
                raise

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(acceptance.AcceptanceRunner, "run", observe_failure), \
             mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            self.assertEqual(self.invoke_bundle(), 1)
        self.assertEqual(errors, [("COMMAND_FAILED", install.returncode)])
        record = self.record()
        self.assertEqual(record["schema"], "selfhost-bundle-acceptance/v3")
        self.assertEqual([check for check in record["checks"] if check["status"] == "FAIL"],
                         [{"stage": "render", "assertion": assertion,
                           "status": "FAIL", "code": "COMMAND_FAILED"}])
        self.assertIn({"stage": "render", "assertion": "evidence_safety",
                       "status": "PASS", "code": "OK"}, record["checks"])
        serialized = json.dumps(record) + stdout.getvalue() + stderr.getvalue()
        self.assertNotIn("PRIVATE_INSTALLER_FAILURE_CANARY", serialized)
        self.assertNotIn(str(self.workspace), serialized)
        self.assertFalse((self.workspace / ".env").exists())
        self.assertFalse(any(event[0] in {"installer-valid", "installer-rerun", "wrapper",
                                         "provision-log", "provision-tls"}
                             for event in self.executor.events))
        installer_calls = [call[2:] for call in self.executor.calls
                           if len(call) > 1 and call[0] == "bash" and Path(call[1]).name == "install-selfhost.sh"]
        self.assertEqual(len(installer_calls), 2 + (preflight is not None))
        self.assertEqual(installer_calls[1][0], "--env-file")
        self.assertEqual(Path(installer_calls[1][1]).name, "literal-private.answers")
        if preflight is not None:
            self.assertEqual(installer_calls[-1], ["--preflight-only", "--json"])
            observed = [event[1] for event in self.executor.events if event[0] == "installer-preflight"]
            self.assertEqual(observed, [30])

    @staticmethod
    def installer_preflight_report(*failed):
        names = ("os", "docker", "resources", "logrotate", "nats", "ports")
        return {"schema": 1, "ok": not failed,
                "checks": [{"name": name, "ok": name not in failed} for name in names]}

    def test_attested_installer_reports_returned_and_raised_timeouts_without_probe(self):
        self.make_bundle()
        result = acceptance.CommandResult(124, "PRIVATE_INSTALLER_FAILURE_CANARY",
                                          InstallerFailureEvidenceTests.GUARDS[0][0])
        self.assert_installer_diagnostic(result, "installer_timeout")
        self.assert_installer_diagnostic(acceptance.AcceptanceError("COMMAND_FAILED", 124),
                                         "installer_timeout")

    def test_attested_installer_preserves_each_exact_guard_without_probe(self):
        self.make_bundle()
        for diagnostic, assertion in InstallerFailureEvidenceTests.GUARDS:
            with self.subTest(assertion=assertion):
                result = acceptance.CommandResult(2, "PRIVATE_INSTALLER_FAILURE_CANARY", diagnostic)
                self.assert_installer_diagnostic(result, assertion)

    def test_attested_installer_classifies_only_a_single_preflight_failure(self):
        self.make_bundle()
        raw = "PRIVATE_INSTALLER_FAILURE_CANARY"
        result = acceptance.CommandResult(37, raw, raw)
        for name in ("os", "docker", "resources", "logrotate", "nats", "ports"):
            with self.subTest(name=name):
                doctor = acceptance.CommandResult(2, json.dumps(self.installer_preflight_report(name)), raw)
                self.assert_installer_diagnostic(result, f"installer_preflight_{name}", preflight=doctor)

    def test_previous_installer_still_reports_its_five_preflight_checks(self):
        report = self.installer_preflight_report("ports")
        report["checks"] = [check for check in report["checks"] if check["name"] != "nats"]
        result = acceptance.CommandResult(2, json.dumps(report), "")
        self.assertEqual(acceptance._installer_preflight_failure_context(result), "installer_preflight_ports")

    def test_attested_installer_preserves_generic_failure_when_preflight_has_no_valid_signal(self):
        self.make_bundle()
        raw = "PRIVATE_INSTALLER_FAILURE_CANARY"
        result = acceptance.CommandResult(37, raw, raw)
        report = self.installer_preflight_report("docker")
        ports_report = self.installer_preflight_report("ports")
        valid = json.dumps(report)
        invalid = (
            ("unknown name", json.dumps(ports_report | {
                "checks": [*ports_report["checks"][:-1], {"name": raw, "ok": False}]})),
            ("missing check", json.dumps(report | {"checks": report["checks"][:-1]})),
            ("duplicate name", json.dumps(report | {"checks": [*report["checks"][:-1], report["checks"][0]]})),
            ("reordered checks", json.dumps(report | {"checks": list(reversed(report["checks"]))})),
            ("non-boolean check", json.dumps(report | {
                "checks": [*report["checks"][:4], {"name": "ports", "ok": 0}]})),
            ("extra detail", json.dumps(report | {"detail": raw})),
            ("bad schema", json.dumps(report | {"schema": True})),
            ("duplicate field", '{"schema":1,' + valid[1:]),
            ("inconsistent status", json.dumps(report | {"ok": True})),
            ("multiple failures", json.dumps(self.installer_preflight_report("docker", "ports"))),
            ("all checks passed", json.dumps(self.installer_preflight_report() | {"ok": False})),
            ("too long", " " * 513 + valid),
            ("malformed", raw),
        )
        for label, body in invalid:
            with self.subTest(label=label):
                self.assert_installer_diagnostic(result, "port_posture",
                                                 preflight=acceptance.CommandResult(2, body, raw))
        for failure in (acceptance.CommandResult(124, valid, raw), acceptance.CommandResult(0, valid, raw),
                        acceptance.AcceptanceError("COMMAND_FAILED", 124)):
            with self.subTest(preflight_code=failure.returncode):
                self.assert_installer_diagnostic(result, "port_posture", preflight=failure)

    def test_installer_diagnostic_rows_are_attested_failures_only(self):
        self.make_bundle()
        self.assert_installer_diagnostic(acceptance.CommandResult(124, "", ""), "installer_timeout")
        record = self.record()
        row = record["checks"][-1]
        for change in ({"stage": "observe"}, {"status": "PASS"}, {"code": "OK"}):
            with self.subTest(change=change), self.assertRaisesRegex(acceptance.AcceptanceError, "EVIDENCE_INVALID"):
                acceptance._validate_evidence(record | {"checks": [row | change]})
        legacy = {
            "schema": 1, "candidate_sha": "a" * 40, "run_id": "702", "runner_os": "ubuntu-24.04",
            "tool_versions": record["tool_versions"], "local_only": True, "checks": [row],
            "public_checks": "UNVERIFIED",
        }
        with self.assertRaisesRegex(acceptance.AcceptanceError, "EVIDENCE_INVALID"):
            acceptance._validate_evidence(legacy)

    def test_attested_initial_media_timeout_retains_owned_state_within_deadline(self):
        self.make_bundle()
        self.executor.fail_startup = True
        self.executor.startup_returncode = 124
        self.executor.startup_stdout = "voice-enforcement-rollout: waiting for media-plane liveness\nPRIVATE_STARTUP_OUTPUT"
        self.executor.startup_phase = "startup_mp_liveness"
        self.executor.startup_inspect_result = acceptance.CommandResult(
            0, json.dumps(MediaLaunchFailureEvidenceTests.projection()), "")
        self.executor.startup_logs_result = acceptance.CommandResult(0, "PRIVATE_MEDIA_LOG", "")
        clock = 10.0
        original_run = self.executor.run
        observed = []
        errors = []
        original_runner = acceptance.AcceptanceRunner.run

        def timed_run(argv, *, timeout, input_text=None):
            nonlocal clock
            self.assertLess(clock, 9010, "no command may start after the shared deadline")
            self.assertLessEqual(timeout, 9010 - clock, "no command may extend the shared deadline")
            result = original_run(argv, timeout=timeout, input_text=input_text)
            if argv[0] == "bash" and argv[-1] == "up" and timeout > 180:
                observed.append(("startup", timeout))
                clock += timeout
            elif argv[:3] == ["docker", "inspect", "--type"] and argv[-1] == "concordvoice-media-plane":
                observed.append(("inspect", timeout))
                clock += timeout
            elif argv[:2] == ["docker", "logs"]:
                observed.append(("logs", timeout))
                clock += timeout
            return result

        def observe_failure(runner):
            try:
                return original_runner(runner)
            except acceptance.AcceptanceError as error:
                errors.append((error.code, error.returncode))
                raise

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(acceptance.time, "monotonic", side_effect=lambda: clock), \
             mock.patch.object(self.executor, "run", side_effect=timed_run), \
             mock.patch.object(acceptance.AcceptanceRunner, "run", observe_failure), \
             mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            self.assertEqual(self.invoke_bundle(), 1)
        self.assertEqual(observed, [("startup", 8680), ("inspect", 150), ("logs", 150)],
                         "attested initial startup must reserve 320 seconds for owned media diagnostics")
        self.assertEqual(errors, [("COMMAND_FAILED", 124)])
        record = self.record()
        self.assertEqual([check["assertion"] for check in record["checks"] if check["status"] == "FAIL"],
                         ["startup_mp_liveness", "startup_mp_created", "startup_timeout"])
        self.assertEqual(record["checks"][-1]["code"], "COMMAND_FAILED")
        self.assertEqual([event for event in self.executor.events if event[0] == "startup-diagnostic"],
                         [("startup-diagnostic", "inspect"), ("startup-diagnostic", "logs")])
        inspect = [call for call in self.executor.calls
                   if call[:3] == ["docker", "inspect", "--type"]
                   and call[-1] == "concordvoice-media-plane"]
        self.assertEqual(len(inspect), 1)
        self.assertEqual(inspect[0][-1], "concordvoice-media-plane")
        for private in ("PRIVATE_STARTUP_OUTPUT", "PRIVATE_MEDIA_LOG", self.executor.failure_sentinel):
            self.assertNotIn(private, json.dumps(record) + stdout.getvalue() + stderr.getvalue())
        self.assertLessEqual(clock, 9010)

    def test_attested_startups_share_the_longer_budget(self):
        self.make_bundle()
        clock = 10.0
        startup_budgets = []
        original_run = self.executor.run

        def timed_run(argv, *, timeout, input_text=None):
            nonlocal clock
            result = original_run(argv, timeout=timeout, input_text=input_text)
            if argv[0] == "bash" and argv[-1] == "up" and timeout > 180:
                startup_budgets.append(timeout)
                clock += 3600
            return result

        with mock.patch.object(acceptance.time, "monotonic", side_effect=lambda: clock), \
             mock.patch.object(self.executor, "run", side_effect=timed_run):
            self.assertNotEqual(self.invoke_bundle(), 0)
        self.assertEqual(startup_budgets, [8680, 5400, 1800])
        self.assertTrue(any(row["assertion"] == "startup_timeout" and row["status"] == "FAIL"
                            for row in self.record()["checks"]))
        self.assertEqual([timeout for verb, timeout in self.executor.wrapper_timeouts
                          if verb in {"stop", "down"}], [360, 360])

    def test_attested_valid_install_clips_its_timeout_to_the_shared_remaining_budget(self):
        self.make_bundle()
        clock = 10.0
        run = self.executor.run

        def consume_budget(argv, *, timeout, input_text=None):
            nonlocal clock
            result = run(argv, timeout=timeout, input_text=input_text)
            if Path(argv[-1]).name == "invalid.answers":
                clock += 9000 - 45
            return result

        with mock.patch.object(acceptance.time, "monotonic", side_effect=lambda: clock), \
             mock.patch.object(self.executor, "run", side_effect=consume_budget):
            self.assertEqual(self.invoke_bundle(), 0)
        self.assertEqual(self.executor.installer_timeouts, [
            ("invalid.answers", 30), ("literal-private.answers", 45), ("literal-private.answers", 30),
        ])

    def test_legacy_source_and_mirror_keep_the_default_installer_timeout(self):
        for identity in (None, {"schema": "selfhost-bundle-identity/v1"}):
            with self.subTest(profile=identity):
                AcceptanceRunnerTests.reset_install_state(self)
                self.executor = _OwnedExecutor(self.workspace)
                runner = acceptance.AcceptanceRunner(self.executor, self.workspace, self.evidence)
                runner.bundle_identity = identity
                with tempfile.TemporaryDirectory(dir=self.workspace) as scratch:
                    runner.scratch = SimpleNamespace(name=scratch)
                    runner._installer()
                self.assertEqual(self.executor.installer_timeouts, [
                    ("invalid.answers", 30), ("literal-private.answers", 30), ("literal-private.answers", 30),
                ])

    def test_attested_bundle_runs_lifecycle_and_emits_distinct_run_identities(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(), 0)
        self.assertEqual(self.executor.installer_timeouts, [
            ("invalid.answers", 30), ("literal-private.answers", 180), ("literal-private.answers", 30),
        ])
        record = self.record()
        claims = {key: value for key, value in self.identity.items()
                  if key != "schema" and not key.endswith("_path")}
        self.assertEqual(record, {
            **claims, "schema": "selfhost-bundle-acceptance/v3", "runner_os": "ubuntu-24.04",
            "tool_versions": {"docker": "29.8.2", "compose": "2.33.1"}, "local_only": True,
            "checks": record["checks"], "public_checks": "UNVERIFIED",
        })
        self.assertEqual(Counter((row["stage"], row["assertion"]) for row in record["checks"]), self.REQUIRED)
        self.assertTrue(all(row["status"] == "PASS" and row["code"] == "OK" for row in record["checks"]))
        self.assertFalse(any(call and call[0] == "git" for call in self.executor.calls))
        self.assertEqual([event[1] for event in self.executor.events if event[0] == "nginx-config-test"],
                         [("sudo", "-n", "nginx", "-t")])
        self.assertEqual([event[1] for event in self.executor.events if event[0] == "public-cert-read"],
                         [("sudo", "-n", "openssl", "x509", "-in", _OwnedExecutor.LOCAL_CERT_SOURCE,
                           "-outform", "PEM")])
        trust_copy = self.executor.trust_copy
        self.assertIsNotNone(trust_copy)
        trust_path = str(trust_copy)
        https_probes = [call for call in self.executor.calls if "--cacert" in call]
        self.assertEqual(len(https_probes), 3)
        for call in https_probes:
            self.assertEqual(call[0], "curl")
            self.assertEqual(call[call.index("--cacert") + 1], trust_path)
        self.assertIn(["openssl", "x509", "-in", trust_path, "-noout", "-fingerprint", "-sha256"],
                      self.executor.calls)
        turn_probe, = [call for call in self.executor.calls if "s_client" in call]
        self.assertEqual(turn_probe[0], "openssl")
        self.assertEqual(turn_probe[turn_probe.index("-CAfile") + 1], trust_path)
        self.assertFalse(trust_copy.exists())
        receipt = json.dumps(record)
        self.assertNotIn(trust_path, receipt)
        self.assertNotIn("BEGIN CERTIFICATE", receipt)
        self.assertNotIn(_OwnedExecutor.ATTESTED_MEDIA_READY["nodeBootId"], receipt)

    def test_attested_bundle_refuses_a_nonproductive_or_unexpected_media_ready_response(self):
        valid = _OwnedExecutor.ATTESTED_MEDIA_READY
        cases = (
            {"ready": True, "voiceEnforcementProtocol": 3},
            valid | {"voiceEnforcementProtocol": 3},
            valid | {"voiceEnforcementProtocol": 4.0},
            valid | {"ready": False},
            valid | {"voiceEnforcementTransportOK": False},
            valid | {"voiceEnforcementAdmissionGranted": False},
            valid | {"nodeBootId": 7},
            {key: value for key, value in valid.items() if key != "nodeBootId"},
            valid | {"colour": "blue"},
        )
        for index, payload in enumerate(cases):
            with self.subTest(case=index):
                self.setUp()
                self.make_bundle(version="0.4.1-beta.1")
                self.executor.attested_media_ready = payload
                output = io.StringIO()
                with mock.patch("sys.stdout", output):
                    self.assertEqual(self.invoke_bundle(), 1)
                record = self.record()
                self.assertEqual(record["checks"][-1], {"stage": "observe", "assertion": "local_only",
                                                       "status": "FAIL", "code": "ROUTE_INVALID"})
                self.assertEqual([event[1] for event in self.executor.events if event[0] == "route"],
                                 ["control-local", "control-ready", "media-local", "media-ready"])
                self.assertNotIn(valid["nodeBootId"], output.getvalue() + json.dumps(record))

    def test_attested_bundle_requires_one_bounded_certificate_before_https(self):
        oversized = "-----BEGIN CERTIFICATE-----\n" + ("A" * 64 + "\n") * 260 + "-----END CERTIFICATE-----\n"
        for output in ("UNEXPECTED_PRIVATE_CERT_READ_OUTPUT", _OwnedExecutor.LOCAL_CERT_PEM * 2, oversized):
            with self.subTest(size=len(output)):
                self.setUp()
                self.make_bundle()
                self.executor.local_cert_pem = output
                stdout = io.StringIO()
                with mock.patch("sys.stdout", stdout):
                    self.assertEqual(self.invoke_bundle(), 1)
                record = self.record()
                self.assertEqual(record["checks"][-1], {"stage": "observe", "assertion": "served_tls_leaf",
                                                       "status": "FAIL", "code": "TLS_LEAF_INVALID"})
                self.assertFalse(any("--cacert" in call or "s_client" in call for call in self.executor.calls))
                self.assertNotIn(output, stdout.getvalue() + json.dumps(record))

    def test_attested_bundle_requires_the_served_turn_leaf_to_match_the_trust_copy(self):
        self.make_bundle()
        self.executor.served_leaf_mismatch = True
        self.assertEqual(self.invoke_bundle(), 1)
        self.assertEqual(self.record()["checks"][-1], {"stage": "observe", "assertion": "served_tls_leaf",
                                                      "status": "FAIL", "code": "TLS_LEAF_INVALID"})
        fingerprints = [event[1] for event in self.executor.events if event[0] == "leaf-fingerprint"]
        self.assertEqual(fingerprints, ["source", "served"])

    def test_attested_bundle_preserves_receipt_for_blocked_host_packages(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(blocked=True), 0)
        record = self.record()
        self.assertEqual(record["schema"], "selfhost-bundle-acceptance/v3")
        self.assertEqual(record["acceptance_run_attempt"], 2)
        self.assertEqual(record["checks"], [{"stage": "host", "assertion": "host_floors",
                                            "status": "BLOCKED", "code": "HOST_PREREQUISITES_FAILED"}])
        self.assertEqual(self.executor.calls, [])

    def test_beta_bundle_preserves_full_identity_in_success_receipt(self):
        self.make_bundle(version="0.4.1-beta.1")
        self.assertEqual(self.invoke_bundle(), 0)
        record = acceptance.validate_attested_success(self.record())
        self.assertEqual((record["version"], record["tag"]), ("0.4.1-beta.1", "v0.4.1-beta.1"))

    def test_attested_success_requires_complete_lifecycle_evidence(self):
        self.make_bundle()
        self.assertEqual(self.invoke_bundle(), 0)
        record = self.record()
        self.assertEqual(acceptance.validate_attested_success(record), record)

        for stage, assertion in (("observe", "served_tls_leaf"),
                                 ("lifecycle", "data_survives_restart"),
                                 ("privacy", "evidence_safety")):
            with self.subTest(stage=stage, assertion=assertion):
                checks = list(record["checks"])
                index = next(index for index, row in enumerate(checks)
                             if (row["stage"], row["assertion"]) == (stage, assertion))
                checks.pop(index)
                incomplete = {**record, "checks": checks}
                self.assertEqual(acceptance._validate_evidence(incomplete), incomplete)
                with self.assertRaises(acceptance.AcceptanceError) as rejected:
                    acceptance.validate_attested_success(incomplete)
                self.assertEqual(rejected.exception.code, "EVIDENCE_INVALID")

    def test_attested_bundle_refuses_each_detached_artifact_digest_drift(self):
        for key in ("archive_path", "manifest_path", "sums_path", "sbom_path"):
            with self.subTest(artifact=key):
                self.setUp()
                self.make_bundle()
                artifact = Path(self.identity[key])
                artifact.write_bytes(artifact.read_bytes() + b"\n")
                self.assert_attested_admission_failure("BUNDLE_IDENTITY_INVALID")

    def test_attested_bundle_refuses_inconsistent_identity_and_payload(self):
        for case in ("wrong-source", "wrong-tag", "wrong-asset-name", "wrong-sums", "changed-payload", "bool-attempt"):
            with self.subTest(case=case):
                self.setUp()
                self.make_bundle()
                if case == "wrong-source":
                    self.identity["source_sha"] = "c" * 40
                elif case == "wrong-tag":
                    self.identity["tag"] = "v1.2.4"
                elif case == "wrong-asset-name":
                    renamed = self.root / "renamed.cdx.json"
                    self.sbom.rename(renamed)
                    self.identity["sbom_path"] = str(renamed)
                elif case == "wrong-sums":
                    replacement = self.sums.read_bytes().replace(self.archive.name.encode(), b"another-archive")
                    self.sums.write_bytes(replacement)
                    self.identity["sums_sha256"] = hashlib.sha256(replacement).hexdigest()
                elif case == "changed-payload":
                    (self.workspace / "services/media-plane/Dockerfile").write_text("changed fixture\n")
                elif case == "bool-attempt":
                    self.identity["build_run_attempt"] = True
                self.save_identity()
                self.assert_attested_admission_failure("BUNDLE_IDENTITY_INVALID")

    def test_attested_bundle_refuses_mismatched_protected_hosted_context(self):
        for changes in ({"GITHUB_REPOSITORY": "untrusted/fixture"}, {"GITHUB_REF_PROTECTED": "false"},
                        {"GITHUB_REF": "refs/heads/feature"}, {"GITHUB_REF_NAME": "feature"},
                        {"GITHUB_SHA": "b" * 40}, {"GITHUB_RUN_ID": "701"}, {"GITHUB_RUN_ATTEMPT": "1"},
                        AcceptanceRunnerTests.BLACKSMITH_PROFILE):
            with self.subTest(changes=changes):
                self.setUp()
                self.make_bundle()
                self.assert_attested_admission_failure("HOST_FLOOR_INVALID", changes)

    def assert_attested_admission_failure(self, code, changes=None):
        self.assertEqual(self.invoke_bundle(env_changes=changes), 1)
        record = self.record()
        self.assertNotEqual(record["schema"], "selfhost-bundle-acceptance/v3")
        self.assertEqual(record["checks"], [{"stage": "host", "assertion": "host_floors",
                                            "status": "FAIL", "code": code}])
        self.assertEqual(self.executor.calls, [])
        self.assert_before_preparation()



class _UpgradeTranscriptExecutor:
    """Answers the upgrade lane's commands and records one key per call (#220)."""

    COUNTS = "2|1|5|1"
    MARKER = "owner-password-in-secret-file"
    OWNER = "9" * 64
    APP = "7" * 64

    def __init__(self, test):
        self.test = test
        self.calls: list[list[str]] = []
        self.inputs: list[str | None] = []
        self.keys: list[tuple] = []
        self.switched = False
        self.rolled_back = False
        self.secrets_ready = False
        self.ups_after_switch = 0
        self.migration_reads = 0
        self.variant: str | None = None

    @staticmethod
    def _result(returncode=0, stdout="", stderr=""):
        return acceptance.CommandResult(returncode, stdout, stderr)

    def key(self, argv, input_text):
        text = " ".join(argv) + " " + (input_text or "")
        wrapper = [i for i, part in enumerate(argv) if part.endswith("/infrastructure/deploy/concord-selfhost")]
        if wrapper:
            rest = ["<backup>" if part == str(self.test.backup_root)
                    else "<archive>" if part == str(self.test.backup_root / self.test.ARCHIVE) else part
                    for part in argv[wrapper[0] + 1:]]
            return ("sudo-wrapper" if argv[0] == "sudo" else "wrapper", *rest)
        if any(part.endswith("/selfhost-nats-credentials.sh") for part in argv):
            helper = str(self.test.install_root / acceptance._NATS_CREDENTIALS_HELPER)
            env_file = str(self.test.install_root / acceptance._INSTALL_ENV_NAME)
            if argv == ["sudo", "-n", "bash", helper, "ensure", env_file]:
                return ("nats-ensure", "sudo")
            if argv == ["bash", helper, "verify", env_file]:
                return ("nats-verify",)
            raise AssertionError("unexpected provisioning order, path or operator")
        if "init-secrets" in argv:
            return ("init-secrets", argv[0])
        if argv[0] == "install":
            return ("copy-env",)
        if argv[0] == "mv":
            return ("mv", Path(argv[3]).name, Path(argv[4]).name)
        if argv[:3] == ["sudo", "-n", "stat"]:
            return ("secret-stat",)
        if argv[0] == "mkdir":
            return ("mkdir",)
        if argv[0] == "stat":
            return ("nats-stat",)
        if argv[:3] == ["docker", "volume", "ls"]:
            return ("volume-ls",)
        if argv[:2] == ["docker", "start"]:
            return ("docker-start", argv[2])
        if argv[:2] == ["docker", "run"]:
            return ("nats-save",) if argv[-1] == acceptance._UPGRADE_NATS_SAVE else ("nats-load",)
        for marker, name in (("selfhost_acceptance_ddl_probe", "ddl-probe"), ("rolname ~", "runtime-roles"),
                             ("pg_roles", "role-attributes"),
                             ("schema_migrations", "migrations"), ("count(*)", "counts"),
                             ("INSERT INTO users", "seed")):
            if marker in text:
                return (name,)
        raise AssertionError(f"upgrade transcript sent an unmodeled command: {argv!r}")

    def run(self, argv, timeout, input_text=None):
        argv = list(argv)
        if argv[:3] == ["sudo", "-n", "/usr/bin/python3"]:
            argv = ["sudo", "-n", *argv[7:]]
        self.calls.append(argv)
        self.inputs.append(input_text)
        key = self.key(argv, input_text)
        self.keys.append(key)
        install = self.test.install_root
        if (self.variant in ("switch-stop-refused", "switch-stop-timeout") and key == ("wrapper", "stop")
                and self.keys.count(("wrapper", "stop")) == 2):
            if self.variant == "switch-stop-timeout":
                return self._result(124, "", "PRIVATE_SWITCH_SENTINEL\n")
            return self._result(1, "", "PRIVATE_SWITCH_SENTINEL\nvoice-enforcement-rollout: refused\n")
        if self.variant == "switch-stop-undecodable" and key == ("wrapper", "stop") \
                and self.keys.count(("wrapper", "stop")) == 2:
            raise acceptance.AcceptanceError("COMMAND_FAILED", 127) from UnicodeDecodeError(
                "utf-8", b"PRIVATE_SWITCH_SENTINEL\xff", 23, 24, "invalid start byte")
        if self.variant == "switch-copy-launch-denied" and key == ("copy-env",):
            raise acceptance.AcceptanceError("COMMAND_FAILED", 127) from PermissionError(
                13, "Permission denied", "PRIVATE_SWITCH_SENTINEL")
        if self.variant == "switch-copy-denied" and key == ("copy-env",):
            return self._result(1, "", "install: cannot open 'PRIVATE_SWITCH_SENTINEL/.env' for reading: "
                                       "Permission denied\n")
        if key[0] == "mv" and self.variant in ("switch-move-prior-busy", "switch-move-candidate-timeout"):
            moves = sum(1 for seen in self.keys if seen[0] == "mv")
            if self.variant == "switch-move-prior-busy" and moves == 1:
                return self._result(1, "", "mv: cannot move 'PRIVATE_SWITCH_SENTINEL' to 'prior': "
                                           "Device or resource busy\n")
            if self.variant == "switch-move-candidate-timeout" and moves == 2:
                return self._result(124, "", "PRIVATE_SWITCH_SENTINEL\n")
        if key[0] in ("nats-ensure", "nats-verify"):
            if self.variant == key[0]:
                return self._result(1, "", "PRIVATE_BROKER_SENTINEL")
            return self._result()
        if key == ("wrapper", "up"):
            if not self.switched:
                return self._result(stdout="up completed")
            if not self.secrets_ready:
                return self._result(1, "", "selfhost-db-roles: the database owner password has not been "
                                           "moved to its secret files\n")
            self.ups_after_switch += 1
            state = "updated" if self.ups_after_switch == 1 or self.variant == "rerun-updated" else "unchanged"
            return self._result(0, "up completed\n", f"selfhost-db-roles: login {state}\n")
        if key == ("wrapper", "backup", "--out", "<backup>", "--json"):
            self.test.backup_root.mkdir(mode=0o700)
            (self.test.backup_root / self.test.ARCHIVE).write_bytes(b"owned backup fixture")
            return self._result(stdout=json.dumps({"schema": 1, "ok": True, "archive": self.test.ARCHIVE}) + "\n")
        if key == ("copy-env",):
            if argv != ["install", "-m", "0600", "--", str(install / ".env"), str(self.test.candidate_tree / ".env")]:
                raise AssertionError("environment copy is not the runbook form")
            (self.test.candidate_tree / ".env").write_bytes((install / ".env").read_bytes())
            (self.test.candidate_tree / ".env").chmod(0o600)
            return self._result()
        if key[0] == "mv":
            if argv[1:3] != ["-T", "--"]:
                raise AssertionError("tree moves must use mv -T --")
            os.rename(argv[3], argv[4])
            if argv[4] == str(install):
                self.rolled_back = self.switched
                self.switched = True
            return self._result()
        if key == ("mkdir",):
            if argv != ["mkdir", "-m", "0700", "--", str(self.test.rollback_root)]:
                raise AssertionError("rollback directory is not created 0700")
            self.test.rollback_root.mkdir(mode=0o700)
            return self._result()
        if key == ("volume-ls",):
            listed = {"volume-none": "", "volume-two": "concord-selfhost-100_nats-data\nother_nats-data\n"}
            return self._result(stdout=listed.get(self.variant, "concord-selfhost-100_nats-data\n"))
        if key == ("nats-stat",):
            return self._result(stdout="600\n")
        if key == ("wrapper", "db-roles-rollback", "--confirm"):
            line = "rollback refused" if self.variant == "rollback-refused" else acceptance._UPGRADE_ROLLBACK_LINE
            (install / ".env").write_bytes((install / ".env.pre-db-roles").read_bytes())
            return self._result(0, "", line + "\n")
        if key == ("runtime-roles",):
            return self._result(stdout=("1" if self.variant == "roles-left" else "0") + "\n")
        if key[0] == "init-secrets":
            env = install / ".env"
            original = env.read_bytes()
            # As the helper: only a `.env` that still holds the owner password is kept.
            if f"POSTGRES_PASSWORD={acceptance._DB_ROLES_MARKER}\n" not in original.decode():
                (install / ".env.pre-db-roles").write_bytes(original)
                (install / ".env.pre-db-roles").chmod(0o600)
            lines = [line for line in original.decode().splitlines() if not line.startswith(("POSTGRES_PASSWORD=", "POSTGRES_APP_PASSWORD="))]
            marker = "WRONG" if self.variant == "env-no-marker" else self.MARKER
            env.write_text("\n".join(lines + [f"POSTGRES_PASSWORD={marker}", f"POSTGRES_APP_PASSWORD={self.APP}"])
                           + "\n", encoding="utf-8")
            self.secrets_ready = True
            return self._result(0, "", "selfhost-db-roles: owner-password and owner-pgpass ready\n")
        if key == ("counts",):
            drift = self.variant == "counts-drift" and self.switched
            if self.variant == "seed-missing" and not self.switched:
                return self._result(stdout="2|1|5|0\n")
            return self._result(stdout=("2|1|4|1" if drift else self.COUNTS) + "\n")
        if key == ("migrations",):
            if not self.switched or self.rolled_back:
                return self._result(stdout="219|f\n")
            self.migration_reads += 1
            changed = self.variant == "migrations-change" and self.migration_reads > 1
            return self._result(stdout=("222|f" if changed else "221|f") + "\n")
        if key == ("role-attributes",):
            return self._result(stdout="f|f|f|f|f|t\n")
        if key == ("ddl-probe",):
            return self._result(1, "", "ERROR:  42501: permission denied for schema public\n")
        if key == ("secret-stat",):
            mode = "440" if self.variant == "secret-mode" else "400"
            return self._result(stdout=f"/etc/concord-db/secrets/owner-password {mode} 70 1\n"
                                       "/etc/concord-db/secrets/owner-pgpass 400 10006 1\n")
        if key == ("wrapper", "restore", "<archive>", "--confirm") and self.variant == "restore-failed":
            return self._result(2, "", "restore refused\n")
        return self._result(stdout="ok\n")


class WrapperDiagnosticTests(unittest.TestCase):
    def test_wrapper_refusal_class_uses_only_known_prefixes_of_the_last_line(self):
        cases = (
            ("", "other"),
            ("\n  \n", "other"),
            ("voice-enforcement-rollout: retire refused\n", "voice_enforcement_rollout"),
            ("starting\nmanaged-egress: lock held", "managed_egress"),
            ("selfhost-storage: stale MinIO refused\nPRIVATE_LAST_LINE", "other"),
            ("Error response from daemon: conflict", "docker_daemon"),
            ("Error: no such service: media-plane", "compose"),
            ("unknown-tool: refused", "other"),
            ("voice-enforcement-rollout refused without colon", "other"),
        )
        for stderr, expected in cases:
            with self.subTest(stderr=stderr):
                cause = acceptance._wrapper_refusal_class(stderr)
                self.assertEqual(cause, expected)
                self.assertIn(cause, acceptance._WRAPPER_REFUSAL_CAUSES)

    def test_unstarted_failure_class_reads_only_the_exception_chain(self):
        def chained(cause):
            try:
                raise acceptance.AcceptanceError("COMMAND_FAILED", 127) from cause
            except acceptance.AcceptanceError as exc:
                return exc

        cases = (
            (acceptance.AcceptanceError("COMMAND_FAILED", 124), "timeout"),
            (chained(FileNotFoundError(2, "PRIVATE", "/private/path")), "launch_missing"),
            (chained(PermissionError(13, "PRIVATE")), "launch_denied"),
            (chained(OSError(1, "PRIVATE")), "launch_denied"),
            (chained(NotADirectoryError(20, "PRIVATE")), "launch_notdir"),
            (chained(OSError(24, "PRIVATE")), "launch_oserror"),
            (chained(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "PRIVATE")), "output_undecodable"),
            (chained(ValueError("PRIVATE")), "unstarted_other"),
            (acceptance.AcceptanceError("COMMAND_FAILED", 1), "run_deadline"),
            (acceptance.AcceptanceError("COMMAND_FAILED", None), "unstarted_other"),
        )
        for exc, expected in cases:
            with self.subTest(expected=expected):
                cause = acceptance._unstarted_failure_class(exc)
                self.assertEqual(cause, expected)
                self.assertIn(cause, acceptance._WRAPPER_REFUSAL_CAUSES)
                self.assertIn(cause, acceptance._SWITCH_FAILURE_CAUSES)

    def test_switch_failure_class_uses_only_known_endings_of_the_last_line(self):
        cases = (
            ("", "other"),
            ("install: cannot open '/home/x/.env' for reading: Permission denied\n", "permission_denied"),
            ("mv: cannot move 'a' to 'b': Directory not empty", "exists"),
            ("mv: cannot move 'a' to 'b': Invalid cross-device link\n", "cross_device"),
            ("Permission denied\nmv: something else entirely", "other"),
            ("mv: Permission denied here", "other"),
        )
        for stderr, expected in cases:
            with self.subTest(stderr=stderr):
                cause = acceptance._switch_failure_class(stderr)
                self.assertEqual(cause, expected)
                self.assertIn(cause, acceptance._SWITCH_FAILURE_CAUSES)


class UpgradeAcceptanceTests(unittest.TestCase):
    """The upgrade lane, step by step, against a recorded transcript (#220)."""

    ARCHIVE = "concord-backup-20261213T000000Z.tar.gz"
    PREVIOUS_ONLY = ("render", "local_only")
    TRANSCRIPT = [
        ("wrapper", "up"), ("wrapper", "health"), ("seed",), ("counts",), ("migrations",),
        ("volume-ls",), ("mkdir",), ("wrapper", "stop"), ("nats-save",), ("nats-stat",),
        ("docker-start", "concordvoice-postgres"),
        ("wrapper", "backup", "--out", "<backup>", "--json"), ("copy-env",),
        ("wrapper", "stop"), ("wrapper", "down"), ("wrapper", "status", "--json"),
        ("mv", "concord-selfhost-1.0.0", "prior-concord-selfhost-1.0.0"),
        ("mv", "concord-selfhost-1.1.0", "concord-selfhost-1.0.0"),
        ("nats-ensure", "sudo"), ("nats-verify",),
        ("wrapper", "up"), ("init-secrets", "sudo"), ("wrapper", "up"), ("wrapper", "status", "--json"),
        ("wrapper", "health"), ("counts",), ("role-attributes",), ("ddl-probe",), ("secret-stat",),
        ("migrations",), ("wrapper", "up"), ("migrations",),
        ("wrapper", "down"), ("wrapper", "db-roles-rollback", "--confirm"),
        ("mv", "concord-selfhost-1.0.0", "concord-selfhost-1.1.0"),
        ("mv", "prior-concord-selfhost-1.0.0", "concord-selfhost-1.0.0"),
        ("nats-load",), ("wrapper", "restore", "<archive>", "--confirm"), ("wrapper", "health"),
        ("migrations",), ("counts",), ("runtime-roles",),
    ]
    RENDERED = {
        "services": {"postgres": {"image": "concordvoice-postgres:16-alpine",
                                  "container_name": "concordvoice-postgres"},
                     "nats": {"volumes": [{"type": "volume", "source": "nats-data", "target": "/data"}]}},
        "volumes": {"nats-data": {"name": "concord-selfhost-100_nats-data"}},
    }

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.install_root = self.root / "concord-selfhost-1.0.0"
        (self.install_root / "infrastructure/deploy").mkdir(parents=True)
        self.candidate_tree = self.root / "stage" / "concord-selfhost-1.1.0"
        (self.candidate_tree / "infrastructure/deploy").mkdir(parents=True)
        self.run_temp = self.root / "run-temp"
        self.evidence = self.run_temp / "evidence"
        self.evidence.mkdir(parents=True, mode=0o700)
        self.backup_root = self.run_temp / "upgrade-backup"
        self.rollback_root = self.run_temp / "upgrade-rollback"
        common = {"schema": "selfhost-bundle-identity/v2", "acceptance_sha": "e" * 40,
                  "acceptance_run_id": 702, "acceptance_run_attempt": 2, "build_run_attempt": 1,
                  "manifest_sha256": "1" * 64, "sums_sha256": "2" * 64, "sbom_sha256": "3" * 64,
                  "manifest_path": "/home/qa/x/selfhost-manifest.json", "sums_path": "/home/qa/x/SHA256SUMS"}
        self.previous = dict(common, tag="v1.0.0", version="1.0.0", source_sha="a" * 40, bundle_sha256="4" * 64,
                             build_run_id=601, artifact_id=603,
                             archive_path="/home/qa/previous-assets/concord-selfhost-1.0.0.tar.gz",
                             sbom_path="/home/qa/previous-assets/concord-selfhost-v1.0.0.cdx.json")
        self.candidate = dict(common, tag="v1.1.0", version="1.1.0", source_sha="b" * 40, bundle_sha256="5" * 64,
                              build_run_id=701, artifact_id=703,
                              archive_path="/home/qa/release-assets/concord-selfhost-1.1.0.tar.gz",
                              sbom_path="/home/qa/release-assets/concord-selfhost-v1.1.0.cdx.json")
        self.previous_path = self.root / "previous-identity.json"
        self.candidate_path = self.root / "identity.json"
        self.previous_paths = {"docker-compose.yml", "infrastructure/deploy/concord-selfhost"}
        self.executor = _UpgradeTranscriptExecutor(self)

    def verified(self, path, workspace):
        if path == self.previous_path and workspace == self.install_root:
            return dict(self.previous), set(self.previous_paths)
        if path == self.candidate_path and workspace == self.candidate_tree:
            return dict(self.candidate), {
                "docker-compose.yml", acceptance._DB_ROLES_HELPER,
                acceptance._NATS_CREDENTIALS_HELPER, acceptance._NATS_KEYS_HELPER,
            }
        raise AcceptanceErrorForTest

    def previous_install(self):
        """Stand-ins for the shared fresh-install steps, which their own tests cover."""
        def host_facts(runner):
            runner._record("host", "host_floors", "PASS")
            runner._record("tools", "tool_versions", "PASS")

        def project_identity(runner):
            runner.project = "concord-selfhost-100"

        def project_is_empty(runner):
            runner._record("host", "host_floors", "PASS")

        def installer(runner):
            # A release that ships the helper writes the marker at install.
            owner = (f"{acceptance._DB_ROLES_MARKER}\nPOSTGRES_APP_PASSWORD={self.executor.APP}"
                     if acceptance._DB_ROLES_HELPER in runner.bundle_paths else self.executor.OWNER)
            (runner.workspace / ".env").write_text(f"DOMAIN=ci.example.test\nPOSTGRES_PASSWORD={owner}\n",
                                                   encoding="utf-8")
            (runner.workspace / ".env").chmod(0o600)
            runner._record("render", "evidence_safety", "PASS")

        def compose_model(runner):
            for assertion in ("port_posture", "coturn_mount", "host_capacity"):
                runner._record("render", assertion, "PASS")
            return json.loads(json.dumps(self.RENDERED))

        def guarded(runner):
            runner._record("render", "local_only", "PASS")
            runner._record("render", "coturn_mount", "PASS")
            if acceptance._DB_ROLES_HELPER in runner.bundle_paths:
                runner._record("render", "db_role_secrets", "PASS")

        def nginx(runner):
            runner._record("render", "local_only", "PASS")

        return mock.patch.multiple(acceptance.AcceptanceRunner, _host_facts=host_facts,
                                   _project_identity=project_identity, _project_is_empty=project_is_empty,
                                   _installer=installer, _compose_model=compose_model,
                                   _guarded_preparation=guarded, _activate_nginx=nginx)

    def environment(self):
        return dict(AcceptanceRunnerTests.HOSTED, GITHUB_EVENT_NAME="workflow_dispatch",
                    GITHUB_REF="refs/heads/main", GITHUB_REF_NAME="main", GITHUB_SHA="e" * 40,
                    GITHUB_RUN_ID="702", GITHUB_RUN_ATTEMPT="2", GITHUB_REPOSITORY="Concord-Voice/Self-Hosted",
                    GITHUB_REF_PROTECTED="true", RUNNER_TEMP=str(self.run_temp))

    def run_upgrade(self):
        runner = acceptance.UpgradeRunner(self.executor, self.install_root, self.evidence,
                                          self.candidate_path, self.previous_path, self.candidate_tree)
        with mock.patch.dict(os.environ, self.environment(), clear=True), \
             mock.patch.object(acceptance.platform, "system", return_value="Linux"), \
             mock.patch.object(acceptance.os, "getuid", return_value=1000), \
             mock.patch.object(acceptance, "verify_bundle_identity", side_effect=self.verified), \
             self.previous_install():
            return runner.run()

    def record(self):
        return json.loads((self.evidence / "evidence.json").read_text(encoding="utf-8"))

    def assert_failed_at(self, assertion, code="UPGRADE_INVALID"):
        with self.assertRaises(acceptance.AcceptanceError) as caught:
            self.run_upgrade()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.record()["checks"][-1],
                         {"stage": "upgrade", "assertion": assertion, "status": "FAIL", "code": code})

    def test_upgrade_follows_the_archive_procedure_and_proves_the_runtime_role(self):
        report = self.run_upgrade()
        self.assertEqual(self.executor.keys, self.TRANSCRIPT)
        self.assertEqual(report, acceptance.validate_upgrade_success(self.record()))
        self.assertEqual(report["schema"], "selfhost-upgrade-acceptance/v1")
        self.assertEqual((report["tag"], report["previous_tag"]), ("v1.1.0", "v1.0.0"))
        self.assertEqual(report["previous_build_run_id"], 601)
        self.assertEqual(report["checks"][-1], {"stage": "privacy", "assertion": "evidence_safety",
                                                "status": "PASS", "code": "OK"})
        # The rollback puts the previous tree back at the original path and
        # keeps the candidate tree where it was staged.
        self.assertFalse((self.root / "stage" / "prior-concord-selfhost-1.0.0").exists())
        self.assertTrue(self.candidate_tree.is_dir())
        self.assertTrue((self.install_root / "infrastructure/deploy").is_dir())
        self.assertEqual(report["checks"][-2], {"stage": "upgrade", "assertion": "rollback",
                                                "status": "PASS", "code": "OK"})
        init = self.executor.calls[self.TRANSCRIPT.index(("init-secrets", "sudo"))]
        self.assertEqual(init, ["sudo", "-n", "bash",
                                str(self.install_root / "infrastructure/deploy/selfhost-db-roles.sh"), "init-secrets"])
        probe = self.TRANSCRIPT.index(("ddl-probe",))
        self.assertEqual(self.executor.inputs[probe], self.executor.APP + "\n")
        evidence = (self.evidence / "evidence.json").read_text(encoding="utf-8")
        for secret in (self.executor.OWNER, self.executor.APP):
            self.assertFalse(any(secret in part for call in self.executor.calls for part in call))
            self.assertNotIn(secret, evidence)

    def test_upgrade_refuses_a_seed_that_left_no_application_records(self):
        self.executor.variant = "seed-missing"
        self.assert_failed_at("previous_seeded")

    def test_env_marker_in_the_prepared_lane_expects_no_backfill_snapshot(self):
        runner = acceptance.UpgradeRunner(self.executor, self.install_root, self.evidence,
                                          self.candidate_path, self.previous_path, self.candidate_tree)
        (self.install_root / ".env").write_text(f"POSTGRES_PASSWORD={acceptance._DB_ROLES_MARKER}\n",
                                                encoding="utf-8")
        with mock.patch.object(runner, "_runtime_password"), mock.patch.object(runner, "_record") as record:
            runner._env_marker(True)
            record.assert_called_once_with("upgrade", "env_marker", "PASS")
            with self.assertRaises(acceptance.AcceptanceError) as caught:
                runner._env_marker(False)
            self.assertEqual(caught.exception.code, "UPGRADE_INVALID")
            (self.install_root / ".env.pre-db-roles").write_text("old\n", encoding="utf-8")
            with self.assertRaises(acceptance.AcceptanceError) as caught:
                runner._env_marker(True)
            self.assertEqual(caught.exception.code, "UPGRADE_INVALID")

    def test_upgrade_refuses_a_rerun_that_changes_the_login_or_the_schema(self):
        self.executor.variant = "rerun-updated"
        self.assert_failed_at("rerun_unchanged")
        self.setUp()
        self.executor.variant = "migrations-change"
        self.assert_failed_at("rerun_unchanged")

    def test_upgrade_refuses_lost_rows_a_missing_marker_and_loose_secret_files(self):
        for variant, assertion, code in (("counts-drift", "data_preserved", "UPGRADE_INVALID"),
                                         ("env-no-marker", "env_marker", "UPGRADE_INVALID"),
                                         ("secret-mode", "secret_files", "UPGRADE_INVALID"),
                                         ("restore-failed", "rollback", "COMMAND_FAILED"),
                                         ("rollback-refused", "rollback", "UPGRADE_INVALID"),
                                         ("roles-left", "rollback", "UPGRADE_INVALID")):
            with self.subTest(variant=variant):
                self.setUp()
                self.executor.variant = variant
                self.assert_failed_at(assertion, code)

    def test_rollback_point_and_rollback_follow_the_runbook(self):
        self.run_upgrade()
        calls = dict(zip(self.executor.keys, self.executor.calls))
        rollback = str(self.rollback_root)
        self.assertEqual(calls[("volume-ls",)],
                         ["docker", "volume", "ls", "--quiet",
                          "--filter", "label=com.docker.compose.project=concord-selfhost-100",
                          "--filter", "label=com.docker.compose.volume=nats-data"])
        self.assertEqual(calls[("nats-save",)],
                         ["docker", "run", "--rm", "--entrypoint", "sh",
                          "-v", "concord-selfhost-100_nats-data:/data:ro", "-v", f"{rollback}:/out",
                          "concordvoice-postgres:16-alpine", "-c",
                          "tar -C /data -cpf /out/nats-data.tar . && chmod 600 /out/nats-data.tar"])
        self.assertEqual(calls[("nats-stat",)], ["stat", "-c", "%a", "--", f"{rollback}/nats-data.tar"])
        self.assertEqual(calls[("docker-start", "concordvoice-postgres")],
                         ["docker", "start", "concordvoice-postgres"])
        self.assertEqual(calls[("nats-load",)],
                         ["docker", "run", "--rm", "--entrypoint", "sh",
                          "-v", "concord-selfhost-100_nats-data:/data", "-v", f"{rollback}:/in:ro",
                          "concordvoice-postgres:16-alpine", "-c",
                          "find /data -mindepth 1 -delete && tar -C /data -xpf /in/nats-data.tar"])
        wrapper = str(self.install_root / "infrastructure/deploy/concord-selfhost")
        # The operator runs both; the previous release's restore is not root.
        self.assertEqual(calls[("wrapper", "db-roles-rollback", "--confirm")],
                         ["bash", wrapper, "db-roles-rollback", "--confirm"])
        self.assertEqual(calls[("wrapper", "restore", "<archive>", "--confirm")],
                         ["bash", wrapper, "restore", str(self.backup_root / self.ARCHIVE), "--confirm"])
        self.assertNotIn("sudo-wrapper", {key[0] for key in self.executor.keys})
        # The previous release's tree and `.env` are back at the install path.
        self.assertFalse((self.install_root / ".env.pre-db-roles").exists())
        self.assertIn(f"POSTGRES_PASSWORD={self.executor.OWNER}",
                      (self.install_root / ".env").read_text(encoding="utf-8"))

    def test_failed_switch_stop_names_its_cause_without_its_output(self):
        for variant, cause, returncode in (("switch-stop-refused", "voice_enforcement_rollout", 1),
                                           ("switch-stop-timeout", "timeout", 124)):
            with self.subTest(variant=variant):
                self.setUp()
                self.executor.variant = variant
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_upgrade()
                self.assertEqual((caught.exception.code, caught.exception.returncode),
                                 ("COMMAND_FAILED", returncode))
                record = self.record()
                self.assertEqual(record["checks"][-2:], [
                    {"stage": "upgrade", "assertion": f"wrapper_stop_{cause}", "status": "FAIL",
                     "code": "COMMAND_FAILED"},
                    {"stage": "upgrade", "assertion": "archive_switch", "status": "FAIL", "code": "COMMAND_FAILED"}])
                self.assertNotIn("PRIVATE_SWITCH_SENTINEL", json.dumps(record))
                acceptance._validate_evidence(record)
                self.assertNotIn(("wrapper", "down"), self.executor.keys)
        # A diagnostic row is valid only as a lifecycle or upgrade COMMAND_FAILED row.
        for stage, status, code in (("observe", "FAIL", "COMMAND_FAILED"), ("upgrade", "PASS", "OK"),
                                    ("upgrade", "FAIL", "UPGRADE_INVALID")):
            with self.subTest(stage=stage, status=status, code=code):
                forged = json.loads(json.dumps(record))
                forged["checks"].insert(0, {"stage": stage, "assertion": "wrapper_stop_other",
                                            "status": status, "code": code})
                with self.assertRaises(acceptance.AcceptanceError):
                    acceptance._validate_evidence(forged)

    def test_failed_switch_file_step_names_the_step_and_cause_without_paths(self):
        for variant, row, returncode, last_key in (
                ("switch-copy-denied", "switch_env_copy_permission_denied", 1, ("copy-env",)),
                ("switch-move-prior-busy", "switch_move_prior_busy", 1, None),
                ("switch-move-candidate-timeout", "switch_move_candidate_timeout", 124, None)):
            with self.subTest(variant=variant):
                self.setUp()
                self.executor.variant = variant
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_upgrade()
                self.assertEqual((caught.exception.code, caught.exception.returncode),
                                 ("COMMAND_FAILED", returncode))
                record = self.record()
                self.assertEqual(record["checks"][-2:], [
                    {"stage": "upgrade", "assertion": row, "status": "FAIL", "code": "COMMAND_FAILED"},
                    {"stage": "upgrade", "assertion": "archive_switch", "status": "FAIL", "code": "COMMAND_FAILED"}])
                self.assertNotIn("PRIVATE_SWITCH_SENTINEL", json.dumps(record))
                acceptance._validate_evidence(record)
                if last_key is not None:
                    self.assertEqual(self.executor.keys[-1], last_key)
        for stage, status, code in (("lifecycle", "FAIL", "COMMAND_FAILED"), ("upgrade", "PASS", "OK"),
                                    ("upgrade", "FAIL", "UPGRADE_INVALID")):
            with self.subTest(stage=stage, status=status, code=code):
                forged = json.loads(json.dumps(record))
                forged["checks"].insert(0, {"stage": stage, "assertion": "switch_env_copy_other",
                                            "status": status, "code": code})
                with self.assertRaises(acceptance.AcceptanceError):
                    acceptance._validate_evidence(forged)

    def test_switch_command_that_never_exits_names_why_without_its_text(self):
        for variant, row in (("switch-stop-undecodable", "wrapper_stop_output_undecodable"),
                             ("switch-copy-launch-denied", "switch_env_copy_launch_denied")):
            with self.subTest(variant=variant):
                self.setUp()
                self.executor.variant = variant
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_upgrade()
                self.assertEqual((caught.exception.code, caught.exception.returncode), ("COMMAND_FAILED", 127))
                record = self.record()
                self.assertEqual(record["checks"][-2:], [
                    {"stage": "upgrade", "assertion": row, "status": "FAIL", "code": "COMMAND_FAILED"},
                    {"stage": "upgrade", "assertion": "archive_switch", "status": "FAIL", "code": "COMMAND_FAILED"}])
                self.assertNotIn("PRIVATE_SWITCH_SENTINEL", json.dumps(record))
                acceptance._validate_evidence(record)

    def test_rollback_point_fails_closed_without_exactly_one_nats_volume(self):
        for variant in ("volume-none", "volume-two"):
            with self.subTest(variant=variant):
                self.setUp()
                self.executor.variant = variant
                self.assert_failed_at("pre_upgrade_backup")
                self.assertNotIn(("mkdir",), self.executor.keys)
                self.assertNotIn(("wrapper", "stop"), self.executor.keys)
        for change in (lambda m: m["volumes"]["nats-data"].update(name="other_nats-data"),
                       lambda m: m["services"]["nats"].update(volumes=[]),
                       lambda m: m["services"].pop("postgres")):
            with self.subTest(change=change):
                self.setUp()
                self.RENDERED = json.loads(json.dumps(type(self).RENDERED))
                change(self.RENDERED)
                self.assert_failed_at("pre_upgrade_backup")
                self.assertNotIn(("mkdir",), self.executor.keys)

    def test_broker_failure_stops_before_candidate_start_and_omits_output(self):
        for operation in ("nats-ensure", "nats-verify"):
            with self.subTest(operation=operation):
                self.setUp()
                self.executor.variant = operation
                self.assert_failed_at("nats_credentials", "COMMAND_FAILED")
                self.assertEqual(self.executor.keys[-1][0], operation)
                self.assertEqual(self.executor.ups_after_switch, 0)
                self.assertNotIn("PRIVATE_BROKER_SENTINEL", json.dumps(self.record()))

    def test_upgrade_prepares_both_archives_when_previous_also_ships_nats(self):
        self.previous_paths.update({acceptance._DB_ROLES_HELPER, acceptance._NATS_CREDENTIALS_HELPER,
                                    acceptance._NATS_KEYS_HELPER})
        self.executor.secrets_ready = True
        self.executor.ups_after_switch = 1
        report = self.run_upgrade()
        self.assertEqual(report, acceptance.validate_upgrade_success(self.record()))
        self.assertEqual(self.executor.keys.count(("nats-ensure", "sudo")), 2)
        self.assertEqual(self.executor.keys.count(("nats-verify",)), 2)
        self.assertLess(self.executor.keys.index(("nats-verify",)), self.executor.keys.index(("wrapper", "up")))

    def test_previous_release_with_db_roles_has_no_rollback_row(self):
        self.previous_paths.add(acceptance._DB_ROLES_HELPER)
        self.executor.secrets_ready = True
        self.executor.ups_after_switch = 1
        report = self.run_upgrade()
        self.assertNotIn(("wrapper", "db-roles-rollback", "--confirm"), self.executor.keys)
        self.assertEqual(self.executor.keys[-1], ("migrations",))
        self.assertNotIn(("upgrade", "rollback"), {(r["stage"], r["assertion"]) for r in report["checks"]})
        self.assertFalse((self.install_root / ".env.pre-db-roles").exists())
        self.assertEqual(report, acceptance.validate_upgrade_success(self.record()))
        # A rollback row in a prepared lane, or none in an unprepared one, is incomplete.
        extra = json.loads(json.dumps(self.record()))
        extra["checks"].insert(-1, {"stage": "upgrade", "assertion": "rollback", "status": "PASS", "code": "OK"})
        with self.assertRaises(acceptance.AcceptanceError):
            acceptance.validate_upgrade_success(extra)

    def test_upgrade_refuses_a_previous_release_that_does_not_sort_below_the_candidate(self):
        for tag in ("v1.1.0", "v1.2.0", "v1.1.1-beta.1", "v2.0.0-beta.1"):
            with self.subTest(tag=tag):
                self.setUp()
                self.previous.update(tag=tag, version=tag[1:])
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_upgrade()
                self.assertEqual(caught.exception.code, "BUNDLE_IDENTITY_INVALID")
                self.assertEqual(self.executor.calls, [])
        self.setUp()
        self.previous.update(tag="v1.1.0-beta.3", version="1.1.0-beta.3")
        self.run_upgrade()

    def test_upgrade_refuses_mismatched_acceptance_identities_and_reused_builds(self):
        # The previous identity is bound to the protected run first; the
        # candidate must then name the same run and a different build.
        for change in ({"acceptance_run_id": 9}, {"acceptance_sha": "f" * 40}, {"build_run_id": 601},
                       {"artifact_id": 603},
                       {"archive_path": "/home/qa/previous-assets/concord-selfhost-1.1.0.tar.gz"}):
            with self.subTest(change=change):
                self.setUp()
                self.candidate.update(change)
                with self.assertRaises(acceptance.AcceptanceError) as caught:
                    self.run_upgrade()
                self.assertEqual(caught.exception.code, "BUNDLE_IDENTITY_INVALID")
                self.assertEqual(self.executor.calls, [])

    def test_upgrade_evidence_validation_requires_the_complete_lane(self):
        self.run_upgrade()
        record = self.record()
        acceptance.validate_upgrade_success(record)
        for mutate in (lambda r: r["checks"].pop(3), lambda r: r["checks"].pop(-2),
                       lambda r: r["checks"].insert(-1, {"stage": "render", "assertion": "db_role_secrets",
                                                         "status": "PASS", "code": "OK"}),
                       lambda r: r.update(previous_tag="v1.1.0"),
                       lambda r: r.update(previous_bundle_sha256="x"), lambda r: r.pop("previous_source_sha")):
            broken = json.loads(json.dumps(record))
            mutate(broken)
            with self.assertRaises(acceptance.AcceptanceError):
                acceptance.validate_upgrade_success(broken)

    def test_cli_requires_both_identities_and_the_candidate_tree_for_upgrade_mode(self):
        env = self.environment()
        cases = (
            ["--upgrade-host", "--evidence-dir", str(self.evidence), "--bundle-identity", str(self.candidate_path)],
            ["--upgrade-host", "--evidence-dir", str(self.evidence), "--bundle-identity", str(self.candidate_path),
             "--previous-identity", str(self.previous_path)],
            ["--fresh-host", "--evidence-dir", str(self.evidence), "--bundle-identity", str(self.candidate_path),
             "--previous-identity", str(self.previous_path), "--candidate-tree", str(self.candidate_tree)],
        )
        for argv in cases:
            with self.subTest(argv=argv), mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(acceptance, "SubprocessExecutor", side_effect=AssertionError("ran")), \
                 io.StringIO() as out, mock.patch("sys.stdout", out):
                self.assertEqual(acceptance.main(argv), 1)
                self.assertEqual(out.getvalue(), "selfhost-acceptance: FAIL BUNDLE_IDENTITY_INVALID\n")


class AcceptanceErrorForTest(Exception):
    pass


class ReleaseUpgradeLaneTests(unittest.TestCase):
    """Admission of the previous build and the guest runner's upgrade arguments (#220)."""

    ADMITTER = ROOT / "scripts/release/admit-selfhost-acceptance.py"
    LAUNCHER = ROOT / "scripts/release/run-selfhost-acceptance-guest.sh"

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("upgrade_lane_admission", cls.ADMITTER)
        cls.admission = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.admission)

    def launcher_functions(self, *names):
        text = self.LAUNCHER.read_text(encoding="utf-8")
        bodies = []
        for name in names:
            match = re.search(rf"(?ms)^{re.escape(name)}\(\) \{{\n.*?^\}}", text)
            if match is None:
                raise AssertionError(f"launcher function missing: {name}")
            bodies.append(match.group())
        return "\n".join(bodies)

    def shell(self, body, *args):
        script = ("set -euo pipefail\nfail() { printf 'acceptance guest refused: %s\\n' \"$1\" >&2; exit 1; }\n"
                  + self.launcher_functions("release_key", "version_sorts_below", "parse_runner_arguments",
                                            "check_upgrade_receipts") + "\n" + body)
        return subprocess.run(["bash", "-c", script, "launcher", *args], text=True, capture_output=True,
                              timeout=10, check=False)

    def test_release_order_puts_betas_below_their_release(self):
        ordered = ["v0.9.9", "v1.0.0-beta.1", "v1.0.0-beta.2", "v1.0.0-beta.10", "v1.0.0", "v1.0.1", "v1.10.0"]
        keys = [self.admission.release_key(tag) for tag in ordered]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))
        for previous, candidate in zip(ordered, ordered[1:]):
            result = self.shell('version_sorts_below "$1" "$2" && echo below', previous[1:], candidate[1:])
            self.assertEqual(result.stdout, "below\n", (previous, candidate, result.stderr))
            result = self.shell('version_sorts_below "$1" "$2" || echo not-below', candidate[1:], previous[1:])
            self.assertEqual(result.stdout, "not-below\n")
        result = self.shell('version_sorts_below "$1" "$1" || echo not-below', "1.0.0")
        self.assertEqual(result.stdout, "not-below\n")
        for bad in ("1.0", "01.0.0", "1.0.0-rc.1", "1.0.0-beta.0", "1234567890.0.0"):
            result = self.shell('release_key "$1" || echo refused', bad)
            self.assertEqual(result.stdout, "refused\n", bad)

    def test_admitter_refuses_a_previous_build_that_does_not_sort_below_the_candidate(self):
        identity = ("v1.1.0", "a" * 40, 1)
        for candidate in ("v1.1.0", "v1.0.0", "v1.1.0-beta.2"):
            with self.subTest(candidate=candidate), \
                 mock.patch.object(self.admission, "github", return_value={}), \
                 mock.patch.object(self.admission, "build_identity", return_value=identity), \
                 mock.patch.object(self.admission, "verify_source", side_effect=AssertionError("fetched")):
                with self.assertRaisesRegex(ValueError, "^previous release does not sort below the candidate$"):
                    self.admission.admit(45, Path("/nonexistent"), previous_of=candidate)

    def test_admitter_places_the_previous_build_in_its_own_guest_directory(self):
        self.assertEqual(self.admission.guest_assets(None), Path("/home/qa/release-assets"))
        self.assertEqual(self.admission.guest_assets("v1.2.0"), Path("/home/qa/previous-assets"))

    def test_admitter_refuses_an_invalid_candidate_tag_before_any_lookup(self):
        for value in ("1.2.0", "v1.2", "v1.2.0-rc.1", "v1.2.0\n"):
            stderr = io.StringIO()
            with self.subTest(value=value), \
                 mock.patch.object(sys, "argv", ["admit", "--build-run-id", "45", "--output", "/nonexistent/x",
                                                 "--previous-of", value]), \
                 mock.patch.object(self.admission, "acceptance_identity", side_effect=AssertionError("looked up")), \
                 mock.patch("sys.stderr", stderr):
                self.assertEqual(self.admission.main(), 1)
                self.assertEqual(stderr.getvalue(), "selfhost release admission refused: invalid candidate tag\n")

    def test_runner_arguments_select_fresh_or_upgrade_mode(self):
        result = self.shell('parse_runner_arguments "$@"; printf "%s|%s|%s|%s\\n" "$upgrade" "$assets_arg" '
                            '"${previous_assets_arg-}" "$evidence_arg"', "a", "r", "h", "i", "e")
        self.assertEqual(result.stdout, "0|a||e\n")
        result = self.shell('parse_runner_arguments "$@"; printf "%s|%s|%s|%s|%s\\n" "$upgrade" '
                            '"$previous_assets_arg" "$previous_receipt_arg" "$assets_arg" "$evidence_arg"',
                            "--upgrade", "pa", "pr", "a", "r", "h", "i", "e")
        self.assertEqual(result.stdout, "1|pa|pr|a|e\n")

    def test_runner_refuses_a_missing_bundle_in_either_mode(self):
        cases = ((("a", "r", "h", "i"), "expected assets, receipt, harness, cloud image, and evidence paths"),
                 (("--upgrade", "pa", "pr", "a", "r", "h", "i"),
                  "upgrade mode expects previous assets, previous receipt, assets, receipt, harness, "
                  "cloud image, and evidence paths"),
                 (("--upgrade", "a", "r", "h", "i", "e"),
                  "upgrade mode expects previous assets, previous receipt, assets, receipt, harness, "
                  "cloud image, and evidence paths"))
        for args, message in cases:
            with self.subTest(args=args):
                result = self.shell('parse_runner_arguments "$@"; echo accepted', *args)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, f"acceptance guest refused: {message}\n")

    def receipt(self, directory, version, **changes):
        value = {"schema": "selfhost-bundle-identity/v2", "version": version, "tag": f"v{version}",
                 "acceptance_sha": "e" * 40, "acceptance_run_id": 702, "acceptance_run_attempt": 2,
                 "build_run_id": 601 if version == "1.0.0" else 701}
        value.update(changes)
        path = Path(directory) / f"receipt-{len(list(Path(directory).iterdir()))}.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        return str(path)

    def test_runner_refuses_swapped_or_unrelated_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = self.receipt(directory, "1.0.0")
            candidate = self.receipt(directory, "1.1.0")
            ok = self.shell('check_upgrade_receipts "$1" "$2"; echo accepted', previous, candidate)
            self.assertEqual((ok.returncode, ok.stdout, ok.stderr), (0, "accepted\n", ""))
            cases = (
                ((candidate, previous), "previous release does not sort below the candidate"),
                ((previous, previous), "previous release does not sort below the candidate"),
                ((previous, self.receipt(directory, "1.1.0", acceptance_run_id=9)),
                 "previous and candidate receipts disagree on the acceptance run"),
                ((previous, self.receipt(directory, "1.1.0", build_run_id=601)),
                 "previous and candidate receipts name the same build"),
                ((previous, self.receipt(directory, "1.1.0", schema="v1")), "invalid upgrade receipts"),
            )
            for args, message in cases:
                with self.subTest(message=message, args=args):
                    result = self.shell('check_upgrade_receipts "$1" "$2"; echo accepted', *args)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stderr, f"acceptance guest refused: {message}\n")

    def test_workflow_adds_an_upgrade_job_and_keeps_fresh_host(self):
        workflow = (ROOT / ".github/workflows/selfhost-release-acceptance.yml").read_text(encoding="utf-8")
        head, _, upgrade = workflow.partition("\n  upgrade-host:\n")
        self.assertTrue(upgrade, "upgrade-host job missing")
        self.assertIn("      previous_build_run_id:\n", head)
        self.assertRegex(head, r"previous_build_run_id:\n(?:        .*\n)*?        required: true\n")
        self.assertNotIn("pull_request", workflow.split("\njobs:\n")[0])
        fresh = head.split("\n  fresh-host:\n", 1)[1]
        self.assertNotIn("PREVIOUS", fresh)
        for line in ("    if: >-\n      github.repository == 'Concord-Voice/Self-Hosted' &&\n"
                     "      github.ref == 'refs/heads/main' &&\n      github.ref_protected\n",
                     "    permissions:\n      actions: read\n      attestations: read\n      contents: read\n"):
            self.assertIn(line, fresh)
            self.assertIn(line, upgrade)
        self.assertIn("--previous-of", upgrade)
        self.assertIn("run-selfhost-acceptance-guest.sh --upgrade", upgrade)
        self.assertIn("name: selfhost-release-upgrade-acceptance-${{ github.run_id }}", upgrade)
        prepare = fresh.split("- name: Prepare the disposable Ubuntu guest\n", 1)[1].split("      - name:", 1)[0]
        self.assertIn(prepare, upgrade)


if __name__ == "__main__":
    unittest.main(verbosity=2)
