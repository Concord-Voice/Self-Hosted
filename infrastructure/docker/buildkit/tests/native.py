#!/usr/bin/env python3
"""Exercise one native platform of the built regular and rootless OCI artifacts."""

import argparse
import contextlib
from dataclasses import dataclass
import http.server
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


DOCKER_SOCKET = "unix:///var/run/docker.sock"
CACHE_MOUNT = "/home/user/.local/share/buildkit"
APPARMOR_PROFILES = "/sys/kernel/security/apparmor/profiles"
PROOF = b"BuildKit native fixture\n"
RUNTIME_COMMAND = (
    "FROM scratch\n"
    "COPY --chmod=0755 proof-bin /proof-bin\n"
    "RUN --network=none [\"/proof-bin\"]\n"
)


class FixtureError(Exception):
    pass


@dataclass(frozen=True)
class BuilderBinding:
    container: str
    sandbox: str
    sandbox_key: str
    veth: str
    ifindex: int
    mac: str
    address: str


def require(condition, reason):
    if not condition:
        raise FixtureError(reason)


def run(*command, data=None, timeout=30, check=True):
    result = subprocess.run(command, input=data, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise FixtureError(
            f"{' '.join(command[:4])} exited {result.returncode}: "
            f"{result.stderr.decode(errors='replace').strip()[-2000:]}"
        )
    return result


def output(*command):
    return run(*command).stdout.decode().strip()


def docker(*args, **kwargs):
    return run("docker", *args, **kwargs)


def root(*args, **kwargs):
    return run("sudo", "-n", *args, **kwargs)


def docker_json(*args):
    return json.loads(docker(*args).stdout)


def security_feature_names(options):
    require(isinstance(options, list) and all(isinstance(option, str) for option in options),
            "Docker Engine did not report a list of security options")
    names = set()
    for option in options:
        field, _, _ = option.partition(",")
        if re.fullmatch(r"name=[a-z0-9-]+", field):
            names.add(field.removeprefix("name="))
    return names


def assert_image(reference, digest, expected_platform):
    image, = docker_json("image", "inspect", "--", reference)
    require(image["Id"] == digest, "loaded image config differs from admitted OCI config")
    require(f'{image["Os"]}/{image["Architecture"]}' == expected_platform,
            "loaded image is not the native fixture platform")


def eventually(predicate, reason, timeout=30):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if predicate():
            return
        time.sleep(0.5)
    raise FixtureError(reason)


def regular_smoke(name, workspace, executable, args):
    # The docker-container driver tries to pull the driver image before it
    # falls back to a local copy. Confine that lookup to this unused loopback port.
    with socket.socket() as closed_registry:
        closed_registry.bind(("127.0.0.1", 0))
        local_image = f"localhost:{closed_registry.getsockname()[1]}/{name}:candidate"
        docker("image", "tag", args.regular_config, local_image)
        try:
            docker("buildx", "create", "--name", name, "--driver", "docker-container",
                   "--driver-opt", f"image={local_image}")
            try:
                boot = docker("buildx", "inspect", "--bootstrap", name, timeout=90)
                require(re.search(rb"^Driver:[ \t]+docker-container$", boot.stdout, re.M),
                        "regular candidate failed to bootstrap the docker-container driver")
                node, = docker_json("container", "inspect", f"buildx_buildkit_{name}0")
                require(node["Image"] == args.regular_config and node["State"]["Running"],
                        "Buildx did not start the exact loaded regular config")
                context = workspace / "regular"
                context.mkdir()
                # The worker creates /proof. Export it directly from the stage.
                (context / "Dockerfile").write_text(
                    RUNTIME_COMMAND + "\nFROM scratch\nCOPY --from=0 /proof /proof.txt\n"
                )
                shutil.copyfile(executable, context / "proof-bin")
                export = workspace / "regular-output"
                docker("buildx", "build", "--builder", name, "--platform", args.platform,
                       "--progress", "plain", "--output", f"type=local,dest={export}",
                       str(context), timeout=90)
                require((export / "proof.txt").read_bytes() == PROOF,
                        "regular candidate did not export the native build output")
                print(f"regular {args.platform} {node['Image']} "
                      f"{output('docker', 'exec', node['Id'], 'buildkitd', '--version')}")
            finally:
                docker("buildx", "rm", name)
                require(docker("container", "inspect", f"buildx_buildkit_{name}0",
                               check=False).returncode != 0,
                        "regular Buildx container survived cleanup")
                require(docker("volume", "inspect", f"buildx_buildkit_{name}0_state",
                               check=False).returncode != 0,
                        "regular Buildx cache survived cleanup")
        finally:
            docker("image", "rm", local_image)


class Origin(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PROOF)))
        self.end_headers()

    def do_GET(self):
        self.do_HEAD()
        self.wfile.write(PROOF)

    def log_message(self, _format, *_args):
        pass


@contextlib.contextmanager
def listener(address):
    with http.server.ThreadingHTTPServer((address, 0), Origin) as server:
        serving = threading.Thread(target=server.serve_forever, daemon=True)
        serving.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            serving.join()


class RootlessFixture:
    def __init__(self, name, rootless_config, workspace):
        self.name = name
        self.digest = rootless_config
        self.workspace = workspace
        self.bridge = name + "br"
        self.uplink = name + "up"
        self.cache = name + "-cache"
        self.resources = contextlib.ExitStack()
        self.nft_active = False
        self.sequence = 0

    def apparmor(self):
        profiles = root("cat", APPARMOR_PROFILES).stdout.decode().splitlines()
        if not any(line.startswith("rootlesskit (") for line in profiles):
            # The named profile follows the Ubuntu/Docker packaged RootlessKit
            # profile. Global AppArmor and user-namespace sysctls stay intact.
            # https://github.com/moby/moby/issues/47480
            profile = self.workspace / "rootlesskit.apparmor"
            profile.write_text(
                '#include <tunables/global>\n'
                'profile rootlesskit /usr/bin/rootlesskit flags=(unconfined) {\n'
                '  userns,\n'
                '}\n'
            )
            root("apparmor_parser", "-a", "-K", str(profile))
            self.resources.callback(root, "apparmor_parser", "-R", "-K", str(profile))

    def setup(self):
        self.apparmor()
        docker("network", "create", "--driver", "bridge", "--ipv6=false",
               "--opt", f"com.docker.network.bridge.name={self.bridge}", self.name)
        self.resources.callback(docker, "network", "rm", self.name)
        docker("volume", "create", "--driver", "local", self.cache)
        self.resources.callback(docker, "volume", "rm", self.cache)
        network, = docker_json("network", "inspect", self.name)
        volume, = docker_json("volume", "inspect", self.cache)
        require(network["Driver"] == "bridge" and not network["EnableIPv6"]
                and volume["Driver"] == "local" and not volume["Options"],
                "fixture network or cache differs from the managed runtime")
        subnet, = network["IPAM"]["Config"]
        self.gateway = subnet["Gateway"]

        octet = str(secrets.randbelow(253) + 1)
        # Each synthetic destination is served by the disposable endpoint.
        # An unfiltered positive control is required for all four paths.
        self.targets = {
            "allowed": f"192.0.2.{octet}",
            "unlisted": f"198.51.100.{octet}",
            "private": f"10.220.137.{octet}",
            "data": f"172.30.137.{octet}",
            "host": self.gateway,
        }
        require(all(ipaddress.ip_address(ip) not in ipaddress.ip_network(subnet["Subnet"])
                    for case, ip in self.targets.items() if case != "host"),
                "synthetic addresses overlap the fixture Docker subnet")
        root("ip", "netns", "add", self.name)
        self.resources.callback(root, "ip", "netns", "delete", self.name)
        root("ip", "link", "add", self.uplink, "type", "veth",
             "peer", "name", "fixture0", "netns", self.name)
        self.resources.callback(root, "ip", "link", "delete", self.uplink)
        transit = f"198.18.{octet}"
        root("ip", "address", "add", f"{transit}.1/30", "dev", self.uplink)
        root("ip", "link", "set", self.uplink, "up")
        self.netns("ip", "link", "set", "lo", "up")
        self.netns("ip", "link", "set", "fixture0", "up")
        self.netns("ip", "address", "add", f"{transit}.2/30", "dev", "fixture0")
        self.netns("ip", "route", "add", "default", "via", f"{transit}.1", "dev", "fixture0")
        for case, address in self.targets.items():
            if case != "host":
                self.netns("ip", "address", "add", f"{address}/32", "dev", "lo")
                root("ip", "route", "add", f"{address}/32", "via", f"{transit}.2",
                     "dev", self.uplink)

    def netns(self, *args, **kwargs):
        return root("ip", "netns", "exec", self.name, *args, **kwargs)

    def start_endpoints(self, host_port):
        endpoints = json.dumps({key: ip for key, ip in self.targets.items() if key != "host"})
        process = subprocess.Popen(
            ["sudo", "-n", "ip", "netns", "exec", self.name, sys.executable,
             str(Path(__file__).resolve()), "--serve", endpoints],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        )
        self.resources.callback(self.stop_endpoints, process)
        # The helper writes a single JSON readiness response after binding all
        # sockets. A selector gives pipe startup a finite deadline.
        with selectors.DefaultSelector() as ready:
            ready.register(process.stdout, selectors.EVENT_READ)
            require(ready.select(timeout=10), "synthetic origins did not start")
            message = process.stdout.readline()
        require(message, "synthetic origin helper exited before binding")
        self.ports = json.loads(message)
        self.ports["host"] = host_port

    def stop_endpoints(self, process):
        pids = root("ip", "netns", "pids", self.name).stdout.decode().split()
        if pids:
            require(all(pid.isdecimal() for pid in pids), "invalid fixture namespace PID")
            root("kill", "-TERM", *pids)
        process.wait(timeout=10)
        process.stdout.close()
        process.stderr.close()

    def start_builder(self, generation):
        docker("run", "--detach", "--pull", "never", "--name", self.name,
               "--restart", "unless-stopped", "--user", "1000:1000", "--ipc", "private",
               "--network", self.name,
               "--security-opt", "seccomp=unconfined",
               "--security-opt", "apparmor=rootlesskit",
               "--security-opt", "systempaths=unconfined",
               "--memory", "3g", "--cpus", "2", "--pids-limit", "1024",
               "--log-driver", "json-file", "--log-opt", "max-size=10m",
               "--log-opt", "max-file=3",
               "--mount", f"type=volume,source={self.cache},target={CACHE_MOUNT}",
               "--health-cmd", "buildctl debug workers", "--health-interval", "1s",
               "--health-timeout", "3s", "--health-retries", "30", self.digest)
        try:
            eventually(
                lambda: docker_json("container", "inspect", self.name)[0]["State"]["Health"]["Status"]
                == "healthy",
                "rootless candidate worker did not become healthy",
                timeout=60,
            )
        except FixtureError as error:
            logs = docker("logs", "--tail", "20", self.name, check=False)
            print((logs.stdout + logs.stderr).decode(errors="replace")[-2000:], file=sys.stderr)
            raise error
        node, = docker_json("container", "inspect", self.name)
        host = node["HostConfig"]
        require(node["Image"] == self.digest and node["Config"]["User"] == "1000:1000"
                and node["AppArmorProfile"] == "rootlesskit"
                and not host["Privileged"] and host["PidMode"] == "" and host["IpcMode"] == "private"
                and sorted(host["SecurityOpt"]) == ["apparmor=rootlesskit", "seccomp=unconfined"]
                and not host["MaskedPaths"] and not host["ReadonlyPaths"]
                and not host["PortBindings"] and not host["PublishAllPorts"]
                and not any((node["NetworkSettings"]["Ports"] or {}).values()),
                "rootless runtime does not match the managed confinement tuple")
        mount, = node["Mounts"]
        require(mount["Type"] == "volume" and mount["Name"] == self.cache
                and mount["Destination"] == CACHE_MOUNT and mount["RW"],
                "rootless worker cache is not its only mount")
        network_settings = node["NetworkSettings"]
        network = network_settings["Networks"]
        require(set(network) == {self.name}, "rootless worker has an unexpected network")
        pid = str(node["State"]["Pid"])
        namespace = self.namespace(pid, "net")
        sandbox = network_settings["SandboxID"]
        sandbox_key = network_settings["SandboxKey"]
        require(sandbox and Path(sandbox_key).is_absolute(),
                "Docker did not report a dedicated sandbox identity")
        require(self.namespace_identity(sandbox_key) == self.namespace_identity(f"/proc/{pid}/ns/net"),
                "Docker sandbox key and builder process refer to different network namespaces")
        profile = root("cat", f"/proc/{pid}/attr/current").stdout.decode().strip()
        require(profile.split(" ", maxsplit=1)[0] == "rootlesskit",
                "running builder process does not carry the managed AppArmor profile")
        require(all(self.namespace(pid, kind) != self.namespace("1", kind)
                    for kind in ("net", "pid", "ipc")),
                "rootless worker shares a host namespace")
        links = json.loads(root("nsenter", "-t", pid, "-n", "ip", "-j", "address",
                                "show", "dev", "eth0").stdout)
        endpoint, = links
        host_links = json.loads(root("ip", "-j", "link", "show", "master", self.bridge).stdout)
        peer, = (link for link in host_links if link["ifindex"] == endpoint["link_index"])
        require(endpoint["address"] == network[self.name]["MacAddress"]
                and any(address["local"] == network[self.name]["IPAddress"]
                        for address in endpoint["addr_info"] if address["family"] == "inet"),
                "builder Docker metadata and namespace identity differ")
        workers = docker("exec", self.name, "buildctl", "debug", "workers", "--verbose").stdout
        require(re.search(rb"worker\.oci\.process-mode:\s+sandbox", workers)
                and re.search(rb"worker\.network:\s+host", workers),
                "rootless process sandbox or managed worker network mode is missing")
        binding = BuilderBinding(node["Id"], sandbox, sandbox_key, peer["ifname"],
                                 peer["ifindex"], endpoint["address"], network[self.name]["IPAddress"])
        print(f"rootless {generation} container={binding.container} sandbox={binding.sandbox} "
              f"sandbox_key={Path(binding.sandbox_key).name} netns={namespace} "
              f"veth={binding.veth} ifindex={binding.ifindex}", flush=True)
        return binding

    @staticmethod
    def namespace(pid, kind):
        return root("readlink", f"/proc/{pid}/ns/{kind}").stdout.decode().strip()

    @staticmethod
    def namespace_identity(path):
        return root("stat", "-Lc", "%d:%i", "--", path).stdout.decode().strip()

    @staticmethod
    def sandbox_removed(binding):
        return root("test", "!", "-e", binding.sandbox_key, check=False).returncode == 0

    def remove_builder(self):
        if docker("container", "inspect", self.name, check=False).returncode == 0:
            docker("stop", "--time", "5", self.name)
            docker("rm", self.name)

    def bind_policy(self, binding):
        veth, mac, address = binding.veth, binding.mac, binding.address
        denied = [kind for kind in self.targets if kind != "allowed"]
        counters = "\n".join(f"counter {kind}_denied {{ }}" for kind in denied)
        restrictions = "\n".join(
            f'ip daddr {self.targets[kind]} tcp dport {self.ports[kind]} counter name {kind}_denied drop'
            for kind in denied
        )
        replacement = ""
        if self.nft_active:
            replacement = f"delete table bridge {self.name}\ndelete table inet {self.name}\n"
        rules = replacement + f"""
table bridge {self.name} {{
    counter stale_source {{ }}
    chain source {{
        type filter hook prerouting priority -300; policy accept;
        meta ibrname "{self.bridge}" iifname "{veth}" ether saddr {mac} ip saddr {address} accept
        meta ibrname "{self.bridge}" iifname "{veth}" ether saddr {mac} arp saddr ip {address} arp saddr ether {mac} accept
        meta ibrname "{self.bridge}" counter name stale_source drop
    }}
}}
table inet {self.name} {{
    {counters}
    chain egress {{
        ct state invalid drop
        ct state established,related accept
        ip saddr {address} ip daddr {self.targets["allowed"]} tcp dport {self.ports["allowed"]} accept
        {restrictions}
        drop
    }}
    chain forward {{
        type filter hook forward priority -10; policy accept;
        iifname "{self.bridge}" jump egress
    }}
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname "{self.bridge}" jump egress
    }}
}}
"""
        root("nft", "-f", "-", data=rules.encode())
        if not self.nft_active:
            self.resources.callback(root, "nft", "delete", "table", "bridge", self.name)
            self.resources.callback(root, "nft", "delete", "table", "inet", self.name)
        self.nft_active = True

    def counter(self, family, name):
        records = json.loads(root("nft", "-j", "list", "counter", family, self.name, name).stdout)
        counter, = (record["counter"] for record in records["nftables"] if "counter" in record)
        return counter["packets"]

    def probe(self, case, *, denied=False, stale=False, executable=None):
        self.sequence += 1
        context = f"/tmp/native-fixture-{self.sequence}"
        url = f"http://{self.targets[case]}:{self.ports[case]}/{self.sequence}"
        recipe = RUNTIME_COMMAND if executable else "FROM scratch\n"
        recipe += f"ADD {url} /origin.txt\n"
        docker("exec", self.name, "mkdir", context)
        self.copy_in(context + "/Dockerfile", recipe.encode())
        if executable:
            self.copy_in(context + "/proof-bin", executable.read_bytes(), executable=True)
        family, counter_name = ("bridge", "stale_source") if stale else ("inet", f"{case}_denied")
        count = self.counter(family, counter_name) if denied else 0
        result = docker(
            "exec", self.name, "timeout", "7s" if denied else "30s",
            "buildctl", "build", "--frontend", "dockerfile.v0", "--no-cache",
            "--local", f"dockerfile={context}", "--local", f"context={context}",
            "--output", f"type=local,dest={context}/out", timeout=40, check=False,
        )
        if denied:
            require(result.returncode != 0 and self.counter(family, counter_name) > count,
                    f"{case} fetch failed to match its expected denial rule")
        else:
            require(result.returncode == 0,
                    f"{case} positive fetch failed: {result.stderr.decode(errors='replace')[-2000:]}")
            require(docker("exec", self.name, "cat", context + "/out/origin.txt").stdout == PROOF,
                    f"{case} positive fetch returned incorrect content")
            if executable:
                require(docker("exec", self.name, "cat", context + "/out/proof").stdout == PROOF,
                        "rootless OCI process did not export the native execution output")

    def copy_in(self, path, data, *, executable=False):
        docker("exec", "-i", self.name, "sh", "-c", 'cat > "$1"', "copy", path, data=data)
        if executable:
            docker("exec", self.name, "chmod", "0755", path)

    def exercise(self, executable):
        with self.resources:
            self.setup()
            with listener(self.gateway) as port:
                self.start_endpoints(port)
                self.resources.callback(self.remove_builder)
                first = self.start_builder("initial")
                for case in self.targets:
                    self.probe(case)
                self.bind_policy(first)
                self.probe("allowed", executable=executable)
                for case in self.targets:
                    if case != "allowed":
                        self.probe(case, denied=True)
                self.remove_builder()
                require(docker("container", "inspect", first.container, check=False).returncode != 0,
                        "old builder container survived removal")
                eventually(lambda: self.sandbox_removed(first), "old builder Docker sandbox key survived removal")
                links = json.loads(root("ip", "-j", "link", "show", "master", self.bridge).stdout)
                require(not links, "old builder bridge endpoint survived removal")
                second = self.start_builder("replacement")
                # Linux may reuse a freed network namespace inode. Use Docker
                # sandbox identity and the observed kernel endpoint instead.
                require(first.container != second.container, "builder container ID was reused")
                require(first.sandbox != second.sandbox and first.sandbox_key != second.sandbox_key,
                        "builder Docker sandbox identity was reused")
                require((first.veth, first.ifindex) != (second.veth, second.ifindex),
                        "builder host veth identity was reused")
                self.probe("allowed", denied=True, stale=True)
                self.bind_policy(second)
                self.probe("allowed", executable=executable)
                for case in self.targets:
                    if case != "allowed":
                        self.probe(case, denied=True)
                print(f"rootless {self.digest} worker, allowed origin, four denied origins, "
                      "stale namespace denial and replacement binding passed")
        self.verify_cleanup()
        eventually(lambda: self.sandbox_removed(second), "replacement builder Docker sandbox key survived cleanup")

    def verify_cleanup(self):
        for kind, name in (("container", self.name), ("network", self.name), ("volume", self.cache)):
            require(docker(kind, "inspect", name, check=False).returncode != 0,
                    f"fixture {kind} survived cleanup")
        for family in ("bridge", "inet"):
            require(root("nft", "list", "table", family, self.name, check=False).returncode != 0,
                    f"fixture {family} nft table survived cleanup")
        require(root("ip", "link", "show", "dev", self.uplink, check=False).returncode != 0,
                "fixture origin uplink survived cleanup")
        require(root("ip", "link", "show", "dev", self.bridge, check=False).returncode != 0,
                "fixture builder bridge survived cleanup")
        require(self.name not in root("ip", "netns", "list").stdout.decode(),
                "fixture network namespace survived cleanup")


def serve_endpoints(addresses):
    # Private fixture process, started only in the disposable origin namespace.
    with contextlib.ExitStack() as cleanup:
        ports = {name: cleanup.enter_context(listener(address)) for name, address in addresses.items()}
        print(json.dumps(ports), flush=True)
        signal.pause()


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-runner", action="store_true", required=True)
    parser.add_argument("--platform", choices=("linux/amd64", "linux/arm64"), required=True)
    for variant in ("regular", "rootless"):
        parser.add_argument(f"--{variant}", required=True)
        parser.add_argument(f"--{variant}-config", required=True)
    args = parser.parse_args()
    for digest in (args.regular_config, args.rootless_config):
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "invalid OCI config digest")
    return args


def interrupted(signum, _frame):
    raise FixtureError(f"interrupted by signal {signum}")


def main():
    args = parse_args()
    native_arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    require(platform.system() == "Linux" and args.platform == f"linux/{native_arch}",
            "requires a matching native Linux runner")
    os.environ["DOCKER_HOST"] = DOCKER_SOCKET
    for variable in ("DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        os.environ.pop(variable, None)
    docker_version = output("docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
    require(docker_version == args.platform, "Docker Engine is not running natively")
    security = security_feature_names(docker_json("info", "--format", "{{json .SecurityOptions}}"))
    print(f"Docker Engine security features: {', '.join(sorted(security)) or 'none'}", flush=True)
    require("apparmor" in security and "rootless" not in security,
            "requires a rootful Docker Engine with AppArmor")
    root("true")
    engine_guard = Path(__file__).resolve().parents[4] / "scripts/ci/require-docker-engine.sh"
    print(output("bash", str(engine_guard)), flush=True)
    assert_image(args.regular, args.regular_config, args.platform)
    assert_image(args.rootless, args.rootless_config, args.platform)
    require(args.regular_config != args.rootless_config, "regular and rootless configs must differ")
    signal.signal(signal.SIGTERM, interrupted)

    with tempfile.TemporaryDirectory(prefix="concord-buildkit-native-") as scratch:
        workspace = Path(scratch)
        os.environ["BUILDX_CONFIG"] = str(workspace / "buildx")
        # Execute an inert native program in each worker without a registry
        # Dockerfile frontend, base image, or build-time external request.
        source = workspace / "proof.c"
        source.write_text(
            '#include <stdio.h>\n'
            'int main(void) {\n'
            '    FILE *out = fopen("/proof", "w");\n'
            '    if (!out) return 1;\n'
            '    if (fputs("BuildKit native fixture\\n", out) < 0) return 2;\n'
            '    return fclose(out) != 0;\n'
            '}\n'
        )
        executable = workspace / "proof-bin"
        run("gcc", "-static", "-O2", "-o", str(executable), str(source))
        name = "cvbk" + secrets.token_hex(4)
        regular_smoke(name, workspace, executable, args)
        RootlessFixture(name, args.rootless_config, workspace).exercise(executable)
        print("native fixture resources removed", flush=True)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--serve":
            serve_endpoints(json.loads(sys.argv[2]))
        else:
            main()
    except (FixtureError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        sys.exit(f"native BuildKit fixture: {error}")
