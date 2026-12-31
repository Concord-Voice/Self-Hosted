#!/usr/bin/env bash
# Loopback nginx test for #866: every log that the public and admin vhosts can
# write holds only a minute, a route class, a status and a latency bucket.
#
# The real templates run behind a base config that logs like a distro default
# (combined access format, info-level errors), so a request that escapes the
# vhosts' own directives shows up in those two files. Runs once with the admin
# vhost and once without it, because the first vhost loaded is the TLS default.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
NGINX_BIN="$(command -v nginx 2>/dev/null || true)"
[[ -n "$NGINX_BIN" || ! -x /usr/sbin/nginx ]] || NGINX_BIN=/usr/sbin/nginx
if [[ -z "$NGINX_BIN" ]]; then
  [[ "${CI:-}" != true ]] || { echo "FAIL: nginx binary not found in CI" >&2; exit 1; }
  echo "SKIP: nginx binary not available locally (CI runs this test)"
  exit 0
fi
# The test needs nginx -e (1.19.5) and a second loopback address (not on stock macOS).
if [[ "$("$NGINX_BIN" -h 2>&1)" != *"-e filename"* ]] ||
  ! python3 -c 'import socket; socket.socket().bind(("127.0.0.77", 0))' 2>/dev/null; then
  [[ "${CI:-}" != true ]] || { echo "FAIL: nginx -e or 127.0.0.77 is not available in CI" >&2; exit 1; }
  echo "SKIP: nginx -e or 127.0.0.77 is not available locally (CI runs this test)"
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/concord-nginx-logs.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1

python3 - "$ROOT/infrastructure/deploy/nginx" "$WORK" "$NGINX_BIN" <<'PY'
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SRC, WORK, NGINX = sys.argv[1:4]
CLIENT = "127.0.0.77"  # a loopback source nginx itself never binds
ADMIN = "codename-canary.example"
UUID = "3f2b8c1e-0000-4000-8000-00000000cafe"
HEADERS = {
    "User-Agent": "agent-canary/1.0",
    "Referer": "https://referrer-canary.example/",
    "Authorization": "Basic dXNlci1jYW5hcnk6cGFzcw==",  # user-canary:pass
    "Cookie": "session=cookie-canary",
    "X-Forwarded-For": "203.0.113.77",
    "X-Device-Name": "device-canary",
}
CANARIES = [CLIENT, "203.0.113.77", UUID, "canary", "dXNlci1jYW5hcnk6cGFzcw", "Nmap",
            "GET ", "HTTP/1", "localhost"]
LINE = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d(?:Z|[+-]\d\d:\d\d) "
    r"route=(auth|websocket|signaling|upload|updates|api|admin_api|admin_ui|acme|unmatched) "
    r"status=(\d{3}) "
    r"latency=(lt_100ms|100ms_to_1s|1s_to_5s|ge_5s)"
)
failures = []


def check(ok, message):
    print(("PASS: " if ok else "FAIL: ") + message)
    if not ok:
        failures.append(message)


def free_ports(count):
    held = [socket.socket() for _ in range(count)]  # open together, so all differ
    for s in held:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


def wait_for(ready):
    for _ in range(100):
        if ready():
            return True
        time.sleep(0.05)
    return False


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        Upstream.seen.append((self.path, dict(self.headers)))
        if "slow" in self.path:
            time.sleep(0.15)
        self.send_response(403 if "denied" in self.path or "/ws" in self.path else 200)
        self.send_header("Content-Length", "0")
        self.end_headers()


upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
HTTP, HTTPS, DEAD = free_ports(3)
threading.Thread(target=upstream.serve_forever, daemon=True).start()


def render(name, logs):
    text = open(f"{SRC}/{name}", encoding="utf-8").read()
    text = re.sub(r"listen \[::\]:\d+[^;]*;", "", text)
    text = text.replace("listen 80;", f"listen 127.0.0.1:{HTTP};")
    text = text.replace("listen 443 ssl", f"listen 127.0.0.1:{HTTPS} ssl")
    text = text.replace("server 127.0.0.1:8080;", f"server 127.0.0.1:{upstream.server_port};")
    text = text.replace("server 127.0.0.1:3000;", f"server 127.0.0.1:{DEAD};")
    text = re.sub(r"(ssl_certificate\s+)[^;]+;", rf"\g<1>{WORK}/cert.pem;", text)
    text = re.sub(r"(ssl_certificate_key\s+)[^;]+;", rf"\g<1>{WORK}/key.pem;", text)
    text = text.replace("${ADMIN_DOMAIN}", ADMIN).replace("/var/log/nginx/", logs + "/")
    path = f"{logs}/../{name}.conf"
    open(path, "w", encoding="utf-8").write(text)
    return path


def send(raw, tls=True, sni="api.concordvoice.chat"):
    """Send bytes from CLIENT and return the status, or None on a bare close."""
    port = HTTPS if tls else HTTP
    with socket.create_connection(("127.0.0.1", port), 5, source_address=(CLIENT, 0)) as sock:
        try:
            if tls and sni != "raw":
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=sni)
            sock.sendall(raw)
            head = sock.recv(4096)
        except OSError:
            return None
    match = re.match(rb"HTTP/1\.\d (\d{3})", head)
    return int(match[1]) if match else None


def get(path, host="api.concordvoice.chat", tls=True, sni=None, **extra):
    fields = {"Host": host, "Connection": "close", **HEADERS, **extra}
    raw = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in fields.items()) + "\r\n"
    return send(raw.encode(), tls, sni or host)


def read_logs(logs):
    return {n: open(f"{logs}/{n}", encoding="utf-8", errors="replace").read() for n in sorted(os.listdir(logs))}


def run(admin):
    label = "admin on" if admin else "admin off"
    base = f"{WORK}/{'admin' if admin else 'public'}"
    logs = f"{base}/logs"
    os.makedirs(logs)
    includes = [render("concordvoice.conf", logs)]
    if admin:  # conf.d loads before sites-enabled
        includes.insert(0, render("admin-console.conf.template", logs))
    temps = "".join(f"{t}_temp_path {base}/{t};" for t in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    open(f"{base}/nginx.conf", "w").write(
        f"worker_processes 1; daemon off; pid {base}/pid; error_log {logs}/base-error.log info;\n"
        f"events {{ worker_connections 256; }}\nhttp {{ {temps} access_log {logs}/base-access.log;\n"
        + "".join(f"include {i};\n" for i in includes) + "}\n")
    cmd = [NGINX, "-p", base, "-e", f"{logs}/base-error.log", "-c", f"{base}/nginx.conf"]
    subprocess.run([*cmd, "-t", "-q"], check=True)
    proc = subprocess.Popen(cmd)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", HTTPS), 0.5).close()
                break
            except OSError:
                time.sleep(0.05)

        # (file, route, status) that each request must leave behind.
        want = []

        def expect(got, status, file, route):
            check(got == (None if status == 444 else status), f"{label}: {route} answers {status}")
            want.append((file, route, str(status)))

        q = "?token=token-canary&city=location-canary"
        expect(get(f"/api/v1/servers/{UUID}/messages{q}"), 200, "access.log", "api")
        expect(get(f"/api/v1/invites/code-canary/denied{q}"), 403, "access.log", "api")
        expect(get(f"/api/v1/friends/code-canary{q}"), 200, "access.log", "api")
        expect(get("/api/v1/auth/slow-canary"), 200, "access.log", "auth")
        expect(get(f"/api/v1/ws{q}", Upgrade="websocket", Connection="upgrade"), 403, "access.log", "websocket")
        expect(get("/api/v1/media/upload/name-canary"), 200, "access.log", "upload")
        expect(get("/api/v1/updates/canary.zip"), 200, "access.log", "updates")
        expect(get(f"/socket.io/{q}"), 502, "access.log", "signaling")
        expect(get(f"/address-canary/{UUID}{q}"), 404, "access.log", "unmatched")
        expect(get(f"/api/v1/x{q}", tls=False), 301, "access.log", "api")
        expect(get(f"/api/v1/ws{q}", tls=False), 301, "access.log", "websocket")
        expect(get("/.well-known/acme-challenge/token-canary", tls=False), 404, "access.log", "acme")
        expect(get(f"/api/v1/scan-canary{q}", **{"User-Agent": "Nmap"}), 200, "scanner.log", "api")
        expect(get(f"/socket.io/{q}", host="media.concordvoice.chat"), 502, "media-access.log", "signaling")
        expect(get(f"/canary{q}", host="turn.concordvoice.chat"), 444, "turn-access.log", "unmatched")
        expect(get(f"/canary{q}", host="unknown-canary.example", tls=False), 444, "access.log", "unmatched")
        expect(send(b"GET /canary HTTP/1.1\r\nX-Canary: canary\r\n\r\n"), 400, "access.log", "unmatched")
        limited = [get(f"/api/v1/auth/canary{i}") for i in range(40)]
        check(429 in limited, f"{label}: the auth limit still refuses a burst")
        want.append(("access.log", "auth", "429"))
        if admin:
            expect(get(f"/admin/api/v1/users/{UUID}{q}", host=ADMIN), 200, "access.log", "admin_api")
            expect(get(f"/admin/api/v1/denied{q}", host=ADMIN), 403, "access.log", "admin_api")
            expect(get(f"/admin{q}", host=ADMIN), 308, "access.log", "admin_ui")
            expect(get(f"/canary{q}", host=ADMIN), 404, "access.log", "unmatched")
        # Handled by the default TLS vhost before any Host is known.
        expect(get(f"/canary{q}", host="unknown-canary.example"), 444, "access.log", "unmatched")
        send(b"canary", sni="raw")
        send(b"\x16\x03\x01\x00\x06canary", sni="raw")  # a corrupt TLS record
        old = ssl.create_default_context()
        old.check_hostname, old.verify_mode = False, ssl.CERT_NONE
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        try:
            with socket.create_connection(("127.0.0.1", HTTPS), 5, source_address=(CLIENT, 0)) as sock:
                old.wrap_socket(sock, server_hostname="api.concordvoice.chat").close()
            refused = False
        except (ssl.SSLError, ConnectionResetError):
            refused = True
        check(refused, f"{label}: a TLS 1.2 handshake fails")
        send(b"GET /canary HTTP/1.1\r\nHost: api.concordvoice.chat\r\n\r\n", sni=None)

        before = read_logs(logs)
        proc.send_signal(signal.SIGHUP)
        # The old worker says this once the new one accepts connections.
        check(wait_for(lambda: "gracefully shutting down" in read_logs(logs)["base-error.log"]), f"{label}: nginx reloads")
        expect(get("/api/v1/updates/after-canary"), 200, "access.log", "updates")
        check(wait_for(lambda: len(read_logs(logs)["access.log"]) > len(before["access.log"])),
              f"{label}: logging continues after a reload")
        after = read_logs(logs)
        check(all(after[n].startswith(before[n]) for n in before), f"{label}: a reload leaves old lines as written")

        check(after.pop("base-access.log") == "", f"{label}: no request reaches the base access log")
        for name, text in after.items():
            leaks = [c for c in CANARIES if c in text]
            check(not leaks, f"{label}: {name} holds no request detail {leaks or ''}")
        after.pop("base-error.log")
        seen = Counter()
        for name, text in after.items():
            lines = text.splitlines()
            bad = [line for line in lines if not LINE.fullmatch(line)]
            check(bool(lines) and not bad, f"{label}: {name} holds only the four fields {bad[:1] or ''}")
            seen.update((name, *LINE.fullmatch(line).groups()[:2]) for line in lines if line not in bad)
        missing = Counter(want) - seen
        check(not missing, f"{label}: every request is counted under its class {missing or ''}")
        check("route=auth status=200 latency=100ms_to_1s" in after["access.log"], f"{label}: a slow request is bucketed")
    finally:
        proc.send_signal(signal.SIGQUIT)
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()


run(admin=False)
run(admin=True)
path, fields = next(s for s in Upstream.seen if UUID in s[0] and s[0].startswith("/api/"))
check("token-canary" in path and fields.get("X-Forwarded-For") == CLIENT and fields.get("X-Real-IP") == CLIENT,
      "the control plane still receives the full request and client address")
sys.exit(bool(failures))
PY
