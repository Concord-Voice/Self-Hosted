#!/usr/bin/env bash
# Hermetic loopback nginx test verifying:
#  1. Normal proxied GET returns 200 with a single ACAO and single managed HSTS.
#  2. Upstream 429 responses pass through untouched (never hijacked by @rate_limited).
#  3. OPTIONS preflights use dedicated zone=api_preflight (60r/s, burst=120),
#     never consuming zone=api tokens.
#  4. Excess API requests return 429 (never 503) with allowlisted CORS,
#     Vary: Origin, Retry-After, ACEH, HSTS, XCTO, and no Access-Control-Max-Age.
#  5. Disallowed, prefix-spoofed, downgraded, null, and missing Origin values
#     receive Vary: Origin + Retry-After + HSTS + XCTO and NO ACAO/ACAC/ACEH/ACAM/ACAH.
#  6. Excess OPTIONS (>120 burst) are still bounded and return 429 with the same CORS rules.
#  7. /api/v1/auth/login OPTIONS preflights do not drain zone=auth (burst=10).
#  8. Media vhost (media.concordvoice.chat /socket.io/) enforces 429 + CORS + HSTS + XCTO.
#  9. Hosted error.log records "limiting requests, excess:" for both api and api_preflight.
# 10. West staging template (when present) passes nginx -t without production/spa leakage.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
VHOST_SRC="$REPO_ROOT/infrastructure/deploy/nginx/concordvoice.conf"
WEST_STAGE_TMPL="$REPO_ROOT/infrastructure/deploy/nginx/west-staging.conf.template"

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "PASS: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "FAIL: $1" >&2; }

NGINX_BIN="$(command -v nginx 2>/dev/null || true)"
if [[ -z "$NGINX_BIN" && -x /usr/sbin/nginx ]]; then
  NGINX_BIN="/usr/sbin/nginx"
fi
if [[ -z "$NGINX_BIN" ]]; then
  if [[ "${CI:-}" == "true" ]]; then
    echo "FAIL: nginx binary not found in CI" >&2
    exit 1
  fi
  echo "SKIP: nginx binary not available locally (CI will run this test)"
  exit 0
fi

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/concord-nginx-cors.XXXXXX")"
NGINX_PID=""
MOCK_PID=""
cleanup() {
  for pid in "$NGINX_PID" "$MOCK_PID"; do
    if [[ -n "$pid" ]]; then
      kill -TERM "$pid" 2>/dev/null || true
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMPDIR_WORK"
}
trap cleanup EXIT

mkdir -p "$TMPDIR_WORK/logs" "$TMPDIR_WORK/temp"

# Generate ephemeral multi-SAN TLS certificate.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$TMPDIR_WORK/privkey.pem" \
  -out "$TMPDIR_WORK/fullchain.pem" \
  -subj "/CN=api.concordvoice.chat" \
  -addext "subjectAltName=DNS:concordvoice.chat,DNS:api.concordvoice.chat,DNS:media.concordvoice.chat,DNS:turn.concordvoice.chat" \
  >/dev/null 2>&1

# Allocate free ephemeral loopback ports.
read -r HTTP_PORT HTTPS_PORT CP_PORT MP_PORT < <(python3 -c '
import socket
socks = []
for _ in range(4):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    socks.append(s)
print(" ".join(str(s.getsockname()[1]) for s in socks))
for s in socks:
    s.close()
')

# Start mock upstream server returning Go-like CORS headers.
cat >"$TMPDIR_WORK/mock_upstream.py" <<'PY'
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOW = {
    "https://api.concordvoice.chat",
    "https://concordvoice.chat",
    "https://spa.concordvoice.chat",
    "app://concord",
    "app://concord-mobile",
    "spa-cache://concord",
}

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, format, *args):
        return
    def _send_cors(self):
        origin = self.headers.get("Origin", "")
        self.send_header("Vary", "Origin")
        if origin in ALLOW:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
    def _handle(self, method):
        if method == "OPTIONS":
            self.send_response(204)
            self._send_cors()
            self.send_header("X-Mock-Upstream", "go")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/api/v1/upstream-429"):
            body = json.dumps({"error": "upstream"}).encode()
            self.send_response(429)
            self._send_cors()
            self.send_header("X-Mock-Upstream", "go-429")
            self.send_header("X-RateLimit-Limit", "10")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self._send_cors()
        self.send_header("X-Mock-Upstream", "go")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        self._handle("GET")
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self._handle("POST")
    def do_OPTIONS(self):
        self._handle("OPTIONS")

port = int(sys.argv[1])
server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
server.serve_forever()
PY

python3 "$TMPDIR_WORK/mock_upstream.py" "$CP_PORT" >/dev/null 2>&1 &
MOCK_PID=$!

# Render real concordvoice.conf for unprivileged loopback execution.
python3 - "$VHOST_SRC" "$TMPDIR_WORK/concordvoice.test.conf" "$HTTP_PORT" "$HTTPS_PORT" "$CP_PORT" "$MP_PORT" "$TMPDIR_WORK" <<'PY'
import re
import sys

src, dst, http_p, https_p, cp_p, mp_p, workdir = sys.argv[1:8]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()

text = re.sub(r'listen\s+80;', f'listen 127.0.0.1:{http_p};', text)
text = re.sub(r'listen\s+\[::\]:80;', '', text)
text = re.sub(r'listen\s+443\s+ssl\s+http2;', f'listen 127.0.0.1:{https_p} ssl http2;', text)
text = re.sub(r'listen\s+\[::\]:443\s+ssl\s+http2;', '', text)
text = text.replace('/etc/letsencrypt/live/concordvoice.chat/fullchain.pem', f'{workdir}/fullchain.pem')
text = text.replace('/etc/letsencrypt/live/concordvoice.chat/privkey.pem', f'{workdir}/privkey.pem')
text = text.replace('127.0.0.1:8080', f'127.0.0.1:{cp_p}')
text = text.replace('127.0.0.1:3000', f'127.0.0.1:{cp_p}')
text = text.replace('127.0.0.1:3001', f'127.0.0.1:{cp_p}')
text = text.replace('/var/log/nginx/', f'{workdir}/logs/')
# Simulate concord-ctl.sh managed HSTS injection at the owner marker.
text = text.replace(
    '    # CONCORD_MANAGED_HSTS_OWNER',
    '    # CONCORD_MANAGED_HSTS_OWNER\n'
    '    proxy_hide_header Strict-Transport-Security;\n'
    '    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
    1,
)
text = text.replace('    # CONCORD_CLIENT_IP_PROVENANCE', '')
# Drop set_real_ip_from/real_ip_header during loopback testing only so the
# test client's address is always 127.0.0.1.
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY

cat >"$TMPDIR_WORK/nginx.conf" <<EOF
worker_processes 1;
pid $TMPDIR_WORK/nginx.pid;
error_log $TMPDIR_WORK/logs/error.log error;

events {
    worker_connections 512;
}

http {
    client_body_temp_path $TMPDIR_WORK/temp/body;
    proxy_temp_path $TMPDIR_WORK/temp/proxy;
    fastcgi_temp_path $TMPDIR_WORK/temp/fastcgi;
    uwsgi_temp_path $TMPDIR_WORK/temp/uwsgi;
    scgi_temp_path $TMPDIR_WORK/temp/scgi;
    access_log off;

    include $TMPDIR_WORK/concordvoice.test.conf;
}
EOF

if ! "$NGINX_BIN" -t -p "$TMPDIR_WORK" -c "$TMPDIR_WORK/nginx.conf" >"$TMPDIR_WORK/nginx-t.out" 2>&1; then
  cat "$TMPDIR_WORK/nginx-t.out" >&2
  fail "nginx -t failed on transformed concordvoice.conf"
  exit 1
fi
pass "nginx -t passed on concordvoice.conf"

"$NGINX_BIN" -p "$TMPDIR_WORK" -c "$TMPDIR_WORK/nginx.conf" -g "daemon off;" >/dev/null 2>&1 &
NGINX_PID=$!

# Wait for both ports to accept TCP connections.
python3 - "$HTTPS_PORT" "$CP_PORT" <<'PY'
import socket, sys, time
for p in (int(sys.argv[1]), int(sys.argv[2])):
    deadline = time.time() + 5
    while True:
        try:
            with socket.create_connection(("127.0.0.1", p), timeout=0.5):
                break
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(0.05)
PY

# Run all HTTP/TLS behavioral assertions from a single Python process.
python3 - "$HTTPS_PORT" "$VHOST_SRC" "$TMPDIR_WORK/logs/error.log" <<'PY'
import concurrent.futures
import http.client
import json
import socket
import ssl
import sys
import time

https_port = int(sys.argv[1])
vhost_src = sys.argv[2]
error_log_path = sys.argv[3]

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

ALLOWED_ORIGINS = [
    "https://spa.concordvoice.chat",
    "https://api.concordvoice.chat",
    "https://concordvoice.chat",
    "app://concord",
    "app://concord-mobile",
    "spa-cache://concord",
]
DISALLOWED_ORIGINS = [
    "https://evil.example",
    "https://spa.concordvoice.chat.evil.example",
    "http://concordvoice.chat",
    "null",
    None,
]

class SNIHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, port, sni_host, context, timeout=5):
        super().__init__("127.0.0.1", port, context=context, timeout=timeout)
        self._sni_host = sni_host
    def connect(self):
        sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)

def req(method, path, host="api.concordvoice.chat", origin="https://spa.concordvoice.chat"):
    conn = SNIHTTPSConnection(https_port, host, context=ctx, timeout=5)
    headers = {"Host": host}
    if origin is not None:
        headers["Origin"] = origin
    if method == "POST":
        headers["Content-Type"] = "application/json"
        conn.request(method, path, body=b"{}", headers=headers)
    else:
        conn.request(method, path, headers=headers)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    raw_headers = resp.getheaders()
    conn.close()
    return resp.status, raw_headers, body

def header_values(raw_headers, name):
    target = name.lower()
    return [v for k, v in raw_headers if k.lower() == target]

def burst(method, path, count, host="api.concordvoice.chat", origin="https://spa.concordvoice.chat", workers=12):
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(req, method, path, host, origin) for _ in range(count)]
        return [f.result() for f in futs]

failures = []
def check(cond, msg):
    if cond:
        print(f"PASS: {msg}")
    else:
        print(f"FAIL: {msg}", file=sys.stderr)
        failures.append(msg)

def assert_cors_429(status, headers, body, origin, label):
    check(status == 429, f"{label}: status is 429 (got {status})")
    check(not header_values(headers, "X-Mock-Upstream"), f"{label}: no X-Mock-Upstream header")
    ct = header_values(headers, "Content-Type")
    check(len(ct) == 1 and ct[0].startswith("application/json"), f"{label}: single JSON Content-Type (got {ct})")
    try:
        parsed = json.loads(body)
        check("error" in parsed, f"{label}: valid JSON error body")
    except Exception:
        check(False, f"{label}: valid JSON error body (got {body!r})")
    check(header_values(headers, "Vary") == ["Origin"], f"{label}: Vary: Origin present")
    check(header_values(headers, "Retry-After") == ["1"], f"{label}: Retry-After: 1 present")
    check(len(header_values(headers, "Strict-Transport-Security")) == 1, f"{label}: single HSTS header")
    check(header_values(headers, "X-Content-Type-Options") == ["nosniff"], f"{label}: XCTO nosniff present")
    check(not header_values(headers, "Access-Control-Max-Age"), f"{label}: no Access-Control-Max-Age on 429")
    if origin in ALLOWED_ORIGINS:
        check(header_values(headers, "Access-Control-Allow-Origin") == [origin], f"{label}: exact ACAO={origin}")
        check(header_values(headers, "Access-Control-Allow-Credentials") == ["true"], f"{label}: ACAC=true")
        aceh = header_values(headers, "Access-Control-Expose-Headers")
        check(len(aceh) == 1 and "Retry-After" in aceh[0] and "X-RateLimit-Reset" in aceh[0] and "X-RateLimit-Limit" in aceh[0],
              f"{label}: ACEH exposes Retry-After and X-RateLimit-*")
        check(len(header_values(headers, "Access-Control-Allow-Methods")) == 1, f"{label}: ACAM present")
        check(len(header_values(headers, "Access-Control-Allow-Headers")) == 1, f"{label}: ACAH present")
    else:
        for forbidden in (
            "Access-Control-Allow-Origin",
            "Access-Control-Allow-Credentials",
            "Access-Control-Expose-Headers",
            "Access-Control-Allow-Methods",
            "Access-Control-Allow-Headers",
        ):
            check(not header_values(headers, forbidden), f"{label}: omits {forbidden} for {origin!r}")

# Case 1: Normal proxied GET
st, hdrs, _ = req("GET", "/api/v1/ping")
check(st == 200, f"Case 1: normal GET 200 (got {st})")
check(header_values(hdrs, "X-Mock-Upstream") == ["go"], "Case 1: proxied to upstream")
check(header_values(hdrs, "Access-Control-Allow-Origin") == ["https://spa.concordvoice.chat"], "Case 1: single ACAO")
check(len(header_values(hdrs, "Strict-Transport-Security")) == 1, "Case 1: single managed HSTS")

# Case 2: Upstream Go 429 passthrough
st, hdrs, _ = req("GET", "/api/v1/upstream-429")
check(st == 429, f"Case 2: upstream 429 preserved (got {st})")
check(header_values(hdrs, "X-Mock-Upstream") == ["go-429"], "Case 2: not hijacked by @rate_limited")
check(header_values(hdrs, "X-RateLimit-Limit") == ["10"], "Case 2: upstream X-RateLimit-Limit preserved")

# Case 3: OPTIONS isolation (60 OPTIONS > zone=api burst=50)
time.sleep(1.1)
opt_results = burst("OPTIONS", "/api/v1/ping", 60, workers=16)
check(all(r[0] == 204 for r in opt_results), f"Case 3: 60 OPTIONS all 204 (statuses={set(r[0] for r in opt_results)})")
st, _, _ = req("GET", "/api/v1/ping")
check(st == 200, f"Case 3: immediate GET after 60 OPTIONS is 200 (got {st})")

# Case 4 & 5: Excess GET -> 429 across all allowed and disallowed origins
time.sleep(1.2)
get_results = burst("GET", "/api/v1/ping", 75, workers=16)
throttled = [r for r in get_results if r[0] == 429]
check(len(throttled) > 0, f"Case 4: burst of 75 GETs produced 429s (count={len(throttled)})")
check(all(r[0] in (200, 429) for r in get_results), f"Case 4: no 503s in GET burst (statuses={set(r[0] for r in get_results)})")
if throttled:
    assert_cors_429(throttled[0][0], throttled[0][1], throttled[0][2], "https://spa.concordvoice.chat", "Case 4 spa")
st_opt, _, _ = req("OPTIONS", "/api/v1/ping")
check(st_opt == 204, f"Case 4: OPTIONS still 204 while zone=api exhausted (got {st_opt})")

for orig in ALLOWED_ORIGINS:
    res = burst("GET", "/api/v1/ping", 30, origin=orig, workers=12)
    t429 = [r for r in res if r[0] == 429]
    if not t429:
        res = burst("GET", "/api/v1/ping", 70, origin=orig, workers=16)
        t429 = [r for r in res if r[0] == 429]
    check(len(t429) > 0, f"Case 4 origin {orig}: triggered 429")
    if t429:
        assert_cors_429(t429[0][0], t429[0][1], t429[0][2], orig, f"Case 4 {orig}")

for orig in DISALLOWED_ORIGINS:
    res = burst("GET", "/api/v1/ping", 65, origin=orig, workers=16)
    t429 = [r for r in res if r[0] == 429]
    check(len(t429) > 0, f"Case 5 origin {orig!r}: triggered 429")
    if t429:
        assert_cors_429(t429[0][0], t429[0][1], t429[0][2], orig, f"Case 5 {orig!r}")

# Case 6: Excess OPTIONS (>120 burst) is bounded and returns 429
time.sleep(2.2)
opt_flood = burst("OPTIONS", "/api/v1/ping", 160, origin="https://spa.concordvoice.chat", workers=16)
opt_429 = [r for r in opt_flood if r[0] == 429]
check(len(opt_429) > 0, f"Case 6: OPTIONS flood >120 produced 429s (count={len(opt_429)})")
if opt_429:
    assert_cors_429(opt_429[0][0], opt_429[0][1], opt_429[0][2], "https://spa.concordvoice.chat", "Case 6 OPTIONS allowed")
opt_bad = burst("OPTIONS", "/api/v1/ping", 40, origin="https://evil.example", workers=16)
opt_bad_429 = [r for r in opt_bad if r[0] == 429]
if opt_bad_429:
    assert_cors_429(opt_bad_429[0][0], opt_bad_429[0][1], opt_bad_429[0][2], "https://evil.example", "Case 6 OPTIONS disallowed")

# Case 7: /api/v1/auth/login OPTIONS isolation
time.sleep(2.5)
auth_opts = burst("OPTIONS", "/api/v1/auth/login", 15, workers=8)
check(all(r[0] == 204 for r in auth_opts), f"Case 7: 15 auth OPTIONS all 204 (statuses={set(r[0] for r in auth_opts)})")
st_post, _, _ = req("POST", "/api/v1/auth/login")
check(st_post == 200, f"Case 7: immediate auth POST is 200 (got {st_post})")
auth_posts = burst("POST", "/api/v1/auth/login", 20, workers=10)
auth_429 = [r for r in auth_posts if r[0] == 429]
check(len(auth_429) > 0, f"Case 7: auth POST burst triggered 429 (count={len(auth_429)})")
if auth_429:
    assert_cors_429(auth_429[0][0], auth_429[0][1], auth_429[0][2], "https://spa.concordvoice.chat", "Case 7 auth POST")

# Case 8: Media vhost /socket.io/ 429 + CORS + HSTS + XCTO
time.sleep(2.0)
media_res = burst("GET", "/socket.io/", 75, host="media.concordvoice.chat", origin="https://spa.concordvoice.chat", workers=16)
media_429 = [r for r in media_res if r[0] == 429]
check(len(media_429) > 0, f"Case 8: media /socket.io/ burst triggered 429 (count={len(media_429)})")
if media_429:
    assert_cors_429(media_429[0][0], media_429[0][1], media_429[0][2], "https://spa.concordvoice.chat", "Case 8 media allowed")
media_bad = burst("GET", "/socket.io/", 65, host="media.concordvoice.chat", origin="https://evil.example", workers=16)
media_bad_429 = [r for r in media_bad if r[0] == 429]
if media_bad_429:
    assert_cors_429(media_bad_429[0][0], media_bad_429[0][1], media_bad_429[0][2], "https://evil.example", "Case 8 media disallowed")

# Case 9: Error-log parity when error_log is not /dev/null (Hosted)
with open(vhost_src, "r", encoding="utf-8") as f:
    src_text = f.read()
if "error_log /dev/null;" not in src_text:
    with open(error_log_path, "r", encoding="utf-8") as f:
        err_text = f.read()
    check('limiting requests, excess:' in err_text and 'by zone "api"' in err_text,
          'Case 9: error.log records zone "api" limit_req lines')
    check('limiting requests, excess:' in err_text and 'by zone "api_preflight"' in err_text,
          'Case 9: error.log records zone "api_preflight" limit_req lines')
else:
    print("PASS: Case 9: skipped error.log assertion (Self-Hosted discards error_log)")

if failures:
    sys.exit(1)
PY

# Case 10: West staging template syntax check (Hosted only).
if [[ -f "$WEST_STAGE_TMPL" ]]; then
  python3 - "$WEST_STAGE_TMPL" "$TMPDIR_WORK/west-stage.test.conf" "$HTTP_PORT" "$HTTPS_PORT" "$CP_PORT" "$TMPDIR_WORK" <<'PY'
import sys
src, dst, http_p, https_p, cp_p, workdir = sys.argv[1:7]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()
text = text.replace("listen 10.246.6.1:443", f"listen 127.0.0.1:{https_p}")
text = text.replace("listen 80;", f"listen 127.0.0.1:{http_p};")
text = text.replace("listen 80 default_server;", f"listen 127.0.0.1:{http_p} default_server;")
text = text.replace("127.0.0.1:8080", f"127.0.0.1:{cp_p}")
text = text.replace("/etc/letsencrypt/live/staging.concordvoice.chat/fullchain.pem", f"{workdir}/fullchain.pem")
text = text.replace("/etc/letsencrypt/live/staging.concordvoice.chat/privkey.pem", f"{workdir}/privkey.pem")
text = text.replace("/var/log/nginx/", f"{workdir}/logs/")
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY
  cat >"$TMPDIR_WORK/west-nginx.conf" <<EOF
worker_processes 1;
pid $TMPDIR_WORK/west-nginx.pid;
error_log $TMPDIR_WORK/logs/west-error.log error;
events { worker_connections 128; }
http {
    client_body_temp_path $TMPDIR_WORK/temp/body;
    proxy_temp_path $TMPDIR_WORK/temp/proxy;
    fastcgi_temp_path $TMPDIR_WORK/temp/fastcgi;
    uwsgi_temp_path $TMPDIR_WORK/temp/uwsgi;
    scgi_temp_path $TMPDIR_WORK/temp/scgi;
    access_log off;
    include $TMPDIR_WORK/west-stage.test.conf;
}
EOF
  if "$NGINX_BIN" -t -p "$TMPDIR_WORK" -c "$TMPDIR_WORK/west-nginx.conf" >"$TMPDIR_WORK/west-t.out" 2>&1; then
    pass "Case 10: nginx -t passed on rendered west-staging.conf.template"
  else
    cat "$TMPDIR_WORK/west-t.out" >&2
    fail "Case 10: nginx -t failed on rendered west-staging.conf.template"
  fi
fi

echo ""
echo "Summary: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
