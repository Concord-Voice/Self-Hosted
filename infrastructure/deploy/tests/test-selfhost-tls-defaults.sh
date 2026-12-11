#!/usr/bin/env bash
# Static, installer-rendered, and live nginx TLS 1.3 / coturn defaults tests (#592).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
NGINX_VHOST="$ROOT/infrastructure/deploy/nginx/concordvoice.conf"
ADMIN_TEMPLATE="$ROOT/infrastructure/deploy/nginx/admin-console.conf.template"
COTURN_CONF="$ROOT/infrastructure/docker/coturn/turnserver.conf"
INSTALLER="$ROOT/infrastructure/deploy/install-selfhost.sh"

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
skip_or_fail() {
  if [[ -n "${CI:-}" ]]; then
    printf 'FAIL: %s (CI is set, so this is not a skip)\n' "$1" >&2
    exit 1
  fi
  printf 'SKIP: test-selfhost-tls-defaults: %s\n' "$1"
  exit 0
}

command -v python3 >/dev/null 2>&1 || fail 'python3 is required'

TMP="$(mktemp -d)"
chmod 0700 "$TMP"
NG="$TMP/nginx"

cleanup() {
  local pid deadline
  if [[ -s "$NG/nginx.pid" ]]; then
    pid="$(cat "$NG/nginx.pid" 2>/dev/null || true)"
    if [[ "$pid" =~ ^[1-9][0-9]*$ ]]; then
      kill -TERM "$pid" 2>/dev/null || true
      deadline=$((SECONDS + 5))
      while kill -0 "$pid" 2>/dev/null && (( SECONDS < deadline )); do
        sleep 0.05
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
    fi
  fi
  rm -rf -- "$TMP"
}
trap cleanup EXIT

# ── 1. Static config checks ───────────────────────────────────────────────────

check_nginx_tls13_file() {
  local path=$1 expected_servers=$2 expected_marker=$3
  python3 - "$path" "$expected_servers" "$expected_marker" <<'PY'
import pathlib, re, sys

path = pathlib.Path(sys.argv[1])
expected_servers = int(sys.argv[2])
expected_marker = sys.argv[3]
text = path.read_text(encoding="utf-8")

if "TLSv1.2" in text:
    sys.exit(f"FAIL: {path} must not reference TLSv1.2")
if re.search(r"^\s*ssl_ciphers\b", text, re.MULTILINE):
    sys.exit(f"FAIL: {path} must not declare ssl_ciphers")
if expected_marker not in text:
    sys.exit(f"FAIL: {path} lost required marker {expected_marker!r}")

lines = text.splitlines()
depth = 0
in_server = False
server_depth = 0
current = []
https_blocks = []

for line in lines:
    stripped = line.split("#", 1)[0]
    if not in_server and re.match(r"^\s*server\s*\{", stripped):
        in_server = True
        server_depth = depth
        current = [line]
        depth += stripped.count("{") - stripped.count("}")
        if depth == server_depth:
            in_server = False
            block = "\n".join(current)
            if re.search(r"^\s*listen\s+443\s+ssl\b", block, re.MULTILINE):
                https_blocks.append(block)
        continue
    if in_server:
        current.append(line)
    depth += stripped.count("{") - stripped.count("}")
    if in_server and depth == server_depth:
        in_server = False
        block = "\n".join(current)
        if re.search(r"^\s*listen\s+443\s+ssl\b", block, re.MULTILINE):
            https_blocks.append(block)

if len(https_blocks) != expected_servers:
    sys.exit(f"FAIL: {path} expected {expected_servers} HTTPS server blocks, found {len(https_blocks)}")

required = (
    r"^\s*ssl_protocols\s+TLSv1\.3\s*;",
    r"^\s*ssl_ecdh_curve\s+auto\s*;",
    r"^\s*ssl_prefer_server_ciphers\s+off\s*;",
)
for idx, block in enumerate(https_blocks, start=1):
    for pattern in required:
        if not re.search(pattern, block, re.MULTILINE):
            sys.exit(f"FAIL: {path} HTTPS server block #{idx} missing {pattern}")
PY
}

check_nginx_tls13_file "$NGINX_VHOST" 3 '# CONCORD_CLIENT_IP_PROVENANCE'
grep -Fq '# CONCORD_MANAGED_HSTS_OWNER' "$NGINX_VHOST" \
  || fail 'concordvoice.conf lost # CONCORD_MANAGED_HSTS_OWNER'
check_nginx_tls13_file "$ADMIN_TEMPLATE" 1 '# CONCORD_ADMIN_CLIENT_IP_PROVENANCE'

if ! grep -Eq '^[[:space:]]*no-tlsv1_2[[:space:]]*$' "$COTURN_CONF"; then
  fail 'turnserver.conf must declare bare no-tlsv1_2'
fi
if grep -Eq 'ec-curve-name|cipher-list' "$COTURN_CONF"; then
  fail 'turnserver.conf must not override OpenSSL defaults with ec-curve-name or cipher-list'
fi
if ! LC_ALL=C awk 'length($0) > 1022 { bad = 1 } END { exit bad }' "$COTURN_CONF"; then
  fail 'turnserver.conf contains a line exceeding 1022 bytes'
fi
if ! grep -Eq '^[[:space:]]*use-auth-secret[[:space:]]*$' "$COTURN_CONF"; then
  fail 'turnserver.conf must retain bare use-auth-secret'
fi
if grep -Eq '^[[:space:]]*(static-auth-secret|db|user|([a-z]+-)?userdb|lt-cred-mech|no-auth)([[:space:]=]|$)' "$COTURN_CONF"; then
  fail 'turnserver.conf must not declare credential sources or disable auth'
fi

pass 'static nginx and coturn TLS 1.3 defaults'

# ── 2. Installer render_nginx check ──────────────────────────────────────────

RENDERED_VHOST="$TMP/concordvoice.rendered.conf"
(
  export NGINX_SRC="$NGINX_VHOST"
  export NGINX_OUT="$RENDERED_VHOST"
  export CFG_DOMAIN="example.invalid"
  export CFG_CLIENT_IP_MODE="direct"
  # shellcheck source=infrastructure/deploy/install-selfhost.sh
  source "$INSTALLER"
  render_nginx >/dev/null
) || fail 'install-selfhost.sh render_nginx failed'

[[ -s "$RENDERED_VHOST" ]] || fail 'render_nginx did not write rendered vhost'
check_nginx_tls13_file "$RENDERED_VHOST" 3 '# CONCORD_MANAGED_HSTS_OWNER'
if grep -Fq 'concordvoice.chat' "$RENDERED_VHOST"; then
  fail 'render_nginx left concordvoice.chat unreplaced in rendered vhost'
fi
for host in api.example.invalid media.example.invalid turn.example.invalid; do
  grep -Fq "$host" "$RENDERED_VHOST" || fail "render_nginx output omitted $host"
done

pass 'installer render_nginx preserves TLS 1.3 defaults'

# ── 3. Live nginx TLS 1.3 / 1.2 handshake proof ───────────────────────────────

command -v nginx >/dev/null 2>&1 || skip_or_fail 'nginx is not on PATH'
command -v openssl >/dev/null 2>&1 || skip_or_fail 'openssl is not on PATH'

mkdir -p "$TMP/certs" "$NG/logs" "$NG/tmp" "$NG/html"
chmod 0700 "$TMP/certs" "$NG" "$NG/html" "$NG/logs" "$NG/tmp"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 \
  -subj '/CN=example.invalid' \
  -addext 'subjectAltName=DNS:example.invalid,DNS:api.example.invalid,DNS:media.example.invalid,DNS:turn.example.invalid' \
  -keyout "$TMP/certs/privkey.pem" -out "$TMP/certs/fullchain.pem" >/dev/null 2>&1 \
  || fail 'openssl could not generate throwaway SAN certificate'
chmod 0644 "$TMP/certs/fullchain.pem"
chmod 0600 "$TMP/certs/privkey.pem"

ports_raw="$(python3 - <<'PY'
import socket
socks = []
ports = []
try:
    for _ in range(3):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        ports.append(str(s.getsockname()[1]))
finally:
    for s in socks:
        s.close()
print(" ".join(ports))
PY
)"
read -r HTTP_PORT HTTPS_PORT STUB_PORT <<<"$ports_raw"

python3 - "$RENDERED_VHOST" "$NG/vhost.conf" "$HTTP_PORT" "$HTTPS_PORT" "$STUB_PORT" \
  "$TMP/certs/fullchain.pem" "$TMP/certs/privkey.pem" "$NG/logs" "$NG/html" <<'PY'
import pathlib, re, sys

src, dst, http_port, https_port, stub_port, cert, key, log_dir, html_dir = sys.argv[1:]
text = pathlib.Path(src).read_text(encoding="utf-8")

text = re.sub(r"^\s*listen\s+\[::\]:(?:80|443\b[^;]*);\s*$", "", text, flags=re.MULTILINE)
text = re.sub(r"\blisten\s+80;", f"listen 127.0.0.1:{http_port};", text)
text = re.sub(r"\blisten\s+443\s+ssl([^;]*);", rf"listen 127.0.0.1:{https_port} ssl\1;", text)
text = text.replace("/etc/letsencrypt/live/example.invalid/fullchain.pem", cert)
text = text.replace("/etc/letsencrypt/live/example.invalid/privkey.pem", key)
text = text.replace("/var/log/nginx/", log_dir.rstrip("/") + "/")
text = text.replace("/var/www/html", html_dir)
text = text.replace("127.0.0.1:8080", f"127.0.0.1:{stub_port}")
text = text.replace("127.0.0.1:3000", f"127.0.0.1:{stub_port}")

pathlib.Path(dst).write_text(text, encoding="utf-8")
PY

nginx_user_line=""
if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
  nginx_user_line="user root;"
fi

cat >"$NG/nginx.conf" <<NGINX
${nginx_user_line}
worker_processes 1;
daemon on;
pid $NG/nginx.pid;
error_log $NG/logs/error.log warn;
events {
    worker_connections 256;
}
http {
    access_log off;
    client_body_temp_path $NG/tmp/client_body;
    proxy_temp_path $NG/tmp/proxy;
    fastcgi_temp_path $NG/tmp/fastcgi;
    uwsgi_temp_path $NG/tmp/uwsgi;
    scgi_temp_path $NG/tmp/scgi;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve prime256v1;
    ssl_prefer_server_ciphers on;
    include $NG/vhost.conf;
}
NGINX

NGX=(nginx -p "$NG/" -c "$NG/nginx.conf")
nginx_help="$(nginx -h 2>&1 || true)"
if [[ "$nginx_help" == *"-e filename"* ]]; then
  NGX+=(-e "$NG/logs/error.log")
fi

if ! "${NGX[@]}" -t -q 2>"$NG/logs/test.stderr"; then
  cat "$NG/logs/test.stderr" >&2 || true
  [[ -s "$NG/logs/error.log" ]] && tail -n 20 "$NG/logs/error.log" >&2 || true
  fail 'nginx -t rejected rendered concordvoice.conf'
fi

if ! "${NGX[@]}"; then
  [[ -s "$NG/logs/error.log" ]] && tail -n 20 "$NG/logs/error.log" >&2 || true
  fail 'ephemeral nginx failed to start'
fi

python3 - "$HTTPS_PORT" "$TMP/certs/fullchain.pem" <<'PY'
import socket, ssl, sys, time

port = int(sys.argv[1])
cafile = sys.argv[2]
snis = ("api.example.invalid", "media.example.invalid", "turn.example.invalid")

deadline = time.monotonic() + 5.0
while True:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            break
    except OSError:
        if time.monotonic() >= deadline:
            sys.exit(f"FAIL: ephemeral nginx did not listen on 127.0.0.1:{port}")
        time.sleep(0.05)

for sni in snis:
    ctx13 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx13.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx13.verify_mode = ssl.CERT_REQUIRED
    ctx13.check_hostname = True
    ctx13.load_verify_locations(cafile=cafile)
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as raw:
        with ctx13.wrap_socket(raw, server_hostname=sni) as tls_sock:
            version = tls_sock.version()
            if version != "TLSv1.3":
                sys.exit(f"FAIL: {sni} negotiated {version!r} instead of TLSv1.3")

    ctx12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx12.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx12.verify_mode = ssl.CERT_REQUIRED
    ctx12.check_hostname = True
    ctx12.load_verify_locations(cafile=cafile)
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=3.0)
    except OSError as exc:
        sys.exit(f"FAIL: {sni} unreachable for TLS 1.2 refusal check: {exc}")
    with raw:
        try:
            with ctx12.wrap_socket(raw, server_hostname=sni, do_handshake_on_connect=False) as tls_sock:
                tls_sock.do_handshake()
                sys.exit(f"FAIL: {sni} accepted TLS 1.2 downgrade ({tls_sock.version()})")
        except ssl.SSLCertVerificationError as exc:
            sys.exit(f"FAIL: {sni} reached cert verification on TLS 1.2 instead of rejecting protocol: {exc}")
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError):
            pass
PY

pass 'live nginx accepts TLS 1.3 and rejects TLS 1.2 across all 3 HTTPS SNIs'
