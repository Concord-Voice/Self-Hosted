#!/bin/bash
# scripts/check-feature-wiring.sh
#
# Pre-commit + CI guard: every layer of a feature must be REACHED by the layer
# above it.
#
# WHY THIS EXISTS. PR #2157/2 shipped four separate components that were each
# complete, each unit-tested green, and each unreachable:
#
#   1. Session routes registered by a helper that router.go never called.
#   2. A chunked upload client with no caller in the upload path.
#   3. A capability-gated dispatch that gated the limit but not the path.
#   4. A server capability the client had read for weeks and no server ever sent.
#
# Every one passed its own tests. Unit tests prove a component WORKS; nothing in
# a unit test proves anyone CALLS it. The route-shape test was the sharpest
# example -- it built its own gin.New() engine, so it verified the helper against
# a router that existed only inside the test.
#
# Each assertion below is one call-site edge that no test can see, expressed as
# the cheapest thing that can detect its absence: a reference from the caller's
# source. This is a smoke alarm, not a type system -- it proves the name appears,
# not that the call is correct. That is deliberate: the failure mode it guards is
# ABSENCE, and absence is exactly what a grep can see.
#
# Adding an entry is encouraged whenever a seam has no test that spans it.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

fail=0
CP=services/control-plane

# caller_file | symbol | what breaks when the edge is missing
# Self-Hosted: the provision-secrets.yml edges live with the managed deploy
# workflow, and the client/desktop edges in the Desktop repository. The public
# docker-compose.production.yml carries no managed billing settings, and the
# managed failover nginx (infrastructure/docker/nginx) does not ship here.
EDGES=(
  "docker-compose.production.yml|CLIENT_MIN_VERSION:|the control-plane never receives the client version floor"
  "$CP/pkg/config/config.go|LoadBillingConfig|billing settings are never loaded, so no boot guard runs and later PRs read an empty config"
  "$CP/cmd/server/main.go|cfg.Billing.LogBoot|the boot log never states the billing mode, key class or founders cutoff"
  "docker-compose.yml|STRIPE_SECRET_KEY:|the development control plane never receives a Stripe key"
  "$CP/internal/api/router.go|RegisterUploadSessionRoutes|the chunked upload session routes answer 404 on every deployment"
  "$CP/internal/api/router.go|SetChunkedAttachmentUpload|every client fails closed to the legacy single-shot upload path"
  "$CP/cmd/server/main.go|StartSessionSweepWorker|abandoned upload sessions are never reclaimed after a Redis loss"
  "$CP/internal/storage/registry.go|AttachmentWriteBackend|the attachment write selector never reaches the boot-time registry"
  "$CP/pkg/config/config.go|ATTACHMENT_WRITE_BACKEND|the attachment write selector is never loaded from configuration"
  "docker-compose.production.yml|ATTACHMENT_WRITE_BACKEND|the production attachment write selector is never passed to the control plane"
)

for edge in "${EDGES[@]}"; do
  IFS='|' read -r file symbol consequence <<< "$edge"
  if [[ ! -f "$file" ]]; then
    echo "check-feature-wiring: caller file is missing: $file" >&2
    fail=1
    continue
  fi
  # Comments mentioning the symbol would satisfy a bare grep, so strip the
  # obvious comment forms first. A determined false positive is still possible;
  # the guard is a floor, not a proof.
  #
  # NOT `grep -q` at the end of this pipeline: -q exits on the first match, which
  # closes the pipe, which SIGPIPEs the upstream grep, which under `pipefail`
  # fails the whole pipeline DESPITE the match succeeding. It is timing-dependent,
  # so it presents as a guard that randomly reports missing wiring -- worse than
  # no guard, because it teaches people to bypass it. Without -q, grep drains its
  # input and no SIGPIPE arises.
  #
  # [[:space:]] not \s: \s is a GNU extension that BSD/macOS grep reads as a
  # literal 's', so the comment strip would silently do nothing on a dev machine
  # while working in CI.
  if ! grep -v -E '^[[:space:]]*(//|\*|#)' "$file" | grep -F "$symbol" >/dev/null; then
    echo "check-feature-wiring: $file does not reference $symbol" >&2
    echo "    consequence: $consequence" >&2
    fail=1
  fi
done

require_in_block() {
  local file="$1" start="$2" end="$3" pattern="$4" consequence="$5" count
  count=$(sed -n "${start},$((end - 1))p" "$file" | grep -v -E '^[[:space:]]*(//|\*|#)' | grep -F -c "$pattern" || true)
  if (( count < 1 )); then
    echo "check-feature-wiring: $file block ${start}-${end} does not reference $pattern" >&2
    echo "    consequence: $consequence" >&2
    fail=1
  fi
}

require_count() {
  local file="$1" pattern="$2" expected="$3" consequence="$4" count
  count=$(grep -v -E '^[[:space:]]*(//|\*|#)' "$file" | grep -F -c "$pattern" || true)
  if (( count != expected )); then
    echo "check-feature-wiring: $file contains $count copies of $pattern (expected $expected)" >&2
    echo "    consequence: $consequence" >&2
    fail=1
  fi
}

# What an nginx template may log (#866), checked on the directives that nginx
# reads, not on lines: quoting a name, a comment before a brace or a "#" line
# inside a quoted string all hide a directive from a line match.
# (1) Every server block itself sets access_log and error_log: without them the
# host's base config logs the raw request line and the client address. (2) Every
# access_log is `off` or writes a known file in timed or admin_timed, and every
# error_log discards: an error line quotes the request and cannot be reduced.
# (3) A log format uses only the four approved variables. (4) Those variables hold
# only fixed words and the minute, and no other token may contain their names: a
# regex group such as (?<log_route>...) sets the variable, and nginx overruns the
# log buffer when one changes while a line is written.
# test-nginx-log-privacy.sh checks what nginx really writes.
require_minimal_logs() {
  python3 - "$@" >&2 <<'PY' || fail=1
import re
import sys

# nginx's token rules: a quote or a "#" is special only where a token starts.
TOKEN = re.compile(r"""[ \t\r\n]+|\#[^\n]*|"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([;{}])"""
                   r"""|((?!["'])(?:\\.|\$\{*|[^ \t\r\n;{\\])+)""", re.S)
NAMES = re.compile(r"log_(minute|route|latency)")
ACCESS = re.compile(r"off|/var/log/nginx/(access|scanner|media-access|turn-access)\.log (admin_)?timed( if=\$is_scanner)?")
FORMATS = [[name, "$log_minute route=$log_route status=$status latency=$log_latency"] for name in ("timed", "admin_timed")]
WORD_MAPS = (["map", "$uri", "$log_route"], ["map", "$request_time", "$log_latency"])
MINUTE_MAP = ["map", "$time_iso8601", "$log_minute"]


def refused(words, block):
    name, args = words[0], words[1:]
    if name == "include":
        return True
    if name == "access_log":
        return not ACCESS.fullmatch(" ".join(args))
    if name == "error_log":
        return args != ["/dev/null"]
    if name == "log_format":
        return args not in FORMATS
    if block in WORD_MAPS:
        return len(args) != 1 or not re.fullmatch("[a-z0-9_]+", args[0]) or bool(NAMES.search(name))
    if block == MINUTE_MAP:
        return words != [r"~^(.{16}):\d\d(.+)$", "$1$2"]
    return words not in (*WORD_MAPS, MINUTE_MAP) and any(NAMES.search(word) for word in words)


bad = []
for path in sys.argv[1:]:
    text = open(path, encoding="utf-8", newline="").read()  # keep "\r": it does not end a comment
    pos, words, blocks = 0, [], [([], set(), 0)]  # (words that opened it, directives in it, line)
    while pos < len(text):
        token, line = TOKEN.match(text, pos), text.count("\n", 0, pos) + 1
        if not token or (token[3] == "}" and len(blocks) < 2):
            bad.append(f"{path}:{line}: cannot be read as an nginx config")
            break
        pos = token.end()
        if token[3] == "}":
            opener, seen, opened = blocks.pop()
            if opener[:1] == ["server"] and not {"access_log", "error_log"} <= seen:
                bad.append(f"{path}:{opened}: server block without its own access_log and error_log")
        elif token[3] and words:
            if refused(words, blocks[-1][0]):
                bad.append(f"{path}:{line}: {' '.join(words)}")
            blocks[-1][1].add(words[0])
            if token[3] == "{":
                blocks.append((words, set(), line))
            words = []
        elif token[3] is None and token.lastindex:
            words.append(token[token.lastindex])
if bad:
    print("check-feature-wiring: nginx logging outside the approved fields and files:")
    print("".join(f"    {entry}\n" for entry in bad) + "    consequence: addresses, record IDs or bearer codes reach a log")
sys.exit(bool(bad))
PY
}

require_count docs/api/openapi.yaml \
  "pattern: '^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$'" 2 \
  "the REST and WebSocket client-version declarations must share the exact parser contract"

ws_start=$(grep -n '^  /ws:$' docs/api/openapi.yaml | cut -d: -f1)
ws_end=$(grep -n '^components:$' docs/api/openapi.yaml | cut -d: -f1)
if [[ -n "$ws_start" && -n "$ws_end" ]]; then
  require_in_block docs/api/openapi.yaml "$ws_start" "$ws_end" \
    "'403':" "the WebSocket compatibility floor is undocumented"
  require_in_block docs/api/openapi.yaml "$ws_start" "$ws_end" \
    "\$ref: '#/components/responses/ClientVersionTooOld'" \
    "the WebSocket compatibility denial is not bound to its canonical response"
else
  echo "check-feature-wiring: could not locate the /ws OpenAPI block" >&2
  fail=1
fi

require_minimal_logs infrastructure/deploy/nginx/*

if [[ $fail -ne 0 ]]; then
  echo "" >&2
  echo "A component with no caller is not a shipped feature. If an edge here is" >&2
  echo "genuinely obsolete, delete BOTH the edge and the code it was reaching." >&2
  exit 1
fi

echo "check-feature-wiring: ${#EDGES[@]} call-site edges present"
