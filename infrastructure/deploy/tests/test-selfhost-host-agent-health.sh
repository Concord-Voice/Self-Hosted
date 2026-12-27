#!/usr/bin/env bash
# Exercise the published Bash example without a real socket, sudo or network.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
example=$(awk '
  /^### Check Host Agent health from the host$/ { found=1 }
  found && /^```bash$/ { capture=1; next }
  capture && /^```$/ { exit }
  capture { print }
' "$root/docs/runbooks/selfhost-host-agent.md")
[[ -n "$example" ]] || { echo 'Host Agent health example missing' >&2; exit 1; }

sudo() {
  local expected='setpriv --reuid=10006 --regid=concord-agent --clear-groups curl -q -sS --noproxy *'
  expected+=' --max-time 65 --unix-socket /run/concord-agent/agent.sock --write-out \n%{http_code} http://agent/v1/health'
  [[ "$*" == "$expected" ]] || return 90
  printf '%s\n%s' "$BODY" "$STATUS_CODE"
  return "$CURL_RESULT"
}

verify() {
  local actual=0
  BODY="$2" STATUS_CODE="$3" CURL_RESULT="$4" bash -c "$(declare -f sudo)
$example" >/dev/null 2>&1 || actual=$?
  if [[ $actual != "$1" ]]; then
    printf 'health example expected %s, got %s for HTTP %s and curl %s\n' "$1" "$actual" "$3" "$4" >&2
    exit 1
  fi
}

healthy='{"schema":1,"ok":true}'
verify 0 "$healthy" 200 0
verify 1 "$healthy" 403 0
verify 1 "$healthy" 200 7
verify 1 '' 000 7
for bad in '{' '{}' '[]' '{"schema":true,"ok":true}' '{"schema":2,"ok":true}' \
           '{"schema":1,"ok":false}' '{"schema":1,"ok":1}'; do
  verify 1 "$bad" 200 0
done
echo 'PASS: Host Agent health example (11 cases)'
