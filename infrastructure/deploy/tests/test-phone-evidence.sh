#!/usr/bin/env bash
# Hermetic coverage for restricted phone evidence sinks.  This never needs root.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
HELPER="$ROOT/infrastructure/deploy/selfhost-security-event-logging.sh"
TMP="$(mktemp -d)"
trap '/bin/rm -rf "$TMP"' EXIT
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }
[[ -f "$HELPER" ]] || fail "security event helper missing"
REAL_PYTHON="$(command -v python3)"
export REAL_PYTHON PHONE_EVIDENCE_META="$TMP/meta.json" PHONE_EVIDENCE_ROOT="$TMP/owned"
printf '{}\n' >"$PHONE_EVIDENCE_META"
mkdir -p "$TMP/bin" "$PHONE_EVIDENCE_ROOT"

# The real stream-opening program is executed unchanged, with only ownership
# syscalls projected into metadata.  This makes the test Linux/unprivileged-CI
# safe while retaining O_NOFOLLOW, fstat, and fchmod behavior.
cat >"$TMP/python-runner.py" <<'PY'
import json, os, stat, sys

args = sys.argv[1:]
if not args or args[0] != '-':
    os.execv(os.environ['REAL_PYTHON'], [os.environ['REAL_PYTHON']] + args)
source = sys.stdin.read()
meta_path = os.environ['PHONE_EVIDENCE_META']
root = os.environ['PHONE_EVIDENCE_ROOT'] + '/'
real_fstat, real_fchmod = os.fstat, os.fchmod
def path_for(fd):
    path = os.readlink('/proc/self/fd/' + str(fd))
    if not path.startswith(root):
        raise RuntimeError('fixture rejected descriptor outside owned root')
    return path
def fchown(fd, uid, gid):
    assert (uid, gid) == (0, 10001)
    meta = json.load(open(meta_path)); meta[path_for(fd)] = [uid, gid, stat.S_IMODE(real_fstat(fd).st_mode)]
    json.dump(meta, open(meta_path, 'w'))
def fchmod(fd, mode):
    real_fchmod(fd, mode)
    meta = json.load(open(meta_path)); meta.setdefault(path_for(fd), [0, 0, mode])[2] = mode
    json.dump(meta, open(meta_path, 'w'))
def fstat(fd):
    result = list(real_fstat(fd)); record = json.load(open(meta_path)).get(path_for(fd))
    if record: result[4], result[5] = record[:2]
    return os.stat_result(result)
os.fchown, os.fchmod, os.fstat = fchown, fchmod, fstat
sys.argv = args
exec(compile(source, '<phone-evidence-stream>', 'exec'), {'__name__': '__main__'})
PY
cat >"$TMP/bin/python3" <<'SH'
#!/usr/bin/env bash
exec "$REAL_PYTHON" "$PHONE_EVIDENCE_RUNNER" "$@"
SH
chmod +x "$TMP/bin/python3"
export PHONE_EVIDENCE_RUNNER="$TMP/python-runner.py"

cat >"$TMP/fixture-host.py" <<'PY'
import os, pathlib, shutil, sys
name, args = pathlib.Path(sys.argv[1]).name, sys.argv[2:]
root = pathlib.Path(os.environ['PHONE_EVIDENCE_ROOT']).resolve()
calls = pathlib.Path(os.environ['PHONE_EVIDENCE_CALLS'])
def owned(value):
    path = pathlib.Path(value)
    if not path.is_absolute() or (path != root and root not in path.parents):
        raise RuntimeError('fixture rejected non-owned path')
    return path
calls.write_text(calls.read_text() + name + ' ' + ' '.join(args) + '\n')
if name == 'getent':
    if args == ['group']: print('concord-security-writers:x:10001:')
    elif args == ['passwd']: pass
    else: raise RuntimeError('unexpected NSS query')
elif name == 'groupadd':
    raise RuntimeError('reserved group must already exist')
elif name == 'install':
    assert args[:2] == ['-d', '-o'] and args[2] == 'root' and args[3] == '-g' and args[5] == '-m' and len(args) == 8
    assert args[4] in ('root', 'concord-security-writers')
    path = owned(args[7]); path.mkdir(parents=True, exist_ok=True); path.chmod(int(args[6], 8))
elif name == 'chown':
    assert args[0] == 'root:root'
    for value in args[1:]: owned(value)
elif name == 'chmod':
    mode = int(args[0], 8)
    for value in args[1:]: owned(value).chmod(mode)
elif name == 'mv':
    assert args[:2] == ['-fT', '--']
    source, dest = owned(args[2]), owned(args[3]); os.replace(source, dest)
elif name == 'rm':
    for value in (x for x in args if not x.startswith('-')):
        path = owned(value)
        if path.exists() or path.is_symlink(): shutil.rmtree(path) if path.is_dir() else path.unlink()
elif name == 'logrotate':
    assert '--debug' in args
    text = owned(args[-1]).read_text()
    assert text.count('create 0620 root concord-security-writers') == 4
elif name == 'systemd-analyze':
    assert args[:2] == ['verify', '--man=no']
elif name == 'systemctl':
    assert args in (['daemon-reload'], ['enable', '--now', 'concord-security-logrotate.timer'])
else: raise RuntimeError('unsupported fixture command')
PY
for command in getent groupadd install chown chmod mv rm logrotate systemd-analyze systemctl; do
  printf '#!/usr/bin/env bash\nexec "$REAL_PYTHON" "$PHONE_EVIDENCE_HOST" "$0" "$@"\n' >"$TMP/bin/$command"
  chmod +x "$TMP/bin/$command"
done
export PHONE_EVIDENCE_HOST="$TMP/fixture-host.py"
export PHONE_EVIDENCE_CALLS="$TMP/calls"
: >"$PHONE_EVIDENCE_CALLS"
export PATH="$TMP/bin:$PATH"

log() { :; }
err() { printf '%s\n' "$*" >&2; }
# shellcheck source=/dev/null
source "$HELPER"

INSTALL_ROOT="$PHONE_EVIDENCE_ROOT/logs"
ROTATE_FILE="$PHONE_EVIDENCE_ROOT/etc/concord-security"
SYSTEMD_DIR="$PHONE_EVIDENCE_ROOT/systemd"
_install_security_event_logging "$INSTALL_ROOT" "$ROTATE_FILE" "$SYSTEMD_DIR"
grep -qxF 'getent group' "$PHONE_EVIDENCE_CALLS" || fail "installer did not enumerate the reserved group"
! grep -q '^groupadd ' "$PHONE_EVIDENCE_CALLS" || fail "installer recreated the reserved group"

for name in phone-dispatch.jsonl phone-refusal.jsonl; do
  stream="$PHONE_EVIDENCE_ROOT/logs/control-plane/$name"
  [[ -f "$stream" && ! -L "$stream" ]] || fail "installer did not create $name"
  "$REAL_PYTHON" - "$stream" "$PHONE_EVIDENCE_META" <<'PY' || exit 1
import json, os, stat, sys
path, meta = sys.argv[1], json.load(open(sys.argv[2]))
assert stat.S_IMODE(os.stat(path).st_mode) == 0o620
assert meta[path][:2] == [0, 10001]
PY
  printf '%s-sentinel\n' "$name" >"$stream"
  inode="$(stat -c %i "$stream")"
  _install_security_event_logging "$INSTALL_ROOT" "$ROTATE_FILE" "$SYSTEMD_DIR"
  [[ "$(cat "$stream")" == "$name-sentinel" && "$(stat -c %i "$stream")" == "$inode" ]] || fail "$name rerun replaced evidence"
done
pass "phone evidence streams are restricted and preserved on rerun"

for name in phone-dispatch.jsonl phone-refusal.jsonl; do
  stream="$PHONE_EVIDENCE_ROOT/logs/control-plane/$name"
  chmod 0660 "$stream"
  trace="$TMP/$name-unsafe.trace"
  if _install_security_event_logging "$INSTALL_ROOT" "$ROTATE_FILE" "$SYSTEMD_DIR" >"$trace" 2>&1; then fail "$name accepted widened mode"; fi
  [[ "$(stat -c %a "$stream")" == 660 ]] || fail "$name unsafe mode was repaired"
  ! grep -qF "$name-sentinel" "$trace" || fail "$name unsafe failure disclosed evidence"
  chmod 0620 "$stream"
  target="$PHONE_EVIDENCE_ROOT/$name.target"
  printf 'private\n' >"$target"; rm "$stream"; ln -s "$target" "$stream"
  trace="$TMP/$name-symlink.trace"
  if _install_security_event_logging "$INSTALL_ROOT" "$ROTATE_FILE" "$SYSTEMD_DIR" >"$trace" 2>&1; then fail "$name followed a symlink"; fi
  [[ "$(cat "$target")" == private ]] || fail "$name symlink target changed"
  ! grep -qF private "$trace" || fail "$name symlink failure disclosed target content"
  rm "$stream"; _install_security_event_logging "$INSTALL_ROOT" "$ROTATE_FILE" "$SYSTEMD_DIR"
done
pass "phone evidence sinks fail closed on unsafe files"

PUBLISH_ROOT="$PHONE_EVIDENCE_ROOT/publish"
mkdir -p "$PUBLISH_ROOT/logs/control-plane" "$PUBLISH_ROOT/etc" "$PUBLISH_ROOT/systemd"
_publish_security_event_controls "$PUBLISH_ROOT/logs" "$PUBLISH_ROOT/etc/concord-security" "$PUBLISH_ROOT/systemd" '' concord-security-writers
"$REAL_PYTHON" - "$PUBLISH_ROOT/etc/concord-security" "$PUBLISH_ROOT/logs" <<'PY' || exit 1
import pathlib, re, sys
rotation, root = pathlib.Path(sys.argv[1]).read_text(), pathlib.Path(sys.argv[2])
for name in ('phone-dispatch.jsonl', 'phone-refusal.jsonl'):
    match = re.search(r'^'+re.escape(str(root / 'control-plane' / name))+r' \{\n(.*?)^\}', rotation, re.M | re.S)
    assert match, name
    stanza = match.group(1)
    for directive in ('daily', 'maxsize 19M', 'rotate 5', 'maxage 6', 'missingok', 'ifempty', 'su root concord-security-writers', 'create 0620 root concord-security-writers'):
        assert re.search(r'^    '+re.escape(directive)+r'$', stanza, re.M), (name, directive)
    assert 'prerotate' not in stanza and 'nightwatch' not in stanza.lower() and '--drain' not in stanza
    archive = re.escape(str(root / 'control-plane' / (name + '.1')))
    assert re.search(r'^        \[ ! -e '+archive+r' \] \|\| \{ chown root:root '+archive+r' && chmod 0600 '+archive+r'; \} \|\| exit 1$', stanza, re.M)
PY
grep -qxF 'systemctl daemon-reload' "$PHONE_EVIDENCE_CALLS" || fail "publish skipped daemon reload"
grep -qxF 'systemctl enable --now concord-security-logrotate.timer' "$PHONE_EVIDENCE_CALLS" || fail "publish skipped timer enable"
pass "phone evidence rotation uses restricted daily archives without Nightwatch"
printf 'ALL PASS\n'
