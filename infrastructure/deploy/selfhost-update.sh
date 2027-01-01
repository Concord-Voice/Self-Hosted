#!/usr/bin/env bash
# Self-host update to a verified release tag (#185). Sourced by concord-selfhost
# together with selfhost-backup.sh; relies on `main`, `compose`, verb_backup
# and _backup_health.
#
# Trust root: infrastructure/deploy/release-signers, an SSH allowed-signers
# file (git's gpg.ssh.allowedSignersFile format) naming the release keys.
# Until the release-signing work signs tags, that file holds no key and every
# tag is refused: the verb fails closed rather than trusting the remote.

readonly UPDATE_SIGNERS_FILE="$SCRIPT_DIR/release-signers"
# Fetched tags land here, never under refs/tags, so a remote cannot replace a local tag.
readonly UPDATE_CANDIDATE_REF=refs/concord-update/candidate
readonly UPDATE_TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'

_update_fail() { printf 'selfhost-update: %s\n' "$1" >&2; return 1; }

verb_update() {
  if [[ $# == 1 && "$1" == --check ]]; then
    _update_prerequisites
    return
  fi
  local tag='' confirm=0 json=0 rc=0
  while (( $# )); do
    case "$1" in
      --to) [[ -n "${2:-}" ]] || { _update_fail '--to needs a tag'; return 1; }; tag="$2"; shift 2 ;;
      --confirm) confirm=1; shift ;;
      --json) json=1; shift ;;
      *) _update_fail 'update accepts --to TAG --confirm [--json]'; return 1 ;;
    esac
  done
  [[ "$tag" =~ $UPDATE_TAG_RE ]] || { _update_fail 'tag must look like vX.Y.Z'; return 1; }
  (( confirm )) || { _update_fail 'update takes a backup, switches release and restarts the stack; re-run with --confirm'; return 1; }
  if (( json )); then
    _update_run "$tag" >&2 || rc=$?
    if (( rc == 0 )); then printf '{"schema":1,"ok":true}\n'; else printf '{"schema":1,"ok":false}\n'; fi
    return "$rc"
  fi
  _update_run "$tag"
}

# Local eligibility only. The Host Agent reads exactly one token on stdout.
# A package unpacked inside another checkout must not inherit its repository.
_update_prerequisites() {
  local top
  if ! top="$(git -C "$PROJECT_ROOT" rev-parse --show-toplevel 2>/dev/null)" \
    || [[ ! "$top" -ef "$PROJECT_ROOT" || ! -e "$PROJECT_ROOT/.git" ]]; then
    echo update_requires_checkout
  elif ! _update_signed_keys; then
    echo update_requires_signers
  elif [[ "$(_backup_health)" == *backup_key_missing* ]]; then
    echo update_requires_backup_key
  else
    echo ready
  fi
}

# Drop the principal field and check for a readable SSH public key. This
# accepts allowed-signers options. Only verify-tag establishes release trust.
_update_signed_keys() {
  [[ -f "$UPDATE_SIGNERS_FILE" && ! -L "$UPDATE_SIGNERS_FILE" ]] || return 1
  awk 'NF >= 3 && $1 !~ /^#/ { sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, ""); print }' \
    "$UPDATE_SIGNERS_FILE" | ssh-keygen -l -f - >/dev/null 2>&1
}

# _update_tag_is_ssh_signed REF — succeeds only when git parses an SSH signature
# block on the tag object (refusing OpenPGP/X.509 signatures before verify-tag).
_update_tag_is_ssh_signed() {
  local sig first last
  sig="$(git -C "$PROJECT_ROOT" for-each-ref --format='%(contents:signature)' "$1" 2>/dev/null)" || return 1
  [[ -n "$sig" ]] || return 1
  first="$(printf '%s\n' "$sig" | head -n 1)"
  last="$(printf '%s\n' "$sig" | awk 'NF { line = $0 } END { print line }')"
  [[ "$first" == '-----BEGIN SSH SIGNATURE-----' && "$last" == '-----END SSH SIGNATURE-----' ]] || return 1
  if printf '%s\n' "$sig" | grep -qE '^-----BEGIN (PGP SIGNATURE|SIGNED MESSAGE)-----$'; then
    return 1
  fi
  return 0
}

# _update_tag_header REF — "<type> <tag>" from the signed tag object's header.
_update_tag_header() {
  git -C "$PROJECT_ROOT" cat-file tag "$1" 2>/dev/null \
    | awk '/^$/ { exit } $1 == "type" { t = $2 } $1 == "tag" { n = $2 } END { print t " " n }'
}

_update_run() {
  local tag="$1" previous
  case "$(_update_prerequisites)" in
    ready) ;;
    update_requires_checkout) _update_fail 'update needs a git checkout of Self-Hosted'; return 1 ;;
    # The backup step refuses with the exact command to run.
    update_requires_backup_key) ;;
    *) _update_fail 'no release signing keys are configured; refusing every tag'; return 1 ;;
  esac
  [[ -z "$(git -C "$PROJECT_ROOT" status --porcelain --untracked-files=no)" ]] \
    || { _update_fail 'tracked files are modified; commit or discard local changes first'; return 1; }
  previous="$(git -C "$PROJECT_ROOT" rev-parse HEAD)" || return 1

  echo "Fetching $tag..."
  git -C "$PROJECT_ROOT" fetch --no-tags origin "+refs/tags/$tag:$UPDATE_CANDIDATE_REF" \
    || { _update_fail 'cannot fetch the tag'; return 1; }
  _update_tag_is_ssh_signed "$UPDATE_CANDIDATE_REF" \
    || { _update_fail 'tag signature must use SSH format'; return 1; }
  git -C "$PROJECT_ROOT" \
    -c gpg.format=ssh \
    -c gpg.openpgp.program=/bin/false \
    -c gpg.x509.program=/bin/false \
    -c "gpg.ssh.allowedSignersFile=$UPDATE_SIGNERS_FILE" \
    verify-tag "$UPDATE_CANDIDATE_REF" >/dev/null 2>&1 \
    || { _update_fail 'tag signature is missing or not from a release key'; return 1; }
  # verify-tag checks the signature only. The signed header must name this tag
  # and a commit, or an old signed release could be served under a newer name.
  [[ "$(_update_tag_header "$UPDATE_CANDIDATE_REF")" == "commit $tag" ]] \
    || { _update_fail 'the signed tag is for a different release than requested'; return 1; }

  echo 'Taking a backup first...'
  verb_backup || { _update_fail 'backup failed; nothing was changed'; return 1; }

  git -C "$PROJECT_ROOT" checkout -q --detach "$UPDATE_CANDIDATE_REF^{commit}" \
    || { _update_fail 'cannot switch to the tag; nothing else was changed'; return 1; }
  echo "Switched to $tag. Rebuilding..."
  # Run the tag's own wrapper: this shell still holds the previous version.
  local cli="$SCRIPT_DIR/concord-selfhost"
  if "$cli" up && "$cli" health; then
    echo "Updated to $tag."
    return 0
  fi
  _update_fail "the stack did not come back healthy on $tag"
  local backup_name="${BACKUP_LAST_NAME:-LATEST_BACKUP}"
  printf 'To roll back:\n  git -C %q checkout --detach %s\n  sudo ./infrastructure/deploy/concord-selfhost restore backups/%s --confirm\n' \
    "$PROJECT_ROOT" "$previous" "$backup_name" >&2
  return 1
}
