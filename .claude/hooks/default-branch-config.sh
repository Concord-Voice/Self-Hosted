#!/bin/bash
# default-branch-config.sh — sourced by the guardrail hooks; not a hook itself.
#
# A pull-request checkout controls its own working-tree .claude/repo-config.json, so a
# hook that lets that file weaken a guard, or that passes its text to the model, must
# read the default branch's copy instead. Offline on purpose (hooks run on every tool
# call): no `gh`, only local refs.
#
# rc_default_config <project-root> prints the default branch's .claude/repo-config.json
# and returns 0, or returns 1 when there is no trusted copy. The root must be its own
# git toplevel: falling back to the working directory, or to a parent repository, could
# read a nested repository whose refs the pull request controls.
#
# Default branch, first that resolves to an existing remote-tracking ref:
#   refs/remotes/origin/HEAD -> init.defaultBranch -> main -> master.

rc_default_ref() {
  local root="$1" ref name
  ref=$(git -C "$root" symbolic-ref --quiet refs/remotes/origin/HEAD 2>/dev/null) || ref=""
  case "$ref" in
    refs/remotes/origin/HEAD) ;;
    refs/remotes/origin/?*)
      git -C "$root" show-ref --verify --quiet "$ref" && { printf '%s\n' "$ref"; return 0; } ;;
    *) ;;  # unset or not a remote-tracking ref
  esac
  name=$(git -C "$root" config --get init.defaultBranch 2>/dev/null) || name=""
  for name in ${name:+"$name"} main master; do
    case "$name" in
      ''|HEAD|*[!A-Za-z0-9._/-]*|*..*) continue ;;
      *) ;;
    esac
    git -C "$root" show-ref --verify --quiet "refs/remotes/origin/$name" \
      && { printf '%s\n' "refs/remotes/origin/$name"; return 0; }
  done
  return 1
}

rc_default_config() {
  local root="$1" top ref
  [[ -n "$root" && -d "$root" ]] || return 1
  top=$(git -C "$root" rev-parse --show-toplevel 2>/dev/null) || return 1
  [[ "$(cd "$root" && pwd -P)" == "$(cd "$top" && pwd -P)" ]] || return 1
  ref=$(rc_default_ref "$root") || return 1
  git -C "$root" show "$ref:.claude/repo-config.json" 2>/dev/null
}
