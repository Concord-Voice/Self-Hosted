# Tracker-side sync contract

How Phase 4 turns a surviving public feedback issue into a tracked item in the owning private/product tracker repository (configured via `.feedback_triage.routing` / `.feedback_triage.tracker`), via `/issue-creation`.

## Owning-repo routing & multi-repo epics

When `.claude/repo-config.json` defines `.feedback_triage.routing` (`surface -> owner/repo`), route each surviving feedback item to the repository that actually owns the fix or feature rather than piling unrelated work into a single central tracker:

- **Single-repo ownership:** choose the matching target from `.feedback_triage.routing` (for example desktop shell/UI → desktop repo, mobile clients → mobile repo, self-hosted server/installer → self-hosted repo, backend/operations → backend repo), falling back to `$TRACKER` (`.feedback_triage.tracker`) if `.routing` is unset or the item's owner is unclear. Record `repo#NNN` (or the opaque `internal#NNN` when `.feedback_triage.disclosure` is `internal`, the default) in the public `alpha:` marker; never an `owner/` slug (see SKILL.md Phase 5).
- **Multi-repo / epic-style ownership:** if the fix spans multiple repositories, place the **epic-style parent** (`type: epic`) in the **main repo owning the fix**, create focused **child tasking sub-issues** in each sibling repo that owns an individual tasking, and link each cross-repo child to the parent via GitHub's native REST sub-issues endpoint (without forcing parent replacement, so existing parent links are never silently overwritten):
  ```bash
  CHILD_ID=$(gh api "repos/$SIBLING_REPO/issues/$CHILD_NUM" --jq .id)
  if ! gh api --method POST "repos/$PARENT_REPO/issues/$PARENT_NUM/sub_issues" \
    -F "sub_issue_id=$CHILD_ID"; then
    echo "digest: failed to link $SIBLING_REPO#$CHILD_NUM under $PARENT_REPO#$PARENT_NUM (check for existing parent or permissions)"
  fi
  ```
  Record the parent epic's ref in the public `alpha:` field as `repo#NNN` (or `internal#NNN` when `.feedback_triage.disclosure` is `internal`, the default; never `owner/`), only after its children are reconciled (SKILL.md Phase 4 step 2), and include `Refs https://github.com/$PUBLIC/issues/<N>` on the parent epic only. Child sub-issues in a private candidate repo reference the parent (`Parent: $PARENT_REPO#$PARENT_NUM`) rather than repeating the bare public `Refs` URL so crash-recovery searches remain unambiguous (and never use cross-repo `Closes`). A child in a **public** repo must not name a private parent, since the slug would leak, and it must not carry a `Refs <public URL>` line either: that line is a binding, and a parent and child that share an issue number across candidate repos would both satisfy the opaque `internal#N` marker, so Phase 6 would never resolve it. Give the child `Report: $PUBLIC#<N>` instead, which is not part of the trailing block grammar; the parent epic is the only binding.

## Dispatch contract

Dispatch `/issue-creation` (it is model-invocable — no `disable-model-invocation`) targeting the resolved owning repo with a **tracking-request** built from the survivor:

- **Topic / title sketch:** the user's title with the `[Bug Report]`/`[Feature Request]` prefix stripped (e.g. `Reacting to a message with an emoji doesn't work`).
- **Body seed** handed to `/issue-creation`'s Pre-Spec:
  - The public report's `## Description` (fenced), with every `https://github.com/` rewritten to `https[:]//github.com/`, so a reporter cannot plant a URL that a later search would read as a back-reference.
  - `Demand: <reports> user report(s)` — the prioritization signal.
  - `Refs https://github.com/$PUBLIC/issues/<N>` — the back-reference (full URL, **not** a bare `#N`, and **not** `Closes` — cross-repo `Closes` is wrong here and a bare number could auto-link the wrong issue). It MUST sit in the **trailing block** at the very end of the body, after the Description and the `Demand:` line: Phase 4 and Phase 6 trust only consecutive `Refs <public URL>` lines (or `<!-- feedback-triage:ref <URL> -->`) there. When a later survivor reuses this tracker issue (adjacency), append its own `Refs` line to that block, never anywhere else. After `/issue-creation` returns, re-read the body and, if anything but those lines follows the `Demand:` line, edit the body so the block ends it.
- **Pre-answered metadata** (see mappings below) so `/issue-creation` doesn't have to guess.

`/issue-creation` then runs its own adjacency scan — so a feedback item that matches an existing tracker issue or epic is attached/cross-referenced rather than duplicated. That dedup-against-the-tracker is exactly why we route through it instead of `gh issue create`.

## Reconciling `/issue-creation`'s human checkpoints in auto mode

`/issue-creation` has five hard human checkpoints (adjacency decision, scope, relationships, preview, creation). In an **unattended auto run there is no human**, so dispatch it with `--unattended`. Its "Unattended caller mode" section is the authority for what may be created; this table applies it to feedback. Record each answer in the digest:

| Checkpoint | Auto-mode answer |
|---|---|
| Adjacency (Phase 1) | If a **strong duplicate** exists in `$CANDIDATE_TRACKERS` → do NOT create; cross-reference it and record it as `alpha` (`repo#N` or `internal#N`, never `owner/`). If a **strong parent-epic** fit → create as sub-issue (same-repo or cross-repo via `/sub_issues`). A proposed new parent that absorbs existing issues is never created unattended: create a standalone issue and log the cluster. Otherwise → standalone (or parent epic if multi-repo). |
| Scope (Phase 2) | **Single issue** for single-repo feedback (one report = one landable change). If work genuinely spans multiple repos → **epic-style parent** (`type: epic`) in the main repo owning the fix + child sub-issues in sibling owning repos. If single-repo work looks oversized, create the issue and flag `needs-scoping` in the digest. |
| Relationships (Phase 5) | Accept the auto-detected links. |
| Preview (Phase 6) | Log the preview; create only if label validation passes and every label exists. |
| Creation (Phase 7) | Create at board **Status = Triage** (or Backlog), **never Ready** — a human vets scope before work starts. |

In **gated** / **interactive** modes, do NOT pre-answer — dispatch the real `/issue-creation` and let the human hit each checkpoint (high-fidelity path). The pre-answer policy is an auto-mode-only accommodation, and the low board Status is its safety valve.

**Milestone (`/issue-creation` Step 2's deadline prompt) — auto-mode answer: leave it UNSET.** Step 2 sets the milestone (the complete-by *deadline*), a distinct axis from the `release:` label supplied above. In an unattended run there is no developer to answer that prompt, and feedback items land at **Triage/Backlog** precisely so a human vets them — that human assigns the deadline milestone then. Do NOT auto-apply Step 2's next-boundary default in auto mode: it would stamp an unvetted `v1.0.0`-class deadline on an item nobody has scoped. `release:` is still supplied (shipping stream); milestone is deliberately deferred to human triage.

## kind → label mapping

| Public kind | Tracker `type:` | Typical `area:` (refine from body) | Typical `domain:` |
|---|---|---|---|
| `[Bug Report]` | `type: bug` | infer from body: composer/chat → `area: desktop`; voice/video → `area: media-plane`; API/auth → `area: control-plane` | e.g. `domain: chat-systems`, `domain: ux` |
| `[Feature Request]` | `type: feature` | usually `area: desktop` | from the feature **Category** field (below) |

Feature-request **Category** values (from the in-app panel) map to a `domain:` hint:

| Category | `domain:` hint |
|---|---|
| New Feature | (none — infer from body) |
| Improvement to Existing Feature | (infer) |
| UI/UX Change | `domain: ux` |
| Performance | `domain: performance` |
| Other | (infer) |

`release:` defaults to the value in `.feedback_triage.default_release` (for example `beta`) unless the body clearly describes later scope; with the key unset, leave the choice to `/issue-creation`. Let `/issue-creation` finalize labels against `.claude/rules/labels.md` — these are hints, not overrides.

## Demand → Priority hint

The report count is the whole point of consolidation — pass it through as a Priority suggestion (`/issue-creation` sets the board Priority field):

| `reports` | Suggested board Priority |
|---|---|
| ≥ 8 | P2 |
| 4–7 | P3 |
| 2–3 | P3 (note the count) |
| 1 | P4 |

This is a suggestion; a security/data-loss bug overrides upward regardless of count.

## Release-window derivation (for the public tracking note)

Resolve the **stored marker `release` token** (the idempotency comparator), in priority order:

1. The tracker issue's **`release: <value>` label**: when `.feedback_triage.release_windows[<value>]` exists, use its `token`; `release: future` → `future`; any other value → the value verbatim.
2. No `release:` label → `future`.

The map is consumer configuration, for example `{"beta": {"token": "v2.0.0-Beta", "display": "an upcoming Beta update"}, "2.0": {"token": "v2.0.0", "display": "the v2.0 release"}}`. This skill ships no release names of its own.

The public window answers *"when does my fix **ship**?"* — a shipping-stream question — so it derives from the `release:` label (the stream the work rides), **not** the milestone. Under the corrected model (see `.claude/rules/labels.md` § Namespace: `release:` — "The two axes"; that file is installed by `install.sh claude`) the milestone is a *deadline* (the complete-**by** version), usually one version LATER than the ship stream; deriving the window from it would name a later version than the one the fix actually ships in. The `release:` label is mandatory-present on every tracked issue (`/issue-creation` enforces exactly one), so there is deliberately **no milestone fallback** — an unlabeled issue resolves to `future` (an honest "unknown"), never a deadline dressed up as a ship date.

> **Stored token ≠ displayed string.** The values above are the *stored* `release` token (a stable comparator). What the public reader actually sees is the token passed through the **Public release-window display** normalization in [`markers-and-templates.md`](markers-and-templates.md) — the entry's `display` string, never the raw token (a pre-release token can read like an overdue patch when the project ships rolling updates). Store the token; display the normalized window.

For a **shipped** fix (Phase 6 `fixed_in`), use the concrete release tag (for example `vX.Y.Z`, or the prefix in `.feedback_triage.release_tag_prefix`) that contains the fix commit. If no shipped tag contains it yet, the fix has not shipped: keep the public issue `in-progress` and do not take the fixed transition. Do NOT fall back to the milestone version — it is the complete-by deadline, not the version the fix shipped in. (If your project maps release codenames to versions, that table lives in your own `CLAUDE.md` — but public copy uses the **version**, never the codename.)

## Catalog note

`feedback-triage` is an **orchestrator** of `/issue-creation`, like `/weekly-deps`. It is not itself a `_shared/dispatchable-skills.md` catalog candidate (nothing dispatches *it*), so it needs no catalog entry. If a future change makes `/dev-lifecycle` want to invoke it, add a catalog entry then (Repo-Admin-approved, per that file's rules).
