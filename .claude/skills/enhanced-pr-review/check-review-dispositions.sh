#!/bin/bash
# check-review-dispositions.sh — ships with the /enhanced-pr-review skill
#
# Merge gate enforcing the per-comment DISPOSITION LEDGER on a PR's review
# surface. Consumed by /enhanced-pr-review Phase 4 and /dev-lifecycle Step 9.1.
#
# The ledger checks qualifying inline threads and the bot reconciliation post.
# Actionable human findings outside inline threads require a linked written decision
# in the review workflow. This script does not judge prose or verify those decisions.
#
#   Assertion 1 — thread coverage: every review thread that is unresolved OR
#     reviewer-authored (a Bot, or a login in the roster `.bots[]`) carries a
#     `<!-- cv-disposition: ... -->` marker written by a non-reviewer author.
#
#     Calibrated on the resolver-agnostic signal deliberately. The obvious
#     alternative — a thread resolved by a [bot] actor is blocking unless an
#     autofix re-review cleared it — fails in BOTH directions when measured.
#     Reviewer bots resolve their own threads as routine housekeeping once a
#     developer has replied, so that rule blocks a large majority of
#     well-handled threads; a gate that blocks the common good case gets
#     overridden as routine, and an overridden gate then stops catching the
#     threads that received no reply at all. Keying on whether a human
#     disposition exists clears the housekeeping and catches the silence.
#
#   Assertion 2 — no deferrals: the final dispositions are `accepted` (fixed
#     here), `rejected` (with a reason) and `companion` (fixed now in a
#     companion PR). A `companion` disposition must name a pull request that is
#     MERGED; a promised PR that does not exist is an accepted finding with no
#     fix, and an open one can still change or never land. While review is in
#     progress, CV_COMPANION_OPEN_OK=1 also accepts an OPEN companion (Phase
#     3.5.3); the pre-merge, approval and merge runs leave it unset. `deferred`
#     always blocks.
#
#   Assertion 3 — reconciliation post: exactly one `<!-- cv-review-reconciliation -->`
#     comment exists, authored by a repo member (not a bot — Assertion 1 fences
#     agents out of writing decisions and this would reopen that hole one level
#     up), and it names every bot that posted on ANY of the three surfaces:
#     review threads, top-level comments, and PR reviews. The `reviews` surface
#     is load-bearing — copilot-pull-request-reviewer appears there and nowhere
#     else. Matching is on the full login or a maintained display-name alias,
#     never a positional prefix. Skipped entirely when no reviewer spoke at all.
#     This is the
#     master-comment coverage clause: bots post a summary comment enumerating
#     their findings and then one inline comment per finding, and top-level
#     conversation comments have NO GitHub thread/resolve affordance at all — so
#     no per-thread gate can ever reach them. PRs are routinely seen with
#     ZERO review threads and 5-8 top-level bot comments each, so a thread-only
#     gate prints "all threads resolved" over a review surface it never read.
#
# WHAT THIS PROVES, AND WHAT IT DOES NOT.
#   Proves: a decision is recorded on each qualifying inline thread; that no
#   thread is deferred; that companion dispositions name a merged pull request
#   (or an open one, while review is in progress); and that a repo member — not a drive-by account — recorded them.
#   It does NOT parse the reconciliation post's Decisions table or cross-check
#   its Thread handles; the table is house format, the coverage clause is teeth.
#   Does NOT prove a human made the decision. `gh` authenticates as the repo
#   owner, so an agent's reply is authored by a User and satisfies the non-bot
#   filter exactly as the developer's would. The gate cannot tell them apart and
#   does not try. What it changes is that the decisions are now WRITTEN DOWN in
#   one reviewable place — the reconciliation post — where a developer can read
#   five decisions and their reasoning in one pass. Human judgment enters at the
#   Phase 8 mode gate, not here. Do not cite a green run as evidence that a
#   person reviewed anything.
#
# Exit 0 if all assertions hold; exit 1 (with a per-violation message) otherwise.
# Exit 2 on a lookup failure — FAIL CLOSED, never silently "no violations".
#
# Env overrides (used by test-check-review-dispositions.sh fixtures):
#   CV_REVIEW_FIXTURE   path to a JSON file matching the GraphQL response shape,
#                       used instead of calling the API.
#   CV_SKIP_EXISTENCE_CHECKS 1 = skip the `gh issue view` existence probe (offline).
#   CV_COMPANION_OPEN_OK 1 = accept an OPEN companion PR while review is in
#                       progress. Never set it for the pre-merge, approval or
#                       merge run: there a companion must already be merged.
#
# Reviewer naming is encoded ONLY in the repo roster `.bots[]` (read from the
# merge base). Registering a reviewer, or disambiguating two personas that share
# a CI login, is a config edit there — never a change to this script.
# Portable to bash 3.2 (macOS pre-commit) — no mapfile/readarray/assoc arrays.
set -euo pipefail

PR="${1:-}"
if [[ -z "$PR" ]]; then
    echo "usage: $0 <pr-number>" >&2
    exit 2
fi

# Optional read-only operations used by the trusted review collector. Suppress raw
# diagnostics in these modes; only validated links or a head-bound formal-state receipt leave the collector.
MODE=${2:-}
if [[ -n "$MODE" ]]; then
    requested=${3:-}
    EXPECTED_HEAD=${4:-}
    [[ $# == 4 && "$PR" =~ ^[1-9][0-9]*$ && "$requested" =~ ^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$ && "$EXPECTED_HEAD" =~ ^[0-9a-f]{40}$ ]] || exit 2
    case "$MODE" in
        --maintainer-sources|--formal-state) ;;
        *) exit 2 ;;
    esac
    exec 2>/dev/null
    export GH_HOST=github.com GH_REPO="github.com/$requested"
    # GitHub repository identity is case-insensitive. Retain its canonical
    # spelling for every query, source URL and formal-state receipt.
    TARGET=$(gh repo view --json nameWithOwner |
        jq -er --arg requested "$requested" '.nameWithOwner |
          select(type == "string" and ascii_downcase == ($requested | ascii_downcase))') || exit 2
    export GH_REPO="github.com/$TARGET"
    # These operations always obtain live state. Fixture tests supply an offline gh.
    unset CV_REVIEW_FIXTURE CV_SKIP_EXISTENCE_CHECKS CV_COMPANION_OPEN_OK
elif [[ $# != 1 ]]; then
    exit 2
fi

if [[ "$MODE" == --formal-state ]]; then
    # GitHub supplies the latest opinionated review per writer, including when
    # branch protection leaves the aggregate reviewDecision null.
    FORMAL_QUERY='query($owner:String!,$repo:String!,$pr:Int!,$endCursor:String){
      repository(owner:$owner,name:$repo){pullRequest(number:$pr){
        headRefOid reviewDecision latestOpinionatedReviews(writersOnly:true,first:100,after:$endCursor){
          pageInfo{hasNextPage endCursor} nodes{state}
        }
      }}
    }'
    if ! verdict=$(gh api graphql --hostname github.com --paginate --slurp \
        -f owner="${TARGET%/*}" -f repo="${TARGET#*/}" -F pr="$PR" -f query="$FORMAL_QUERY" |
        jq -er --arg head "$EXPECTED_HEAD" '
          def valid: .data.repository.pullRequest as $p | (.errors == null)
            and ($p.headRefOid == $head) and ($p | has("reviewDecision"))
            and ($p.reviewDecision | IN(null,"APPROVED","REVIEW_REQUIRED","CHANGES_REQUESTED"))
            and ($p.latestOpinionatedReviews.nodes | type == "array" and all(.[]; .state | IN("APPROVED","DISMISSED","CHANGES_REQUESTED")))
            and ($p.latestOpinionatedReviews.pageInfo.hasNextPage | type == "boolean");
          if type != "array" or length == 0 or (all(.[]; valid) | not)
             or last.data.repository.pullRequest.latestOpinionatedReviews.pageInfo.hasNextPage != false
          then error("incomplete") else
            any(.[]; .data.repository.pullRequest | .reviewDecision == "CHANGES_REQUESTED"
                or any(.latestOpinionatedReviews.nodes[]; .state == "CHANGES_REQUESTED"))
            | if . then "blocked" else "clear" end end'); then exit 2; fi
    [[ "$verdict" == clear ]] || exit 1
    jq -cn --arg repository "$TARGET" --arg pr "$PR" --arg head "$EXPECTED_HEAD" \
        '{state:"clear",repository:$repository,pr:$pr,head:$head}' || exit 2
    exit 0
fi

VALID_DISPOSITIONS="accepted rejected companion undecided"
# Set on the live path; may stay empty under CV_REVIEW_FIXTURE. Every use is
# conditional, so an unset repo degrades to "no -R" rather than tripping set -u.
OWNER=""
REPO=""
fail=0

# --- Fetch -------------------------------------------------------------------
# One query covers both surfaces: reviewThreads (inline findings) and comments
# (top-level master/summary comments). They are distinct GitHub objects; a gate
# that reads only the first is structurally blind to the second.
RAW=""
if [[ -n "${CV_REVIEW_FIXTURE:-}" ]]; then
    # Error-checked: an unreadable fixture exited 1 under `set -e`, which the
    # caller reads as "blocking violations found" rather than "could not run".
    if ! RAW=$(cat "$CV_REVIEW_FIXTURE" 2>&1); then
        echo "STOP: could not read CV_REVIEW_FIXTURE '${CV_REVIEW_FIXTURE}': ${RAW}" >&2
        exit 2
    fi
else
    # Error-checked deliberately: under `set -e` an unguarded failure here exits
    # with gh's own code (1), which the caller reads as "blocking violations
    # found" when the truth is "the check could not run". Fail-closed means exit
    # 2 — UNKNOWN — not a 1 that sends the developer hunting a list that is empty.
    if [[ "$MODE" == --maintainer-sources ]]; then
        OWNER_REPO=$TARGET
    elif ! OWNER_REPO=$(gh repo view --json nameWithOwner --jq '.nameWithOwner' 2>&1); then
        echo "STOP: could not resolve the repository: ${OWNER_REPO}" >&2
        echo "      Cannot determine the review surface. Treat as UNKNOWN, not clean." >&2
        exit 2
    fi
    OWNER="${OWNER_REPO%%/*}"
    REPO="${OWNER_REPO##*/}"

    # PAGINATED, one connection per query. `gh api graphql --paginate` follows
    # exactly ONE cursor — the first `pageInfo` it finds — so three connections in
    # one query would paginate one and re-request the other two on every page,
    # duplicating their nodes. Three queries, each with its own `$endCursor`.
    #
    # This replaced an unpaginated `first:100` that exited 2 on any truncation.
    # That was the right call for THREADS and is still how a fixture behaves, but
    # it was wrong for `reviews`: every inline reply to a bot creates a review, so
    # an ordinary reconciliation cycle crosses 100 on a normal-sized PR. Observed
    # on a real PR — 59 threads, 101 reviews — where the gate STOPped with UNKNOWN
    # while the surface was in fact complete and clean. A gate that fails closed
    # on its own page size teaches people to override it, and an overridden gate
    # stops catching the thing it exists for.
    Q_THREADS='
query($owner:String!,$repo:String!,$pr:Int!,$endCursor:String){
  repository(owner:$owner,name:$repo){
    pullRequest(number:$pr){
      reviewThreads(first:100, after:$endCursor){
        pageInfo{hasNextPage endCursor}
        nodes{
          id isResolved
          resolvedBy{login}
          path line
          comments(first:100){pageInfo{hasNextPage} nodes{author{__typename login} authorAssociation body}}
        }
      }
    }
  }
}'
    Q_COMMENTS='
query($owner:String!,$repo:String!,$pr:Int!,$endCursor:String){
  repository(owner:$owner,name:$repo){
    pullRequest(number:$pr){
      headRefOid
      comments(first:100, after:$endCursor){
        pageInfo{hasNextPage endCursor}
        nodes{author{__typename login} authorAssociation body fullDatabaseId updatedAt}
      }
    }
  }
}'
    Q_REVIEWS='
query($owner:String!,$repo:String!,$pr:Int!,$endCursor:String){
  repository(owner:$owner,name:$repo){
    pullRequest(number:$pr){
      headRefOid
      reviews(first:100, after:$endCursor){
        pageInfo{hasNextPage endCursor}
        nodes{author{__typename login} authorAssociation body fullDatabaseId updatedAt state}
      }
    }
  }
}'
    # Emits the `--slurp` ARRAY of pages and propagates gh's exit status. It must
    # NOT exit on failure itself: every caller invokes it inside `$( )`, where an
    # `exit 2` would kill only the subshell and leave the script running with an
    # empty variable — a fail-OPEN in the one place this gate cannot afford one.
    cv_fetch_pages() { # cv_fetch_pages <query>
        local query="$1"
        gh api graphql --paginate --slurp \
            -F owner="$OWNER" -F repo="$REPO" -F pr="$PR" -f query="$query" 2>&1
    }

    if ! THREAD_PAGES=$(cv_fetch_pages "$Q_THREADS"); then
        echo "STOP: could not read review threads for PR #${PR}: ${THREAD_PAGES}" >&2
        echo "      Treating this as UNKNOWN, not as clean. Re-run before merging." >&2
        exit 2
    fi
    if ! COMMENT_PAGES=$(cv_fetch_pages "$Q_COMMENTS"); then
        echo "STOP: could not read conversation comments for PR #${PR}: ${COMMENT_PAGES}" >&2
        echo "      Treating this as UNKNOWN, not as clean. Re-run before merging." >&2
        exit 2
    fi
    if ! REVIEW_PAGES=$(cv_fetch_pages "$Q_REVIEWS"); then
        echo "STOP: could not read reviews for PR #${PR}: ${REVIEW_PAGES}" >&2
        echo "      Treating this as UNKNOWN, not as clean. Re-run before merging." >&2
        exit 2
    fi

    # Check EVERY page for an API-error envelope before assembling. A GraphQL
    # error body is valid JSON with a null pullRequest; assembling it yields a
    # well-formed document with zero rows, and every assertion below then passes
    # vacuously. The post-assembly probe cannot see this — by then the nulls have
    # been flattened away.
    for pages_var in "$THREAD_PAGES" "$COMMENT_PAGES" "$REVIEW_PAGES"; do
        if ! printf '%s' "$pages_var" \
                | jq -e 'type == "array" and length > 0
                          and (map(.data.repository.pullRequest) | all(. != null))' >/dev/null 2>&1; then
            echo "STOP: review-surface query returned no pullRequest for #${PR}." >&2
            printf '%s' "$pages_var" | head -5 >&2
            exit 2
        fi
    done

    if [[ "$MODE" == --maintainer-sources ]]; then
        for connection in comments reviews; do
            pages=$COMMENT_PAGES
            [[ "$connection" != reviews ]] || pages=$REVIEW_PAGES
            jq -e --arg head "$EXPECTED_HEAD" --arg key "$connection" '
              type == "array" and length > 0 and all(.[];
                (.errors == null) and (.data.repository.pullRequest as $p | $p.headRefOid == $head
                and ($p[$key].nodes | type == "array") and ($p[$key].pageInfo.hasNextPage | type == "boolean")))
              and last.data.repository.pullRequest[$key].pageInfo.hasNextPage == false' <<< "$pages" >/dev/null || exit 2
        done
    fi
    # Reassemble the exact shape the assertions (and every fixture) expect. The
    # Each pageInfo flag is the LAST page's own flag. gh stops without an error
    # when a page says hasNextPage:true but gives no usable cursor, so the
    # truncation guard further down must still see that flag.
    # The pages go in on stdin, not as --argjson: one argv string is capped at
    # 128 KiB on Linux, and a page of 100 long bot reviews passes that.
    if ! RAW=$(printf '%s\n%s\n%s\n' "$THREAD_PAGES" "$COMMENT_PAGES" "$REVIEW_PAGES" \
            | jq -s '.[0] as $t | .[1] as $c | .[2] as $r |
        {data:{repository:{pullRequest:{
          reviewThreads:{pageInfo:{hasNextPage:($t | last | .data.repository.pullRequest.reviewThreads.pageInfo.hasNextPage // false)},
                         nodes:[$t[].data.repository.pullRequest.reviewThreads.nodes[]]},
          comments:     {pageInfo:{hasNextPage:($c | last | .data.repository.pullRequest.comments.pageInfo.hasNextPage // false)},
                         nodes:[$c[].data.repository.pullRequest.comments.nodes[]]},
          reviews:      {pageInfo:{hasNextPage:($r | last | .data.repository.pullRequest.reviews.pageInfo.hasNextPage // false)},
                         nodes:[$r[].data.repository.pullRequest.reviews.nodes[]]}
        }}}}' 2>&1); then
        echo "STOP: could not assemble the paginated review surface for #${PR}: ${RAW}" >&2
        exit 2
    fi

    # NESTED connection: a thread with >100 comments is not covered by the loops
    # above, because --paginate follows only the outermost cursor. Rare, but the
    # gate's whole claim is "never clean over an unread surface", so leaving one
    # truncation path would keep a STOP-on-non-finding alive for the case nobody
    # would think to check. `</dev/null` keeps gh off the loop's stdin: a
    # subcommand that read it would swallow the remaining ids and silently
    # truncate the very repair this is doing.
    Q_THREAD_COMMENTS='
query($id:ID!,$endCursor:String){
  node(id:$id){
    ... on PullRequestReviewThread {
      comments(first:100, after:$endCursor){
        pageInfo{hasNextPage endCursor}
        nodes{author{__typename login} authorAssociation body}
      }
    }
  }
}'
    # A here-string, not a heredoc: Semgrep's bash parser rejects a heredoc inside an if block.
    if ! TRUNC_IDS=$(printf '%s' "$RAW" | jq -r '
        .data.repository.pullRequest.reviewThreads.nodes[]
        | select(.comments.pageInfo.hasNextPage == true) | .id' 2>&1); then
        echo "STOP: could not list truncated threads for #${PR}: ${TRUNC_IDS}" >&2
        exit 2
    fi
    while IFS= read -r tid; do
        [[ -n "$tid" ]] || continue
        if ! TC_PAGES=$(gh api graphql --paginate --slurp \
                -F id="$tid" -f query="$Q_THREAD_COMMENTS" </dev/null 2>&1); then
            echo "STOP: could not read the comments of thread ${tid} for #${PR}: ${TC_PAGES}" >&2
            exit 2
        fi
        if ! printf '%s' "$TC_PAGES" \
                | jq -e 'type == "array" and length > 0
                          and (map(.data.node.comments) | all(. != null))' >/dev/null 2>&1; then
            echo "STOP: thread ${tid} comment query returned no comments for #${PR}." >&2
            printf '%s' "$TC_PAGES" | head -5 >&2
            exit 2
        fi
        if ! RAW=$(printf '%s\n%s\n' "$RAW" "$TC_PAGES" | jq -s \
                --arg id "$tid" '.[1] as $tc | .[0] |
            .data.repository.pullRequest.reviewThreads.nodes |= map(
              if .id == $id
              then .comments = {pageInfo:{hasNextPage:($tc | last | .data.node.comments.pageInfo.hasNextPage // false)},
                                nodes:[$tc[].data.node.comments.nodes[]]}
              else . end)' 2>&1); then
            echo "STOP: could not splice the comments of thread ${tid} for #${PR}: ${RAW}" >&2
            exit 2
        fi
    done <<< "$TRUNC_IDS"
fi

# An API error body is valid JSON with an `errors` key and a null pullRequest.
# Without this probe, the jq below yields zero rows and the gate reports PASS.
if ! echo "$RAW" | jq -e '.data.repository.pullRequest != null' >/dev/null 2>&1; then
    echo "STOP: review-surface query returned no pullRequest for #${PR}." >&2
    echo "$RAW" | head -5 >&2
    exit 2
fi

# Truncation is UNKNOWN, never clean. `first:100` on any connection that has more
# pages means part of the review surface was never read — and a gate whose whole
# contract is "never report clean over an unread surface" must not exit 0 there.
# The live path paginates, so this fires only when a last page still reports more
# (gh gave up on the cursor) or on a fixture that was never paginated.
TRUNCATED=$(echo "$RAW" | jq -r '
  [ (.data.repository.pullRequest.reviewThreads.pageInfo.hasNextPage      // false | if . then "reviewThreads"  else empty end),
    (.data.repository.pullRequest.comments.pageInfo.hasNextPage           // false | if . then "comments"       else empty end),
    (.data.repository.pullRequest.reviews.pageInfo.hasNextPage            // false | if . then "reviews"        else empty end),
    (.data.repository.pullRequest.reviewThreads.nodes[]?.comments.pageInfo.hasNextPage // false
        | if . then "thread-comments" else empty end)
  ] | unique | join(", ")' 2>/dev/null || echo "JQERR")
if [[ "$TRUNCATED" = "JQERR" ]]; then
    echo "STOP: could not evaluate pagination state for #${PR}." >&2
    exit 2
fi
if [[ -n "$TRUNCATED" ]]; then
    echo "STOP: review surface is truncated (more pages on: ${TRUNCATED})." >&2
    echo "      Part of the review was never read. UNKNOWN, not clean." >&2
    exit 2
fi

# --- Reviewer roster -----------------------------------------------------------
# Display names come from the SAME place the triage table gets them: the per-repo
# roster `.bots[]`. Hardcoding a second alias list here would create a divergent
# copy of data that already exists, and the two would drift the first time
# someone registered a bot in only one of them.
#
# READ FROM THE MERGE BASE, NOT THE WORKING TREE. This gate runs from the
# checkout of the PR head, so a working-tree roster is supplied by the very
# branch the gate is judging: a one-line `.bots[]` diff could declare an alias
# that satisfies coverage for every reviewer, and the PR would clear its own
# review. The roster that governs a review must come from the branch being
# merged INTO. The fleet collector supplies its verified snapshot in CV_REPO_CONFIG.
ROSTER_JSON='[]'
ROSTER_SOURCE='(none — login-only matching)'
if [[ -n "${CV_REPO_CONFIG:-}" ]]; then
    if [[ -f "$CV_REPO_CONFIG" ]]; then
        ROSTER_RAW=$(cat "$CV_REPO_CONFIG" 2>&1) || ROSTER_RAW=''
        ROSTER_SOURCE="$CV_REPO_CONFIG (override)"
    else
        ROSTER_RAW=''
        ROSTER_SOURCE="$CV_REPO_CONFIG (override, absent)"
    fi
elif git rev-parse --git-dir >/dev/null 2>&1; then
    # Prefer the PR's ACTUAL base. A PR targeting a release branch must be
    # judged against that branch's roster; falling back to the repo default
    # silently reads the wrong one, and on a default branch with no roster the
    # output is indistinguishable from a legitimately roster-less repo.
    # /dev-lifecycle knows this from `gh pr view --json baseRefName`.
    if [[ "$MODE" == --maintainer-sources ]]; then
        export GIT_NO_REPLACE_OBJECTS=1
        BASE_REF=$(gh pr view "$PR" --repo "$GH_REPO" --json baseRefOid,headRefOid |
            jq -er --arg head "$EXPECTED_HEAD" 'select(.headRefOid == $head) | .baseRefOid
               | select(type == "string" and test("\\A[0-9a-f]{40}\\z"))') || exit 2
        parent_entry=$(git ls-tree --full-tree "$BASE_REF" -- .claude) || exit 2
        [[ -z "$parent_entry" || "$parent_entry" == "040000 tree "* ]] || exit 2
    elif [[ -n "${CV_BASE_REF:-${GITHUB_BASE_REF:-}}" ]]; then
        BASE_REF="${CV_BASE_REF:-${GITHUB_BASE_REF:-}}"
        BASE_REF="refs/remotes/origin/${BASE_REF#origin/}"
    else
        BASE_REF=$(git symbolic-ref --quiet refs/remotes/origin/HEAD 2>/dev/null) \
            || BASE_REF="refs/remotes/origin/${CV_DEFAULT_BRANCH:-main}"
    fi
    # Only a successful tree lookup can establish that the base has no roster.
    # A shallow clone may be missing the remote base ref or a required Git object.
    if ! base_oid=$(git rev-parse --verify "${BASE_REF}^{commit}") ||
       ! roster_entry=$(git ls-tree --full-tree "$base_oid" -- .claude/repo-config.json); then
        echo "STOP: cannot read the reviewer roster tree at ${BASE_REF}." >&2
        exit 2
    fi
    if [[ -z "$roster_entry" ]]; then
        ROSTER_RAW=''
        ROSTER_SOURCE="${base_oid} (no roster on the base branch)"
    else
        ROSTER_SOURCE="${base_oid}:.claude/repo-config.json"
        if [[ "$roster_entry" != "100644 blob "* && "$roster_entry" != "100755 blob "* ]] ||
           ! ROSTER_RAW=$(git cat-file blob "$ROSTER_SOURCE") || [[ -z "$ROSTER_RAW" ]]; then
            echo "STOP: cannot read the reviewer roster at ${ROSTER_SOURCE}." >&2
            exit 2
        fi
        if [[ "$MODE" == --maintainer-sources ]]; then
            ROSTER_RAW=$(jq -ces 'select(length == 1) | .[0] | objects' <<<"$ROSTER_RAW") || exit 2
        fi
    fi
else
    echo "STOP: a Git checkout is required to verify the base reviewer roster." >&2
    exit 2
fi

if [[ -n "$ROSTER_RAW" ]]; then
    # A malformed roster is a config error, not a reason to quietly fall back to
    # login-only: silent degradation blocks correctly-written posts while telling
    # the operator the accepted spelling is the raw login, with no hint why.
    if ! ROSTER_JSON=$(printf '%s' "$ROSTER_RAW" | jq -c '(.bots|type) as $ty | if $ty == "array" then .bots elif $ty == "null" then [] else error(".bots is \($ty), not an array") end' 2>&1); then
        echo "STOP: could not parse the reviewer roster at ${ROSTER_SOURCE}: ${ROSTER_JSON}" >&2
        echo "      Reviewer coverage cannot be evaluated. UNKNOWN, not clean." >&2
        exit 2
    fi
    [[ -z "$ROSTER_JSON" ]] && ROSTER_JSON='[]'

    # Validate before trusting. An unvalidated `.name` is a universal key: a
    # single-space name matches any prose body, and a newline inside one splits
    # it into several aliases of which the shortest fragment wins. `.match` is
    # equally load-bearing because it selects WHICH name becomes an accepted
    # alias — one over-broad entry donates its alias to the whole fleet.
    # `.login` is a string or an array of strings. Every declared alias must be
    # usable: after `ascii_downcase | sub("\\[bot\\]$";"")` it must still be a
    # possible GitHub login ([a-z0-9-], non-empty), or it matches nothing and
    # silently unrosters its reviewer (a false PASS). An entry with no `.login`
    # needs a usable string `.match`. The validator fails CLOSED: if jq itself
    # errors, that is a STOP, never a clean roster.
    if ! ROSTER_BAD=$(printf '%s' "$ROSTER_JSON" | jq -r '
        .[] | . as $e
        | ((($e.name // "") | tostring) as $n
           | (($e.match // "") | tostring) as $m
           | (if ($e.login | type) == "array" then $e.login else [$e.login] end) as $lgs
           | if ($e.name != null) and (($e.name | type) != "string")
             then "name is \($e.name | type) (must be a string)"
             elif ($n != "") and (($n | test("[\r\n]")) or (($n | gsub("\\s";"") | length) < 3))
             then "name=\"\($n)\" (must be >=3 non-space chars, no newlines)"
             elif ($m != "") and (($m | gsub("\\s";"") | length) < 4)
             then "match=\"\($m)\" (must be >=4 non-space chars; it is a substring test on logins)"
             elif ($m != "") and (($m | ascii_downcase | test("\\A[a-z0-9-]+(\\[bot\\])?\\z")) | not)
             then "match=\"\($m)\" can never match (a GitHub login is [a-z0-9-] after downcasing)"
             elif ($e.login != null) and (($lgs | map(select(type != "string")) | length) > 0)
             then "name=\"\($n)\" login element types [\($lgs | map(type) | join(", "))] (must be a string or an array of strings)"
             elif ($e.login != null) and (($lgs | length) == 0)
             then "name=\"\($n)\" declares no login alias at all (an empty list matches nothing)"
             elif ($e.login == null) and ((($e.match // "") | if type == "string" then gsub("\\s";"") else "" end | length) < 4)
             then "name=\"\($n)\" has no usable selector: no .login, and .match is \($e.match | type) (a match-only entry needs a string .match of >=4 non-space chars)"
             elif ($e.login != null) and (($lgs | map(ascii_downcase | sub("\\[bot\\]$";"")) | map(select(test("\\A[a-z0-9][a-z0-9-]*\\z") | not)) | length) > 0)
             then "name=\"\($n)\" alias(es) [\($lgs | map(ascii_downcase | sub("\\[bot\\]$";"")) | map(select(test("\\A[a-z0-9][a-z0-9-]*\\z") | not)) | join(", "))] can never match (a GitHub login is [a-z0-9-] after downcasing)"
             else empty end)' 2>&1); then
        echo "STOP: could not validate the reviewer roster at ${ROSTER_SOURCE}: ${ROSTER_BAD}" >&2
        echo "      Reviewer coverage cannot be evaluated. UNKNOWN, not clean." >&2
        exit 2
    fi
    if [[ -n "$ROSTER_BAD" ]]; then
        echo "STOP: reviewer roster at ${ROSTER_SOURCE} has unusable entries:" >&2
        printf '%s\n' "$ROSTER_BAD" | sed 's/^/      /' >&2
        echo "      An over-broad alias satisfies coverage for reviewers it does not name;" >&2
        echo "      a malformed login silently unrosters the reviewer that owns it." >&2
        exit 2
    fi
    # Length alone does not stop a generic substring ("-bot", "review"): a `match`
    # that hits two different logins on this PR would let one reviewer's name cover
    # another's findings, so it stops here too. Logins the same entry already lists
    # are its own accounts (one reviewer can post as two), so they never count as a clash.
    if ! ROSTER_AMBIG=$(echo "$RAW" | jq -r --argjson roster "$ROSTER_JSON" '
        ([.. | objects | .author? | objects | .login // empty] | map(ascii_downcase) | unique) as $logins
        | $roster[] | ((.match // "") | tostring | ascii_downcase) as $m
        | select($m != "")
        | ([(.login // []) | if type == "array" then .[] else . end | tostring
            | ascii_downcase | sub("\\[bot\\]$"; "")]) as $own
        | ([$logins[] | select(contains($m)) | select(sub("\\[bot\\]$"; "") as $l | ($own | index($l)) | not)]) as $other
        | ([$logins[] | select(contains($m))]) as $hit
        | select(($other | length) > 0 and ($hit | length) > 1)
        | "match=\"\($m)\" hits \($hit | join(", "))"' 2>&1); then
        echo "STOP: could not check the roster for ambiguous matches: ${ROSTER_AMBIG}" >&2
        exit 2
    fi
    if [[ -n "$ROSTER_AMBIG" ]]; then
        echo "STOP: reviewer roster at ${ROSTER_SOURCE} has a match that names more than one account on this PR:" >&2
        printf '%s\n' "$ROSTER_AMBIG" | sed 's/^/      /' >&2
        echo "      Narrow it to one login (or use \"login\")." >&2
        exit 2
    fi
fi

if [[ "$ROSTER_JSON" == "[]" ]]; then
    printf 'WARNING: no reviewer roster at %s. Only GitHub Bot accounts can be identified automatically.\n' "$ROSTER_SOURCE" >&2
fi

# --- Assertion 1 — thread coverage -------------------------------------------
# Unresolved threads and threads containing a reviewer comment require a disposition.
# A human-only thread can also be settled by its opener or by a verified repository writer.
# Other resolvers need an authorized disposition.
# A rostered machine USER account is a reviewer too (see `rostered` below), so its
# resolved threads stay in scope and its own comments never count as a disposition.
# Shared by Assertions 1 and 3 so the two cannot drift. A null login (a deleted
# account) or an empty roster login never matches, so a ghost author is not a reviewer.
JQ_ROSTERED='
    # `.login` is ONE login or SEVERAL (one reviewer can post under two logins).
    # `ascii_downcase` on an array aborts the whole jq program, so normalise to a
    # list first; non-string members are dropped here as a backstop (the roster
    # validator above already refused them).
    def loginset($e):
        ($e.login // "")
      | (if type == "array" then . else [.] end)
      | map(select(type == "string") | ascii_downcase | sub("\\[bot\\]$";"") | select(. != ""));
    def loginmatches($e; $l): any(loginset($e)[]; . == $l);
    def matchstr($e): ($e.match // "") | if type == "string" then . else "" end;
    def markerstr($e): ($e.marker // "") | if type == "string" then . else "" end;
    def rostered($login):
        (($login // "") | ascii_downcase) as $l
      | $l != "" and (($roster | map(. as $e | select(
            loginmatches($e; $l)
            or ((matchstr($e) != "") and ($l | contains(matchstr($e) | ascii_downcase)))))
         | length) > 0);'
# An organization member can have read-only or triage access to this repository.
# Look up only members recording a decision, once per login. OWNER is GitHub's
# repository-owner association. Keep the existing exclusion of outside collaborators.
# In a fixture, permissions are supplied alongside the simulated API response.
if ! candidates=$(printf '%s' "$RAW" | jq -r --arg mode "$MODE" --argjson roster "$ROSTER_JSON" "$JQ_ROSTERED"'
    .data.repository.pullRequest
    | . as $pr
    | ([.comments.nodes[]?, .reviewThreads.nodes[]?.comments.nodes[]?]
    | map(select(.author.__typename == "User" and .authorAssociation == "MEMBER")
          | select(rostered(.author.login) | not)
          | select(.body | test("<!--\\s*cv-(disposition:|review-reconciliation\\s*-->)"))
          | .author.login))
    + [$pr.reviewThreads.nodes[]? | select(.isResolved and .comments.nodes[0].author.__typename == "User")
       | select(rostered(.comments.nodes[0].author.login) | not)
       | select(.resolvedBy.login != .comments.nodes[0].author.login)
       | .resolvedBy.login | select(type == "string" and length > 0)
       | select(endswith("[bot]") or rostered(.) | not)]
    + (if $mode == "--maintainer-sources" then
          [$pr.comments.nodes[], $pr.reviews.nodes[] | select(.author.__typename == "User" and .authorAssociation != "OWNER")
            | select(.body | type == "string" and test("[^[:space:]]"))
            | select(rostered(.author.login) | not) | .author.login]
       else [] end)
    | unique[]'); then
    echo "STOP: could not identify review decision authors." >&2
    exit 2
fi
writers='[]'
while IFS= read -r login; do
    [[ -n "$login" ]] || continue
    if [[ ! "$login" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]*$ ]]; then
        echo "STOP: invalid review author login." >&2
        exit 2
    fi
    if [[ -n "${CV_REVIEW_FIXTURE:-}" ]]; then
        permission=$(printf '%s' "$RAW" | jq -r --arg login "$login" '.fixturePermissions[$login] // "none"') || exit 2
    else
        # Read the HTTP status independently of the service's error body.
        # A 404 grants this author no authority. Other failures leave the
        # lookup incomplete and cannot establish a decision.
        endpoint="repos/${OWNER}/${REPO}/collaborators/${login}/permission"
        if response=$(gh api --include "$endpoint" --jq '.permission' 2>/dev/null); then
            permission=${response##*$'\n'}
        elif [[ "${response%%$'\n'*}" =~ ^HTTP/[0-9.]+[[:space:]]404([[:space:]]|$) ]]; then
            permission=none
        else
            echo "STOP: could not verify repository permission for ${login}." >&2
            exit 2
        fi
    fi
    case "$permission" in
        admin|maintain|write) writers=$(jq -cn --argjson list "$writers" --arg login "$login" '$list + [$login]') || exit 2 ;;
        read|triage|none) ;;
        *) echo "STOP: unrecognized repository permission for ${login}." >&2; exit 2 ;;
    esac
done <<< "$candidates"
JQ_DECIDER='def decision_author:
    .author.__typename == "User" and
    (.authorAssociation == "OWNER" or
      (.authorAssociation == "MEMBER" and (.author.login as $login | $writers | index($login) != null)));'
if [[ "$MODE" == --maintainer-sources ]]; then
    # The parent gets canonical links and update timestamps, never authored text.
    # Stage the entire list before emitting it so malformed metadata cannot yield a partial receipt.
    if ! sources=$(jq -ce --arg target "$TARGET" --arg pr "$PR" --argjson writers "$writers" \
        --argjson roster "$ROSTER_JSON" "$JQ_ROSTERED"'
        def source($anchor):
          select(.author.__typename == "User" and (rostered(.author.login) | not))
          | select(.authorAssociation == "OWNER" or (.author.login as $login | $writers | index($login) != null))
          | if (.body | type) != "string" then error("missing body") else . end
          | select(.body | test("[^[:space:]]"))
          | (.fullDatabaseId | tostring) as $id
          | if ($id | test("\\A[1-9][0-9]*\\z")) and (.updatedAt | type == "string" and test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z\\z"))
            then {url:("https://github.com/"+$target+"/pull/"+$pr+"#"+$anchor+$id), updatedAt}
            else error("invalid source identity") end;
        .data.repository.pullRequest
        | [.comments.nodes[] | source("issuecomment-")] + [.reviews.nodes[] | select(.state != "PENDING") | source("pullrequestreview-")]' <<< "$RAW"); then exit 2; fi
    printf '%s\n' "$sources"
    exit 0
fi
THREAD_ROWS=$(echo "$RAW" | jq -r --argjson roster "$ROSTER_JSON" --argjson writers "$writers" "$JQ_ROSTERED$JQ_DECIDER"'
  def reviewer: .author.__typename == "Bot" or rostered(.author.login);
  .data.repository.pullRequest.reviewThreads.nodes[]
  | select(.isResolved == false or any(.comments.nodes[]; reviewer)
           or ((.resolvedBy.login // "") as $resolver
               | ($resolver != "" and ($resolver == .comments.nodes[0].author.login
                  or ($writers | index($resolver) != null))) | not))
  | . as $t
  # The marker must come from a NON-bot author. A bot echoing a marker back into
  # the thread (quoting a reply, or an autofix agent mimicking the format) must
  # never satisfy the gate on the human decision-makers behalf. `last` wins so a
  # corrected disposition supersedes an earlier one in the same thread.
  | ([$t.comments.nodes[]
      | select(reviewer | not)
      # Use the same verified authority as the reconciliation post.
      | select(decision_author)
      | .body
      | capture("<!--\\s*cv-disposition:\\s*(?<d>[a-z]+)(?<rest>[^>]*?)-->"; "g")
     ] | last) as $m
  | [ (if $m == null then "MISSING" else $m.d end),
      # Sentinel EVERY empty case, not just the observed one. An empty @tsv field
      # collapses against its neighbouring tab in `read` (tab is IFS whitespace) and
      # shifts the row. `evidence` has TWO empty paths — no marker at all, and a
      # marker carrying no `evidence:` key — and the first patch here covered only
      # the first. The second collapsed the field, handed `evidence` the path
      # (never empty), and made the `-z "$evidence"` guard below UNREACHABLE, so
      # `rejected` / `superseded` with no evidence exited 0: a fail-open in a gate
      # whose whole thesis is that it never reports clean over an undecided thread.
      (if $m == null then "-"
       # Capture to the END of `rest`, not to the first space. `rest` already
       # excludes `-->` via the outer regex, so this is bounded. The prior
       # `[^\\s>]+` truncated at the first whitespace — and because a truncated
       # capture is still non-empty, the `-z "$evidence"` guard never fired, so
       # multi-word evidence (`duplicate of row 3`, `waiting on the retry-policy
       # call`) was silently accepted in mangled form. Both are shapes this
       # skill documents as normal in its own disposition table.
       else ((($m.rest | capture("evidence:\\s*(?<e>[^>]+?)\\s*$") | .e) // "")
             | if . == "" then "-" else . end)
       end),
      (($t.path // "—") | if . == "" then "—" else . end),
      (($t.line // 0)|tostring),
      (($t.comments.nodes[0].author.login // "unknown") | if . == "" then "unknown" else . end),
      (($t.resolvedBy.login // "NONE") | if . == "" then "NONE" else . end) ]
  | @tsv' 2>&1) || THREAD_ROWS="JQERR"
if [[ "$THREAD_ROWS" = "JQERR" ]] || printf '%s' "$THREAD_ROWS" | grep '^jq: error' >/dev/null; then
    echo "STOP: could not parse review threads for #${PR}: ${THREAD_ROWS}" >&2
    exit 2
fi

if [[ -n "$THREAD_ROWS" ]]; then
    while IFS=$'\t' read -r disp evidence path line bot resolved_by; do
        [[ -z "${disp:-}" ]] && continue
        # Decode the jq sentinel. `-` means "this field was empty"; the sentinel
        # exists only to stop an empty @tsv field collapsing against its tab in
        # `read`. Decoding it here is what makes the `-z "$evidence"` guard below
        # reachable — without this line the guard is dead code and a disposition
        # with no evidence exits 0.
        [[ "$evidence" = "-" ]] && evidence=""
        loc="${path}:${line}"
        case "$disp" in
            MISSING)
                echo "BLOCKING: no human disposition — ${loc} (${bot}, resolved by ${resolved_by})" >&2
                fail=1
                ;;
            deferred)
                echo "BLOCKING: 'deferred' is not a disposition — fix it here (accepted), reject it with a reason (rejected), or fix it now in a companion PR (companion evidence: #<PR>) — ${loc} (${bot})"
                fail=1
                ;;
            accepted|rejected|companion|undecided)
                if [[ -z "$evidence" ]]; then
                    echo "BLOCKING: disposition '${disp}' has no evidence: field — ${loc} (${bot})"
                    fail=1
                    continue
                fi
                if [[ "$disp" = "undecided" ]]; then
                    # Blocks, like MISSING — but for the opposite reason. MISSING is
                    # "nobody decided and nobody noticed"; undecided is "we know this
                    # is open and here is what it waits on". Distinguishing them is
                    # what stops an open question being mis-filed as rejected or
                    # accepted just to clear the gate.
                    echo "BLOCKING (open): awaiting ${evidence} — ${loc} (${bot})"
                    fail=1
                    continue
                fi
                # Assertion 2 — a companion fix is only a fix if the PR exists.
                if [[ "$disp" = "companion" ]]; then
                    pr_ref="${evidence#\#}"
                    case "$pr_ref" in
                        ''|*[!0-9]*)
                            echo "BLOCKING: companion disposition needs 'evidence: #NNN' (a pull request), got '${evidence}' — ${loc}"
                            fail=1
                            ;;
                        *)
                            # The PR under review is not a companion to itself: its own
                            # OPEN state would clear the finding with no separate fix.
                            # Both are digit strings: compare them with leading zeros stripped,
                            # so no value reads as octal.
                            ref_n=${pr_ref#"${pr_ref%%[!0]*}"}
                            pr_n=${PR#"${PR%%[!0]*}"}
                            if [[ "$PR" =~ ^[0-9]+$ && "${ref_n:-0}" == "${pr_n:-0}" ]]; then
                                echo "BLOCKING: companion evidence names this PR (#${pr_ref}); a companion is a separate pull request — ${loc}"
                                fail=1
                            elif [[ "${CV_SKIP_EXISTENCE_CHECKS:-0}" != "1" ]]; then
                                # -R pins the repo: without it `gh` resolves against
                                # cwd, which in a fork is the PARENT, so a companion
                                # could name an upstream PR and pass. The URL check
                                # confirms a pull request; the state check rejects a
                                # PR closed without merging. An open companion
                                # passes only while review is in progress.
                                PR_RC=0
                                if [[ -n "$OWNER" ]] && [[ -n "$REPO" ]]; then
                                    PR_OUT=$(gh pr view "$pr_ref" -R "${OWNER}/${REPO}" --json url,state --jq '.url + " " + .state' 2>&1) || PR_RC=$?
                                else
                                    PR_OUT=$(gh pr view "$pr_ref" --json url,state --jq '.url + " " + .state' 2>&1) || PR_RC=$?
                                fi
                                case "${PR_RC}:${PR_OUT}" in
                                    0:*/pull/*" MERGED") ;;
                                    0:*/pull/*" OPEN")
                                        if [[ "${CV_COMPANION_OPEN_OK:-0}" == "1" ]]; then
                                            echo "NOTE: companion PR #${pr_ref} is open; it must merge before this PR is approved or merged — ${loc}" >&2
                                        else
                                            echo "BLOCKING: companion PR #${pr_ref} is still open; merge it before this PR is approved or merged — ${loc}" >&2
                                            fail=1
                                        fi ;;
                                    0:*/pull/*" CLOSED")
                                        echo "BLOCKING: companion PR #${pr_ref} was closed without merging — ${loc}" >&2
                                        fail=1 ;;
                                    0:*)
                                        printf "BLOCKING: companion #%s resolved to an unexpected result '%s' — %s\n" "$pr_ref" "$PR_OUT" "$loc" >&2
                                        fail=1 ;;
                                    *)  echo "STOP: could not verify companion PR #${pr_ref} (${loc}): ${PR_OUT}" >&2
                                        echo "      A transport or auth failure is not a missing PR. UNKNOWN, not clean." >&2
                                        exit 2 ;;
                                esac
                            fi
                            ;;
                    esac
                fi
                if [[ "$disp" = "accepted" ]]; then
                    # 'accepted' means a fix landed; evidence is the commit that landed it.
                    if ! echo "$evidence" | grep -E '^[0-9a-f]{7,40}$' >/dev/null; then
                        echo "BLOCKING: accepted disposition needs 'evidence: <commit-sha>', got '${evidence}' — ${loc}"
                        fail=1
                    elif [[ "${CV_SKIP_EXISTENCE_CHECKS:-0}" != "1" ]] \
                         && ! git rev-parse --git-dir >/dev/null 2>&1; then
                        echo "NOTE: not inside a git checkout — the accepted-SHA sanity" >&2
                        echo "      check was SKIPPED for ${evidence}. Absence of a WARN" >&2
                        echo "      here is not a verification." >&2
                    elif [[ "${CV_SKIP_EXISTENCE_CHECKS:-0}" != "1" ]] \
                         && ! git cat-file -e "${evidence}^{commit}" 2>/dev/null; then
                        # WARN, never BLOCK: a shallow/fresh checkout legitimately
                        # lacks the object. A typo'd SHA is the case worth catching,
                        # and it voids the pointer the disposition exists to provide.
                        echo "WARN: accepted evidence '${evidence}' does not resolve locally — ${loc}"
                        echo "      Typo, or the commit is simply not fetched here. Confirm it is real."
                    fi
                fi
                ;;
            *)
                echo "BLOCKING: unknown disposition '${disp}' — ${loc}"
                echo "          Valid: ${VALID_DISPOSITIONS}"
                fail=1
                ;;
        esac
    done <<< "$THREAD_ROWS"
fi

# --- Assertion 3 — reconciliation post ---------------------------------------
# Reviewer coverage is matched on the FULL login plus a maintained alias table —
# never a positional prefix. The predecessor took `cut -c1-6` of the login and
# grepped for it, which was wrong in both directions and was caught by four
# independent reviewers:
#   sonarqubecloud -> "sonarq" — absent from the prose "SonarCloud", so a
#     correctly-written post was BLOCKED (3 of the 4 real logins did this,
#     including gitar-bot -> "gitar-", whose trailing hyphen misses "Gitar").
#   github-actions -> "github" — present in ANY github.com URL, so the Release
#     Classifier (per SKILL.md the single most-missed signal in PR triage) was
#     silently satisfied by a link. A false PASS on the worst reviewer to lose.
# GraphQL `author.login` carries NO `[bot]` suffix (verify against your own
# repo before assuming otherwise) even though `resolvedBy.login` does — so the old sed was a
# no-op and the prefix was the whole check. The strip below is defensive only.
# --- Reviewer personas ---------------------------------------------------------
# What must be named in the reconciliation post is a PERSONA, not a login. One
# login can carry several: a shared CI login posts as both a SAST reporter and a
# release classifier, disambiguated by the `<!-- marker -->` its workflow writes.
# Keying coverage on the login alone collapses them, so naming one satisfies the
# other — the exact false PASS this gate exists to prevent, and the roster
# already carries the disambiguator the earlier version discarded.
#
# Resolution order per comment: roster entry whose login matches AND whose marker
# appears in the body; else whose `match` matches the login; else the bare login.
REQUIRED=$(echo "$RAW" | jq -r --argjson roster "$ROSTER_JSON" "$JQ_ROSTERED"'
    # EVERY roster predicate binds the entry with `. as $e` first. Inside
    # contains(), `.` is the string being tested — so a bare `.marker`/`.match`
    # indexes a string and jq aborts the whole program. This exact mistake was
    # made twice while writing this file; the binding is not stylistic.
    #
    # `.login` IS EITHER A STRING OR AN ARRAY OF THEM, so every read normalises
    # before `ascii_downcase`. One reviewer legitimately owns several logins —
    # Copilot posts inline comments as `Copilot` and review summaries as
    # `copilot-pull-request-reviewer[bot]` — and the roster was widened to
    # carry both. `ascii_downcase` on an array raises `explode input must be a
    # string`, which aborts the WHOLE jq program, so the failure was not a bad
    # match on one entry: the script caught it as JQERR and exited 2 (UNKNOWN)
    # for EVERY pull request in the repo, on every surface, from the moment that
    # roster change merged. Exit 2 is not exit 1, so nothing read it as a
    # refusal — the gate simply stopped answering.
    # A roster-registered login is a reviewer whatever its GraphQL type. A CI
    # reviewer implemented as a machine USER account is `__typename == "User"`,
    # so the type fence alone treated it as a person: its threads fell out of
    # scope, it owed no coverage row, and a PR reviewed only by it reported
    # "no reviewer posted".
    # rostered() comes from $JQ_ROSTERED, defined above Assertion 1.
    def persona($login; $body):
        (($login // "") | ascii_downcase) as $l
      | ($roster | map(. as $e | select(
            loginmatches($e; $l)
            and (markerstr($e) != "") and ($body | contains(markerstr($e)))))) as $bymarker
      | ($roster | map(. as $e | select(
            loginmatches($e; $l)
            and (markerstr($e) == "")))) as $bylogin
      | ($roster | map(. as $e | select(
            (matchstr($e) != "") and ($l | contains(matchstr($e) | ascii_downcase))))) as $bymatch
      # Emit ALL matched personas, not just the first. One comment body can
      # carry two markers (a CI job that reports twice), and `first` silently
      # dropped the second persona so the post never had to name it — a gap in
      # the very multi-persona feature this resolver exists to provide.
      | (($bymarker + $bylogin + $bymatch) | map(.name // empty)) as $names
      | if ($names | length) > 0 then $names[] else $login end;
    [ (.data.repository.pullRequest.comments.nodes[]?  | select(.author.__typename=="Bot" or rostered(.author.login))
        | persona(.author.login; (.body // ""))),
      (.data.repository.pullRequest.reviews.nodes[]?   | select(.author.__typename=="Bot" or rostered(.author.login))
        | persona(.author.login; (.body // ""))),
      (.data.repository.pullRequest.reviewThreads.nodes[]?.comments.nodes[]?
        | select(.author.__typename=="Bot" or rostered(.author.login))
        | persona(.author.login; (.body // "")))
    ] | map(select(. != null and . != "")) | unique | .[]' 2>&1) || { echo "STOP: reviewer enumeration failed: ${REQUIRED}" >&2; REQUIRED="JQERR"; }
if [[ "$REQUIRED" = "JQERR" ]] || printf '%s' "$REQUIRED" | grep '^jq: error' >/dev/null; then
    echo "STOP: could not enumerate reviewers for #${PR}: ${REQUIRED}" >&2
    exit 2
fi

# Every bot that spoke, from ALL THREE surfaces. `reviews` is load-bearing:
# copilot-pull-request-reviewer appears there and nowhere else (verify on your own repo), so a review-summary-only bot was previously invisible to this check —
# the exact "summary comment nobody answered" case Assertion 3 exists for.
# Thread authors come from every comment in the thread, not just nodes[0]: a bot
# that replies into a human-opened thread is a reviewer that spoke.
# The reconciliation post must be human-authored, for the same reason a
# disposition must be: Assertion 1 fences `__typename != "Bot"` so an agent
# cannot mint its own decision, and a bot-authored reconciliation post would
# reopen that hole one level up. Codesmith is installed on this repo and posts.
# A rostered machine USER account is excluded too, exactly as in Assertion 1.
RECON_COUNT=$(echo "$RAW" | jq --argjson roster "$ROSTER_JSON" --argjson writers "$writers" "$JQ_ROSTERED$JQ_DECIDER"'[.data.repository.pullRequest.comments.nodes[]?
    | select(.author.__typename != "Bot")
    | select(rostered(.author.login) | not)
    | select(decision_author)
    | select(.body | test("<!--\\s*cv-review-reconciliation\\s*-->"))] | length' 2>/dev/null || echo "JQERR")
if [[ "$RECON_COUNT" = "JQERR" ]]; then
    echo "STOP: could not read reconciliation posts for #${PR}." >&2
    exit 2
fi

if [[ -z "$REQUIRED" ]] && [[ "$RECON_COUNT" -eq 0 ]]; then
    # Nobody reviewed anything. Requiring a post that reconciles nothing is
    # ceremony, and Step 9.1 runs this gate on EVERY PR including ones no bot
    # ever touches. Assertion 1 still governs any human thread on such a PR.
    echo "INFO: no bot or rostered reviewer posted; no bot reconciliation post required."
elif [[ "$RECON_COUNT" -eq 0 ]]; then
    echo "BLOCKING: no /enhanced-pr-review reconciliation post on this PR."
    echo "          Post it per /enhanced-pr-review Phase 3.5 before the merge gate."
    fail=1
elif [[ "$RECON_COUNT" -gt 1 ]]; then
    echo "BLOCKING: ${RECON_COUNT} reconciliation posts found — expected exactly 1."
    echo "          Phase 3.5 edits its post in place (gh api PATCH); it never re-posts."
    fail=1
else
    if ! RECON_BODY=$(echo "$RAW" | jq -r --argjson roster "$ROSTER_JSON" --argjson writers "$writers" "$JQ_ROSTERED$JQ_DECIDER"'.data.repository.pullRequest.comments.nodes[]?
        | select(.author.__typename != "Bot")
        | select(rostered(.author.login) | not)
        | select(decision_author)
        | select(.body | test("<!--\\s*cv-review-reconciliation\\s*-->")) | .body' 2>&1); then
        echo "STOP: could not read the reconciliation post for #${PR}: ${RECON_BODY}" >&2
        exit 2
    fi
    while IFS= read -r want; do
        [[ -z "$want" ]] && continue
        # -F: fixed string, never a pattern. --: a value starting with a hyphen
        # can never be read as a grep option. Both verified by review.
        if ! printf '%s' "$RECON_BODY" | grep -iF -- "$want" >/dev/null; then
            echo "BLOCKING: reconciliation post does not account for reviewer '${want}'." >&2
            echo "          Every reviewer that posted — including summary-only ones, and" >&2
            echo "          each persona of a shared CI login — needs a row naming it." >&2
            fail=1
        fi
    done <<< "$REQUIRED"
fi

# --- Verdict -----------------------------------------------------------------
if [[ "$fail" -eq 0 ]]; then
    echo "✅ Inline thread and bot reconciliation checks passed for PR #${PR}."
    exit 0
fi
echo ""
echo "❌ Review-disposition gate FAILED for PR #${PR}. Do not merge."
exit 1
