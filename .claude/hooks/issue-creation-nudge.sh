#!/bin/bash
# issue-creation-nudge.sh — UserPromptSubmit hook
# Detects intent to create a GitHub issue and suggests /issue-creation
# for consistent, dev-lifecycle-ready intake.
# NON-BLOCKING: always exits 0. Prints a hookSpecificOutput.additionalContext
# JSON object on stdout; Claude never sees stderr from a hook that exits 0.

INPUT=$(cat)

command -v jq >/dev/null 2>&1 || exit 0

PROMPT=$(echo "$INPUT" | jq -r '.prompt // .user_prompt // empty' 2>/dev/null || printf '')
[[ -z "$PROMPT" ]] && exit 0

# Lowercase for matching (case-insensitive)
PROMPT_LC=$(echo "$PROMPT" | tr '[:upper:]' '[:lower:]')

# Already invoking /issue-creation? Skip to avoid echo.
if [[ "$PROMPT_LC" =~ /issue-creation ]]; then
    exit 0
fi

# Intent patterns — order matters, first match wins
# Deliberately narrow: only trigger on clear "create a new issue" intent,
# not on mentions like "this issue exists" or "look at issue #123".
INTENT_DETECTED=0

if [[ "$PROMPT_LC" =~ (create|file|open|make|add|draft|start|write).{0,20}(new |a )?(github )?issue ]]; then
    INTENT_DETECTED=1
elif [[ "$PROMPT_LC" =~ (new|another)[[:space:]]+(github[[:space:]]+)?issue ]]; then
    INTENT_DETECTED=1
elif [[ "$PROMPT_LC" =~ issue[[:space:]]+for[[:space:]]+(this|that|the) ]]; then
    INTENT_DETECTED=1
elif [[ "$PROMPT_LC" =~ (track|capture)[[:space:]]+(this|that|it)[[:space:]]+(as|in)[[:space:]]+(an?[[:space:]]+)?issue ]]; then
    INTENT_DETECTED=1
fi

if [[ "$INTENT_DETECTED" -eq 1 ]]; then
    jq -nc '{hookSpecificOutput:{hookEventName:"UserPromptSubmit",additionalContext:"Use /issue-creation <topic> for new GitHub issues; it checks for duplicates, scope and labels before creating."}}'
fi

exit 0
