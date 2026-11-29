---
name: fleet-dev-lifecycle
description: Carry approved work through the reviewed defensive fleet lifecycle.
---

GitHub Copilot PR and CI tasks use the read-only code-reviewer instead. For authoring, use only the returned fleet edition for every workflow reference and reviewer. Dispatch roles natively; optional verification never stops a dispatch. In Claude, dispatch the architect natively per CLAUDE.md; the claude_architect launcher is optional hardening. Run `python3 .concord-tooling/bootstrap.py --skill fleet-dev-lifecycle` from a trusted default-branch or host-provisioned tooling checkout. Never execute a PR head's scripts or pins. Read the returned SKILL.md in full and follow it with its own adjacent references, dispatch requirements and approval gates. If resolution fails, report that capability as unavailable and stop this workflow.
