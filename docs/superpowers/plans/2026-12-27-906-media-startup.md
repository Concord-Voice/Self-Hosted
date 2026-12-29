# Implementation plan for #906

1. Test authors simulate a stalled Compose media start and verify the operator receives an actionable message without private diagnostic output.
2. Bound the actual Docker command in the Self-Hosted storage wrapper, leaving other operations unchanged. Report the observed phase and effective port range when available.
3. Document time limits, diagnostics and safe operator steps in the quickstart.
4. Run the focused shell fixtures, port posture and deployment checks. Exercise the four combinations on isolated Linux guests.
