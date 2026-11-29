# Workflow validation first revision

Port Mobile #118 direct same-repository opened, reopened, and synchronize admission. Keep the explicit dispatch label, use eligible-job concurrency, and retain separate fork notice handling. Keep permissions, protected base checkout, and the current-head report check.

## Acceptance

Extend the existing validator regression harness, verify it fails on the old workflow, then port the trigger, eligibility and concurrency. Run the harness and actionlint. Use the next eligible PR event after merge for live confirmation of the base-owned workflow.
