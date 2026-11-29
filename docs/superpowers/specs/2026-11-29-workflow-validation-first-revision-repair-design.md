# Workflow validation first revision

Port Mobile #118 direct same-repository opened, reopened, and synchronize admission. Keep the explicit dispatch label, use eligible-job concurrency, and retain separate fork notice handling. Keep permissions, protected base checkout, and the current-head report check.

For a nonempty report, create one marked comment or update the most recent marked comment from the GitHub Actions app. Include the analyzed revision and keep individual reports in their Actions job summaries. Existing unmarked comments stay in the conversation.

## Acceptance

Extend the existing validator regression harness, verify it fails on the old workflow, then port the trigger, eligibility and concurrency. Run the harness and actionlint. Use the next eligible PR event after merge for live confirmation of the base-owned workflow.
