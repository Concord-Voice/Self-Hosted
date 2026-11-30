# Message capacity refusal

Return additive correlation for a capacity refusal. Include the unchanged nonce only when it occupies 1–128 bytes, paired with the resolved canonical channel or conversation ID. Keep the existing error code and message and send only to the originating socket. Preserve quota and send admission, authorization, and acknowledgement behavior.

## Acceptance

Add a regression for the changed message contract, observe it fail, then implement the narrow handler change. Verify the existing related tests, a correlated refusal alongside a successful send where applicable, and the legacy response. Record the exact-head tests and review in the PR.
