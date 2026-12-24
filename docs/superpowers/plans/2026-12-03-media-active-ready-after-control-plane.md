# Media readiness after control-plane replacement

1. Add a shell fixture around the real rebuild and bounded wait. Model a first strict probe that refuses and a later one that succeeds. Confirm the current rebuild stops at the cutover.
2. Apply the existing wait to the preflight-selected active colour only when the rebuild includes both components. Confirm retries require strict admission and leave room and worker counts unrestricted.
3. Verify that persistent refusal stops before cutover and that the happy paths for first promotion and single-component rebuilds still pass. Run Bash syntax checks and the deployment fixtures.
4. Verify that Hosted can import the shared changes without losing its local deployment behavior. Hosted Main CD acceptance remains a separate check on an authorized rollout.
