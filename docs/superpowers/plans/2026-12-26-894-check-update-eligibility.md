# Check release update prerequisites before reserving a backup

1. Share the local checkout and release signer checks between the CLI and the agent.
2. Propagate typed refusals through the control plane to the console.
3. Test both refusal paths, a backup immediately after refusal, authorization and admission races, and signed and untrusted tags.
4. Verify that existing control clients retain their response shape and the console displays the action the operator can take.
5. Document the distinct package and checkout update paths and the source of release trust.
