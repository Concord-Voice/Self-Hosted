# Wait for serving media after control-plane replacement

A rebuild that replaces control-plane and then cuts over media can reach the first media preflight before the still-serving slot has recovered its Protocol 4 transport and admission. Hosted's December 3 Main CD saw this order. The same blue container later reported ready. The observation leaves the recovery interval undetermined.

For a combined rebuild with an already-active colour, wait for that colour after the control-plane readiness check and before media cutover. Use the existing bounded wait with admission required and no empty-room or one-worker expectation. The existing media preflights still validate the slot, and a failed wait aborts before promotion. First activation and media-only or control-plane-only rebuilds retain their normal order.

Self-Hosted owns the shared deployment script and regression. Hosted's importer covers both files. Test the mirrored patch against each current implementation before submitting, and keep Hosted's deployment options and additional guards in the imported result.
