# Bound Self-Hosted media startup

The installer and effective Compose model publish UDP 40000–41999. On the observed Ubuntu arm64 VM, the Docker container remained in Created while Compose was starting the service. A readiness timeout alone does not bound the Docker operation. Apply a wall-clock limit only to the guarded Self-Hosted media start. Inspect a bounded set of metadata after a failure. Do not change daemon policy, port ranges or worker capacity.

## Acceptance criteria

- Return a nonzero result within a documented budget on a stalled start. Distinguish Docker creation or publication from application readiness where state is available. Do not claim a root cause from state alone.
- Preserve normal Compose arguments, storage isolation and port posture. Verify a normal start and a real call in a disposable environment.
- Compare default and reduced publications with both forwarding modes on a fresh start and after restore. Record resource use and test limits.
