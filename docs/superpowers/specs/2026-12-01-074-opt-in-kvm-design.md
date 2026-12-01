# Opt-in KVM for protected Self-Hosted archive acceptance

Self-Hosted #74 needs a protected fresh Ubuntu lifecycle run against the exact attested archive. The existing amd64 TCG run can exhaust its installation budget during the cold media build. A paused QEMU capability probe initialized KVM under the existing seccomp configuration on a hosted runner. [Probe run](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46649938483)

Add an explicit protected dispatch choice of `tcg` or `kvm`. TCG remains the default and uses the existing accelerator, CPU model and group policy. The protected launcher validates the choice independently and rejects missing or invalid KVM prerequisites.

For KVM, verify the existing character device and the named group that owns it. Use the existing randomized guest UID and `nogroup` primary GID. Grant exactly the pre-existing KVM supplementary group to the QEMU process tree with `setpriv`, drop capability sets, and set `no_new_privs`. Select KVM as the sole accelerator. The guest remains under the existing QEMU sandbox, UID-scoped firewall, private VM assets, SSH pin, fixed network and lifecycle budgets. Preserve the archive admission checks and receipt schema. Record the selected accelerator in fixed output. [QEMU 8.2 invocation](https://github.com/qemu/qemu/blob/v8.2.10/docs/system/invocation.rst) · [util-linux 2.39 setpriv](https://github.com/util-linux/util-linux/blob/v2.39/sys-utils/setpriv.1.adoc)

Protect the handoff from launching the privileged starter to recording its process identity. Before removing the firewall or guest identity, stop and reap the starter, then prove that the guest UID owns no processes. Retain the firewall, identity and private scratch if teardown cannot be proved. The official evidence requires the successful protected workflow conclusion and the same exact candidate in a validated receipt.

The publication decision also depends on the public acceptance checklist. [Self-Hosted #74](https://github.com/Concord-Voice/Self-Hosted/issues/74) · [Public acceptance checklist](../../runbooks/selfhost-public-acceptance.md)
