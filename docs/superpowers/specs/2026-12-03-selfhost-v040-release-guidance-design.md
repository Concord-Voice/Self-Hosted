# Self-Hosted v0.4.0 release guidance design

The immutable v0.4.0 archive at source `1cc26055545ff8d9d50b6e245a01c03069db10cc` is published and passed the protected KVM fresh-host workflow. The [maintainer acceptance receipt](https://github.com/Concord-Voice/Self-Hosted/issues/74#issuecomment-7362976816) records local TURN and temporary HTTPS results separately from public-network and upgrade checks. The README and tagged quickstart still use v0.3.0 release metadata and the earlier v0.4.0 draft hold.

Make the README point to the current quickstart, and make the quickstart use the immutable release assets, pinned provenance verification and fresh Ubuntu procedure. Record the published decision alongside the historical draft hold in the release runbook. Keep historical evidence identifiable by its separate source and archive digest. Available acceptance covers fresh installation and local lifecycle. Public network and client checks, migration-bearing upgrades and paired recovery remain open for operators to verify.

The change updates current source documentation. The signed tag, published release assets, acceptance policy and production systems are outside the change.
