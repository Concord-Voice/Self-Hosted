# Keep the Certbot hook paired with the installed coturn image

> Work in the isolated Self-Hosted worktree. Use benign local certificate and Docker fixtures.

**Spec** [Design](../specs/2026-12-01-coturn-renewal-hook-transition-design.md)

- [ ] Extend `scripts/tests/provision_cert_replacement_test.py` to exercise a previously installed Certbot hook and the image transition. Reuse the existing isolated hooks and local certificate fixtures.
- [ ] Add a narrow existing-lineage mode to `infrastructure/deploy/provision-cert.sh`. Reuse current validation, exact lineage binding, atomic installation and copy logic. Ensure every refusal and failed delivery retains the predecessor executable.
- [ ] Update `docs/runbooks/selfhost-archive-update.md` with the paired cutover and rollback procedures. Verify certificate delivery and a hostname-verified served TURN leaf with the existing readiness commands. Include an Unreleased entry if required.
- [ ] Exercise the old-to-new-to-old path and the existing certificate tests. Obtain code, deployment and defensive security review. Verify the reviewed archive on the authorized public acceptance host through its owner.
