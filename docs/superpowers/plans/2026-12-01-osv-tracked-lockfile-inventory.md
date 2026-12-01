# Keep tracked npm lockfiles in recursive OSV scans

> Follow the defect repair and verification workflow. Use an isolated worktree.

**Spec** [Design](../specs/2026-12-01-osv-tracked-lockfile-inventory-design.md)

- [ ] Use the existing locked OSV image to record the recursive npm inventory on the current commit without advisory lookups. Verify that the guard fails on the omitted paths and succeeds for an included clean lockfile.
- [ ] Add the smallest root-anchored exceptions in `.gitignore`. Add a reusable inventory assertion using OSV's emitted JSON paths. Wire it to the scheduled and protected candidate scan paths with the existing read-only permissions and scanner pin.
- [ ] Rerun the exact inventory and the workflow contracts. Independently review event eligibility, failure propagation, emitted paths and the protected revision's trust boundary.
- [ ] Verify the exact-head CI and review receipts. Verify the production scan lanes separately after approval and merge.
