# Implement minimal proxy logs for #866

[Issue](https://github.com/Concord-Voice/Self-Hosted/issues/866) · [Design](../specs/2026-12-30-866-minimize-proxy-logs-design.md)

- [x] Add `test-nginx-log-privacy.sh` and confirm that it fails on the current templates.
- [x] Replace the log formats in `concordvoice.conf` and `admin-console.conf.template`. Give the admin virtual host its own `error_log`.
- [x] Replace the logging guards in `scripts/check-feature-wiring.sh`, and run the pre-commit hook on the admin template too. Confirm that the guard refuses a raw variable, an unknown file, a default format and a missing directive.
- [x] Remove the unused logging stand-ins from the blue-green nginx test and record the new render hash.
- [x] Update the retention policy, quickstart, threat model and changelog.
- [ ] Security review, pull request checks and reviews.
- [ ] After release, the operator runs the quickstart check on the installed host.
