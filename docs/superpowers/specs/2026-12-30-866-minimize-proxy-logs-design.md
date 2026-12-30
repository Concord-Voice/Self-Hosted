# Minimize proxy access and error logs

[Self-Hosted #866](https://github.com/Concord-Voice/Self-Hosted/issues/866) · Child 02 of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · [Implementation plan](../plans/2026-12-30-866-minimize-proxy-logs.md)

## Problem, as measured

A loopback nginx ran the shipped templates behind a base config that logs like a distribution default.

| Sink | What it held before the change |
| --- | --- |
| `access.log`, public | Method, path with record IDs, exact bytes and durations |
| `access.log`, admin | The same, plus address, remote user, referrer and user agent |
| Host-wide `error.log` | With the admin virtual host on: client addresses and request lines. That host loads first, so it is the TLS default and handles failed handshakes and unknown hosts. It had no `error_log` of its own. |

## Design

All virtual hosts write one line shape: `<minute> route=<class> status=<code> latency=<bucket>`.

- Three maps in `concordvoice.conf` derive the class, the minute and the bucket. The bucket names match [#865](2026-12-26-865-minimize-control-plane-logs-design.md#output-contract). The class list is closed, and any other path is `unmatched`.
- The exact status stays, as the [policy](../../policies/data-retention.md#audit-and-logs) allows. 429, 444, 499, 502 and 504 mean different things at the edge, and no other log separates them.
- The admin virtual host uses the same variables under its own format name, because it is parsed first. It needs no narrower field set: `admin_api` with a status is the privilege outcome. The class comes from the path alone, so `admin_api` or `admin_ui` with 301 or 444 is a redirect or a refused host name, not an administrator action.
- Every virtual host discards its error log. nginx cannot remove the address or request line from an error entry.
- `timed_ws`, `$log_uri` and the WebSocket logging overrides are removed. They redacted text that is no longer written.
- Files, forwarded headers, rate limits, redirects and access decisions do not change.

`scripts/check-feature-wiring.sh` refuses any other format, file, error destination or map value in the two templates. `test-nginx-log-privacy.sh` checks what nginx writes.

## Limits

- Other sites on the same nginx, including the distribution default, keep their own format. The [quickstart](../../runbooks/selfhost-quickstart.md#check-the-proxy-logs) gives the check and the remedy.
- The change does not rewrite old lines. File age belongs to [#869](https://github.com/Concord-Voice/Self-Hosted/issues/869).
- No nginx, request or security-event log attributes traffic to an address after this change. The database still holds the sign-in address of each session. Security events hold reasons and counts only, and requests that nginx refuses do not reach them. The rate limiters still act on addresses. For traffic without a session, attribution during an incident needs the network provider or a firewall in front of nginx.
- No longer-retention exception is requested.

## Acceptance criteria

| Evidence | Passing result |
| --- | --- |
| Log test with the admin host on and off | Every line has the four fields. No synthetic address, name, ID, token, header or content value is in any file. |
| Success, denial, redirect, failed upgrade, scanner, unknown host, malformed request and failed handshake | Same response as before, counted under the expected class |
| Reload | Lines already written keep their original minute |
| Forwarding | The control plane still receives the full request and the client address |
| Quality gate | No new blocker or critical issue and no new hotspot. Coverage does not apply: no measured source file changes. |
