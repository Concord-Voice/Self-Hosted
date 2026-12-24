# Web client route scope (Issue #793, PR 1 of 5)

The server is getting a browser client. A page may read an answer only when CORS reflects its origin, and today one origin list opens every control-plane route except the admin console to every origin on it. This change gives the web client its own, shorter list before any web client exists.

## What it does

- `Config.WebClientOrigins` names the page origins of the web client. No setting fills it in this PR, so no deployment changes behaviour. PR 2 adds the setting.
- `webRouteGroups` in `internal/api/web_origin_scope.go` lists the route groups that the web client may call: the client API, the control WebSocket and `/health`. A route outside the list is refused, and so is a path that matches no route. One exception: when a path differs from a route only by a trailing slash, gin redirects it before this check. The redirect carries no data, and the request that follows it is judged.
- A refusal is `403 {"error":"web_route_not_allowed"}` with `Cache-Control: private, no-store`. It carries no CORS header, so the page cannot read it. It emits one origin-rejected security event and one log line with the route template.
- Native clients, services and requests with no `Origin` are not affected.
- Media signalling is Socket.IO on the media plane, which already checks origins against its own copy of the list. Nothing changes there.

## Decisions

**Judge gin's matched template, not the request path.** gin accepts an empty `:id`, so `/api/v1/dm/conversations//voice/authorize` runs the media plane's handler. A path matcher that expects an id would read it as an ordinary conversation path and let it through. `FullPath()` names the route gin chose, so the two cannot disagree.

**CORS keeps answering preflights.** Apart from a few internal aliases that only return 404, no route is registered for `OPTIONS`, so a preflight has no template to judge. CORS answers it as it does today, and the request that follows is refused before its handler runs. A refusal at the preflight would need path matching, with the problem above.

**Unlisted means refused.** A new route group is closed to the web client until someone lists it.

**A route inside an allowed group that no page calls gets its own `false` entry.** There are four: the payment webhook, the direct-message voice authorization that the media plane calls, the Apple client-secret route that the desktop app's main process calls, and the feedback screenshots that GitHub's image proxy loads. Channel voice join is not one of them: clients and the media plane both call it, and the media plane proves itself with a signed request.

**The test holds its own literal table.** It has one row for each group, allowed or refused. If it read the production table, a wrong entry would agree with itself.

**`/health` is allowed.** The client's recovery screen reads it, and it carries no user data.

## Limits

- The list sees only requests that carry the web client's `Origin`. A same-origin `GET`, a cross-origin `no-cors` `GET` or `HEAD`, and a request with `Origin: null` do not, so they reach the route. CORS keeps the last two unreadable. Serve the web client from a different host than the API and the admin console, so that the first cannot happen.
- For the same reason, a `GET` on a refused route must have no side effect that a plain request can cause. The pilot download uses up its ticket, but the ticket travels only in `X-Pilot-Update-Ticket`. A `no-cors` request cannot send that header, and CORS does not allow it.
- A new route inside an allowed group is allowed without a new row. Review has to catch a route added there that no page should call.
- The test enables every group that registers only when configured. A new optional group behind a new setting must be enabled in the same fixture. Until then it is refused at run time, because it is unlisted.
- The security event is the same as the one for a refused admin console request, and equal events within one second are merged. The log line tells the two apart.
- A refused route that needs a credential still checks it. `/readyz`, `/voice-join-pause` and the public updater files need none, so for them this list only stops a web client page.

## What later PRs need to know

- **PR 2** must refuse to start when a web origin is empty, is missing from `ALLOWED_ORIGINS` as an exact entry, or equals the admin console's origin or the origin that serves the desktop client's remote page. Any of these would apply web rules to the wrong caller.
- **PR 2** must also refuse to start when a web origin does not use `https` (or `http` on a loopback host, for development), which also rejects the native clients' own origins such as `app://concord`, or is not spelled as a browser sends it: lower-case scheme and host, no path or trailing slash, no default port. The list compares `Origin` exactly, so `https://app.example.org/` would never match and the list would never apply. Adding that spelling to `ALLOWED_ORIGINS` too would satisfy the check above.
- **PR 2** should give this refusal its own event reason, because it is the PR that lets the refusal happen in a deployment.
- **PR 2** must also keep refusing web sign-in until PR 3 lands. Without PR 3, a web sign-in would receive a native session.
- **PR 4** needs a migration. The refresh table does not record whether a successor token was ever presented.
- **PR 5** needs a migration. Metric keys are fixed by database constraints as well as by the client contract.

## Tests

`TestNewRouter_WebOriginScopeCoversEveryRoute` sends a request to every registered route through the production router. `TestWebOriginScope` covers path spellings, lookalike origins, two `Origin` headers, preflights and the empty list.
