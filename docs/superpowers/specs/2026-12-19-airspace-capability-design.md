# Airspace capability flag — design

## Problem

The Desktop client shows an Airspace (public server directory) entry point on every server.
Self-Hosted v0.5.0 and earlier have no `GET /api/v1/directory/servers` route, so the page
can only fail there. Clients have no way to tell which servers serve the directory.

## Design

Add `features.airspaceSupported` to `GET /api/v1/server/capabilities`. It is always `true`
on this build and never omitted, like `serverTagsSupported` and `vanityInvitesSupported`.
A client reads a missing key as an older server and hides Airspace.

## Acceptance

- The capabilities response carries `airspaceSupported: true` as a JSON boolean on SaaS
  and self-hosted instances.
- `docs/api/openapi.yaml` lists the key as required and describes it.
- The changelog records the new key.
