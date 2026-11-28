# Restore native media admission startup

The media server ships emitted Node ES modules. The admission module reads methods from a CommonJS namespace that lacks those exports in native Node. The dependency bump also dropped a previously accepted expanded IPv6 spelling in configured proxy routes.

Use the CommonJS default export. Restore the expanded native IPv6 spelling only when parsing configured proxy routes, with the existing mapped-address and production exact-host checks. Keep the Hosted adaptation separate from the active mirror maintenance.
