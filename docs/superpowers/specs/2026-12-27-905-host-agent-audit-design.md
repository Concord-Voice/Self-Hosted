# Durable Host Agent audit on Ubuntu

The agent must verify each ancestor of its audit stream. Ubuntu can give the syslog group write access to /var/log, so making the leaf private does not make the full path trustworthy. Use a fixed, private state directory below /var/lib for new installations. Retain a trustworthy legacy stream and its adjacent backup admission state across upgrades. Never import records from an untrusted directory. Leave operating system permissions and peer authorization unchanged.

## Acceptance criteria

- Verify fresh startup on Ubuntu, a secure legacy upgrade, persisted admission across restart, rotation before 20 MiB, and a fully authorized backup on an isolated host.
- Refuse writes when audit storage, authorizer trust or required alerts are unavailable. Keep authorized health reads available.
- Cover both checkout and packaged-service behavior without changing database schemas.
