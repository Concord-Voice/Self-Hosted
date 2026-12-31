# Start a restored Host Agent installation as its deployment user

1. Add explicit, repeatable local provisioning for a root-owned deployment and validate it before restore.
2. Preserve the normal non-root checkout path. Use the configured account for startup and health and keep the executable tree trusted.
3. Test fresh setup, existing installations, ownership errors and the shared deploy lock with disposable fixtures.
4. Verify Host Agent trust after startup and run the affected installer and service checks in isolation.
5. Document the upgrade procedure, preflight and remaining recovery requirements.
