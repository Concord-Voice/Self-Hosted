# Account Recovery and Compromised-Device Guide

Use the browser Account Recovery Portal at `/recovery` if you suspect your email or password was changed without your permission, or if your primary device may be compromised by malware.

If you are a server operator enabling the portal, see [Self-host release guidance](selfhost-quickstart.md) and [Self-hosted registration, email/age policies, and local recovery](self-hosted-registration-and-recovery.md).

## Before you start: use a clean device and network

- **Switch to a separate, trusted device** (for example, a phone or tablet you have not used with the suspected computer). Do not try to recover your account from a machine you think might be infected.
- **Use cellular data or a separate trusted network** if you suspect your local network or router may be compromised.
- **Close other browser tabs and extensions** where possible. The portal keeps all recovery state in memory only—nothing is stored in `localStorage`, `sessionStorage`, IndexedDB, or URL query strings. Any query string on `/recovery` is rejected with `400 Bad Request`.

## Info-stealer and email compromise risks

Modern info-stealer malware often copies active browser sessions, saved passwords, and email access rather than just a single password. Before starting recovery, check your email account from your clean device:

- **Email access:** Sign out unfamiliar sessions and rotate your email password using a strong, unique password.
- **Deleted recovery emails:** Check your Trash/Deleted and Spam/Junk folders for missing Concord Voice verification or recovery notices.
- **Forwarding rules and filters:** Inspect mailbox rules, auto-forwarding addresses, and filter actions that could silently hide or redirect security alerts.
- **Linked devices and recovery methods:** Review your email provider's security settings for unfamiliar phone numbers, backup emails, passkeys, or authenticator apps.

## The 4-stage recovery portal workflow

The portal resumes automatically from your server-side recovery session cookie (`HttpOnly`, same-origin) if you need to reload or pause, without saving anything in browser storage.

1. **Containment**
   - Reviews the clean-device checklist and info-stealer warnings.
   - Authenticates using your **pre-change** primary email, password, and MFA factor (authenticator app code or backup code). No token appears in the email link or URL.
   - Places the account in `in_recovery` lockdown, revoking active sessions and blocking sign-in changes until recovery finishes.
   - If containment fails for any reason, the portal returns a single generic error message to prevent account enumeration.

2. **Verification Crucible**
   - Verifies your identity against pre-change channels (email/phone as required by the server), your pre-change password, and pre-change MFA factor(s).
   - If you switch devices mid-recovery, you will be asked to re-verify your Step 1 credentials before continuing.
   - If the account has only a primary email configured, the crucible falls back to primary email verification. Accounts with no pre-change email or phone cannot use the self-service portal (`409`).

3. **Remediation and `"This wasn't me"` IOCs**
   - **Primary and backup emails:** Review the original addresses and any changes made during the incident, and choose whether to restore or keep them.
   - **Phone number:** If a phone number existed before the change, choose whether to restore or keep it.
   - **New sign-in password:** Set a new, unique password that you have not used on any other site.
   - **MFA factors:** Review factors added after the incident.
   - **48-hour session review:** Inspect recent sessions (highlighted when unfamiliar credentials or anomalies were detected).
   - For suspicious email changes, phone numbers, MFA factors, or sessions, you can check **"This wasn't me"** to record an indicator of compromise (IOC) digest. The portal returns an opaque reference ID only; no raw secrets are stored.

4. **Final Affirmation and 72-hour post-recovery lock**
   - Review the summary of actions taken and confirm that you reviewed the flagged items and sessions.
   - Completing recovery places the account in a **72-hour `post_recovery` cooldown**, during which primary email, backup email, and password changes are locked.
   - All portal sessions are revoked immediately; sign in fresh from your desktop or mobile app.

## End-to-end encryption (E2EE) keys

Updating your password in the browser Account Recovery Portal updates your **sign-in password only**. Because the browser portal intentionally does not load client-side key-wrapping cryptography, **E2EE key re-wrap or reset occurs inside the Concord Voice desktop or mobile app on your next sign-in**.

If you no longer have your E2EE recovery key or a trusted device, the desktop or mobile app offers the E2EE reset option on your next sign-in; the browser portal does not reset E2EE keys.

## Current browser portal limitations

While `ACCOUNT_RECOVERY_WINDOW` defaults to `false`, the browser portal surfaces honest unavailable notices for backend paths that are not yet wired in the current server release:

- **Google / Apple SSO** pre-change verification on Step 1
- **Phone OTP** delivery during the Verification Crucible (`503`)
- **MFA factor removal** directly inside Step 4b (`503`)

## Incident response and account hardening references

- [CISA — Secure Our World](https://www.cisa.gov/secure-our-world)
- [NIST SP 800-61 Rev. 3 — Incident Response Recommendations](https://csrc.nist.gov/publications/detail/sp/800-61/rev-3/final)
- [EFF — Surveillance Self-Defense](https://ssd.eff.org/)
- [OWASP — Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
- [Google — Secure a hacked or compromised Google Account](https://support.google.com/accounts/answer/6294825)
- [Apple — If you think your Apple Account has been compromised](https://support.apple.com/en-us/102560)
- [Microsoft — How to recover a hacked or compromised Microsoft account](https://support.microsoft.com/en-us/account-billing/how-to-recover-a-hacked-or-compromised-microsoft-account-24ca907d-bcdf-a44b-4657-47f02cc693f9)
