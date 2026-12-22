# Independent email and phone verification

An account can enroll either delivery method once the existing Standard factor requirement is met. An explicit Hardened Mode pairs them for sign-in and recovery. The legacy recovery setting alone never opts anyone into paired sign-in.

The user can choose an authenticator or security key instead. If they choose Email + phone, the server accepts email first and requires the phone code on the same challenge. The first step never issues a session. Only a completed sign-in changes the preferred method. The server offers that preference only while eligible.

Keep Self-Hosted phone delivery optional. Store the opt-in, policy revision and last completed method separately. Bind intermediate proof to the signed challenge and current phone revision. Recheck policy before completion under the user lock. Provider outages must preserve inline alternatives and must never turn an MFA challenge into password-only access.
