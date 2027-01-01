# D1 migrations

Run the initial schema after creating the D1 database:

```bash
npx wrangler d1 create medishield-db
# Copy the returned database_id into wrangler.toml
npx wrangler d1 migrations apply medishield-db --remote
```

The old MongoDB collection is not automatically imported. The former Express app stored bcryptjs password hashes; the Workers implementation uses PBKDF2 via Web Crypto. Existing users must re-register or complete a separately designed password-reset migration. Do not copy plaintext passwords or weaken the new password hashing to preserve legacy hashes.

The authentication throttling table (`0009_auth_login_attempts.sql`) tracks failed sign-in attempts by normalized email. Five failures within a 15-minute window trigger a 15-minute temporary lockout; a successful sign-in clears the counter. This is an application-level control, not a substitute for edge-level rate limiting or MFA.

- `0010_privacy_request_actions.sql` adds workspace-scoped, append-only case-action records for privacy-request triage; actions are separate from request status and do not themselves fulfil access, correction, deletion or portability.

- `0011_departments_and_staff.sql` adds workspace-scoped departments and an optional department assignment on staff/user accounts. Department membership is administrative metadata; patient assignments and existing document authorization remain independently enforced.
