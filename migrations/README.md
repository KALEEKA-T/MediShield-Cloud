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

- `0012_document_integrity.sql` adds a SHA-256 checksum and independent AWS/Azure verification timestamps to document metadata. Uploads now read back provider objects and compare checksums; administrators can re-check both stored copies with `POST /api/files/:id/verify`. This is object-level verification, not encryption-at-source or a retry queue.

- The administrator-only `POST /api/files/:id/repair` route can rebuild a missing or mismatched provider copy from the other provider only when that source matches the stored SHA-256 checksum. The destination is read back and verified before the document is marked replicated. Repair is synchronous and manually initiated; no background retry queue or scheduled backoff is claimed.

- `0013_replication_jobs.sql` adds a workspace-scoped durable retry queue. Uploads enqueue each provider that failed checksum verification. A Cloudflare Cron Trigger runs every five minutes, retries due jobs with exponential backoff (5, 10, 20, 40, 60, 60 minutes), validates the source checksum, verifies the destination by read-back, and marks exhausted jobs dead. Administrators can inspect queue state at `GET /api/replication/jobs`. This is scheduled best-effort recovery; it is not a guarantee of provider availability.

- Administrator recovery operations are exposed in the Cloud Vault queue panel. `POST /api/replication/jobs/:id/retry` resets a pending/dead job for the next scheduled execution; it does not run the provider copy inline.

- `0014_patient_departments.sql` adds optional patient department membership and an index. A department assigned to a patient constrains staff visibility and document access to active assigned staff whose department matches. Existing patients with no department keep existing assignment-based behaviour.

- `0015_privacy_fulfilment_evidence.sql` stores workspace-scoped privacy fulfilment outcomes, evidence references and administrator verification attestations. Completion requires a matching verified outcome for the request type.

- `0016_mfa_totp.sql` adds encrypted TOTP MFA state and recovery-code storage schema. TOTP secrets are AES-GCM encrypted at rest using a key derived from the Worker JWT secret.

- `0017_account_recovery_email.sql` adds email verification state and hashed, expiring, one-time verification/password-reset tokens.

- `0018_document_versions.sql` records immutable per-document version metadata and SHA-256/provider verification status. New uploads create version 1; subsequent version uploads append a version record.
