# Security Notes

## Current controls

- Registration stores salted PBKDF2-SHA-256 password hashes using Web Crypto.
- Login issues HMAC-SHA-256 JWTs with a one-hour expiry.
- D1 enforces unique emails and stores user-owned document metadata.
- All document and audit API routes require a valid bearer token and scope records by user ID.
- AWS and Azure credentials are read only from Cloudflare Worker secrets.
- S3 uploads request server-side encryption (SSE-S3); Azure Blob Storage applies its platform-managed encryption at rest.
- Download prefers AWS and falls back to Azure when the first provider is unavailable.
- Delete attempts both providers, records per-provider outcomes and keeps a partial record if deletion is incomplete.

## Required deployment secrets

`JWT_SECRET`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, `AWS_S3_BUCKET`, `AZURE_STORAGE_ACCOUNT`, `AZURE_STORAGE_KEY`, `AZURE_STORAGE_CONTAINER`.

Use dedicated least-privilege identities scoped to the target bucket/container. Never commit credentials, put them in frontend variables, or share them in chat.

## Important limitations

- Browser bearer tokens are stored in sessionStorage; prefer HttpOnly, Secure, SameSite cookies with CSRF protection for a hardened production session.
- Add rate limiting, MFA, email verification, password reset and account recovery.
- Upload type/size checks are basic; add malware scanning, content inspection, quotas and abuse controls.
- The API currently proxies file bytes through a Worker and should be load-tested under the selected Workers plan.
- Provider adapter behaviour and replication recovery must be integration-tested against real AWS and Azure resources before relying on it.
- The Patients, Access Requests, Consent and Privacy Requests screens are not yet backed by persistent workflows.
- No formal threat model, independent penetration test, legal review or compliance assessment has been completed.
- Educational prototype only. No DPDP compliance or production-readiness claim. Never upload real patient or health information.
