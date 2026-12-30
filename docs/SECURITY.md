# MediShield 2.0 — Security Notes

## Security direction

MediShield is being developed as an educational Zero-Trust healthcare data protection and governance prototype. The product is not DPDP-certified and is not approved for real patient information. Use synthetic records and documents only.

The target architecture and delivery phases are documented in [MEDISHIELD_2_0_BLUEPRINT.md](MEDISHIELD_2_0_BLUEPRINT.md).

## Current prototype controls

- Registration stores salted PBKDF2-SHA-256 password hashes using Web Crypto.
- Login issues HMAC-SHA-256 JWTs with a one-hour expiry.
- Authenticated Worker routes check user identity and role.
- Healthcare workflow tables are scoped to a workspace in the current D1 schema.
- Patient-to-staff assignments support doctor/nurse scoping.
- Access-request and privacy-request queues have role-aware visibility and decisions.
- Staff document listings and downloads check active, unexpired patient consent; approved grants must match the consent purpose. Patient access to their own linked documents is separate from staff consent.
- AWS and Azure credentials are read from Cloudflare Worker secrets, not frontend code.
- S3 uploads request server-side encryption (SSE-S3); Azure Blob Storage applies platform-managed encryption at rest.
- Document download prefers AWS and falls back to Azure when the first provider is unavailable.
- Delete attempts both providers and records partial outcomes.

These controls are prototype features and have not been independently security-tested.

## Important gaps before a realistic v1 demo

- Browser bearer tokens are stored in sessionStorage. Replace with hardened HttpOnly, Secure, SameSite session cookies and CSRF protection before production-style use.
- The demo role switcher is a convenience for demonstration only; it is not real identity federation or secure impersonation.
- Approved access requests create exact-document, eight-hour grants; staff download enforcement also checks patient assignment and active consent.
- Consent is enforced in the current document-list and download handlers, but policy semantics still need comprehensive automated tests and independent review.
- Privacy-request completion is not yet an automated export, correction or deletion of underlying records and cloud objects.
- Document encryption, key rotation and key-management integration need a defined design and tests.
- Add rate limiting, MFA, email verification, password reset, session revocation and abuse controls.
- Upload type/size checks are basic; add file-signature inspection, malware scanning, quarantine, quotas and abuse controls.
- Add read-back checksum verification, idempotent retry jobs and recovery tests for AWS/Azure partial failures.
- Add tamper-evident audit verification, security alert rules and break-glass review.
- Add automated authorization tests for all roles, workspaces, patient assignments, consent purpose matching, consent expiry/revocation, grant expiry and negative-access cases.
- Perform dependency review, threat modelling, penetration testing and legal/privacy review before any real deployment.

## Cloud configuration

Cloudflare Worker secrets may include:
- `JWT_SECRET`
- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `AWS_REGION`
- `AWS_S3_BUCKET`
- `AZURE_STORAGE_ACCOUNT`
- `AZURE_STORAGE_KEY`
- `AZURE_STORAGE_CONTAINER`

Use dedicated least-privilege identities scoped to the target bucket/container. Never commit credentials, put them in frontend variables, or share them in chat. Check cloud-provider billing and free-tier limits before creating or enabling resources.

## Security testing principles

- Use a disposable D1 database and synthetic test identities.
- Test both allowed and denied operations for every role.
- Test cross-workspace, unassigned-patient, expired-consent, revoked-grant and expired-session cases.
- Test object integrity and provider recovery using controlled failures.
- Confirm that every privileged action and denied sensitive request creates an appropriate audit/security event.
- Do not use real patient records, medical documents or personal health information in the student demo.
