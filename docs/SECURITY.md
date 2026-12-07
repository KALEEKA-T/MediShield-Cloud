# Security Notes

## Implemented in this repository
- Passwords are hashed with bcrypt before storage.
- Protected API routes validate signed JWTs with an explicit HS256 algorithm.
- Authentication input receives basic validation and rate limiting.
- Uploads are restricted by file size and MIME allow-list.
- Object keys are generated server-side.
- File metadata queries are scoped to the authenticated owner.
- SHA-256 is calculated server-side and stored with metadata.
- Storage operations create application-level audit events.
- Provider outcomes are surfaced, including partial failures.
- Secrets are read from environment variables and ignored by Git.

## Important distinction
Owner-scoped authorization is implemented; a full workspace role-based access-control (RBAC) model is not currently implemented in this repository. The stored SHA-256 metadata is not independent proof of replication integrity. The application also does not enforce all cloud-side encryption, private-access, or least-privilege policies; configure and verify these directly in AWS and Azure.

## Required before production use
- HTTPS/TLS, a secrets manager, credential rotation, and least-privilege provider identities.
- Private S3 bucket and Azure container with public access disabled.
- Explicit encryption-at-rest configuration and verification.
- Restrictive CORS, security headers, rate limits, and log redaction.
- MongoDB authentication, network restrictions, backups, and retention policy.
- Malware scanning and content-disarm controls for uploaded documents.
- MFA, token revocation/rotation, and account recovery controls.
- Tamper-resistant audit storage, monitoring, and alerting.
- Independent security review, penetration testing, incident response, and access reviews.

## Known limitations
- No MFA, enterprise SSO, refresh-token rotation, or JWT revocation.
- Application audit records are not tamper-proof.
- No formal DPDP compliance assessment or certification.
- No independent provider read-back verification of stored bytes.
- No malware scanning.
- No independent penetration test has been performed.

Use synthetic documents and test accounts only. Never upload real health information or credentials.
