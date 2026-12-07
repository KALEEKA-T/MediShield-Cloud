# Security notes

## Implemented baseline
- Password hashes use bcrypt.
- Protected API routes verify signed JWTs with an explicit HS256 algorithm.
- Uploads are limited by size and MIME allow-list.
- Object keys are generated server-side.
- File metadata queries are scoped to the authenticated owner.
- SHA-256 is calculated server-side and stored with metadata.
- Storage actions create application-level audit events.
- Provider failures are returned as partial outcomes.
- Secrets are environment-based and ignored by Git.

## Required before deployment
- HTTPS/TLS, a secrets manager, credential rotation, and least-privilege provider identities.
- Private S3 bucket and Azure container; no public object access.
- Restrictive CORS, rate limits, security headers, and log redaction.
- MongoDB authentication, network restrictions, backups, and retention policy.
- Malware scanning and content-disarm controls for uploaded documents.
- Independent security review, penetration testing, incident response, and access reviews.

## Known limitations
- No MFA, enterprise SSO, refresh-token rotation, or JWT revocation.
- Application audit records are not tamper-proof.
- No formal DPDP compliance assessment or certification.
- A successful upload plus stored digest metadata does not prove byte-for-byte replication; download each provider object and independently recompute its digest during acceptance testing.
- No independent penetration test has been performed.

Use synthetic documents and test accounts only. Never upload real health information or credentials.
