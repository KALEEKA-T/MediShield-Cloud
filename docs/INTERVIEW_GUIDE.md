# MediShield Cloud — Interview Walkthrough

Use this as a concise technical walkthrough. Be precise about what is implemented versus planned.

## 60-second project explanation

"MediShield Cloud is a full-stack project exploring secure healthcare-document workflows across AWS S3 and Azure Blob Storage. The frontend is built with React and Vite; the API uses Node.js and Express; MongoDB stores user and file metadata. Users authenticate with JWTs, and the API scopes file operations to the authenticated owner. Upload and delete workflows attempt operations across configured cloud providers, record provider outcomes, and create audit events. I also added GitHub Actions checks for backend syntax and the frontend production build."

## Architecture explanation

1. React sends API requests to the Express backend.
2. The user authenticates and receives a signed JWT.
3. Authentication middleware validates the token on protected routes.
4. MongoDB stores user, file metadata, and audit-event records.
5. The storage service interacts with AWS S3 and Azure Blob Storage.
6. The API records provider outcomes so a partial operation is not presented as a fully replicated success.

## Engineering decisions worth discussing

- **Why two cloud providers?** To explore provider abstraction, multi-cloud operations, and partial-failure handling.
- **Why store metadata separately?** The database provides searchable ownership and file status without treating object storage as the application database.
- **Why SHA-256?** It provides a digest that can be compared against bytes retrieved from each provider. The current implementation stores a server-computed digest; independent read-back verification remains future work.
- **How is access controlled?** JWT authentication identifies the caller, and file queries are scoped to that user's ID. This is owner-scoped authorization, not yet a complete workspace RBAC model.
- **What happens if one provider fails?** The service returns provider-specific outcomes and marks the file as partial rather than claiming successful dual-provider storage.

## Honest limitations to disclose

- No MFA, SSO, refresh-token rotation, or JWT revocation.
- No independent cloud-object read-back verification.
- No malware scanning.
- Application audit events are not tamper-proof.
- No formal DPDP compliance assessment or independent penetration test.
- Encryption and private storage policies must be verified in the cloud account configuration; this repository does not enforce every provider-side setting.

## Next improvements

RBAC with role/permission tests, integration tests for provider failure cases, independent digest verification, malware scanning, stronger authentication lifecycle controls, and deployment security hardening.
