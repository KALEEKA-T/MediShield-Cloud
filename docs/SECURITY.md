# Security Notes

## Current implementation verified in source

- Registration hashes the submitted password with bcryptjs before saving the user.
- Login compares the submitted password with the stored bcrypt hash.
- Login issues a signed JWT.
- MongoDB is used to persist user records.

## Important security gaps

- The JWT signing secret is hard-coded in `backend/server.js`. Move it to an environment variable, require a strong value, and rotate any secret that may have been used outside local testing.
- The current API does not implement JWT authentication middleware or protected routes.
- The current user schema does not define a unique email constraint.
- Request validation, consistent HTTP status codes, and safe error handling need improvement.
- No rate limiting, security headers, or restrictive CORS policy are configured in the inspected server.
- No document upload, cloud storage, owner-scoped document authorization, audit logging, or integrity verification is implemented in the inspected backend source.
- No automated security or API test suite is configured.

## Before extending the project

1. Store secrets in environment variables or a secrets manager; never commit credentials.
2. Validate required environment variables at startup.
3. Add request schema validation and safe, consistent error responses.
4. Add JWT middleware with explicit algorithm, issuer, audience, and expiry validation.
5. Add authorization checks to every user- and document-specific route.
6. Add rate limiting, security headers, restrictive CORS, and log redaction.
7. Add automated authentication, authorization, and negative-path tests.
8. If cloud storage is added, use least-privilege provider identities, private buckets/containers, and explicitly configured encryption.
9. If document handling is added, implement file-type validation, size limits, malware scanning, and independent integrity verification.
10. Conduct threat modelling and an independent security review before any production use.

## Healthcare and privacy scope

This repository has not undergone a formal DPDP compliance assessment or independent penetration test. It is not a certified healthcare product. Use synthetic test accounts and data only; never upload real health information or production credentials.
