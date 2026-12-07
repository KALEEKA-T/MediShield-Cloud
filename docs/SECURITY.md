# Security Notes

## Cloudflare implementation in this branch

- Registration validates input and stores salted PBKDF2-SHA-256 password hashes using Web Crypto.
- Login verifies the hash and issues an HMAC-SHA-256 JWT with a one-hour expiry.
- D1 enforces unique email addresses.
- `/api/me` validates JWT signature, issuer and expiry.
- The JWT signing secret must be set as a Worker secret named `JWT_SECRET`.

## Limitations and hardening required

- The frontend stores bearer tokens in sessionStorage. Prefer HttpOnly, Secure, SameSite cookies with CSRF protection for hardened browser sessions.
- Add rate limiting and abuse protection to registration and login.
- Add email verification, password reset, MFA and account recovery.
- Add automated tests for authentication, invalid tokens, duplicate emails and authorization failures.
- Do not add document routes until ownership checks, upload validation, malware scanning and audit logging exist.
- No formal threat model, independent penetration test or compliance assessment has been completed.
- Workers Free has a 10 ms CPU limit per invocation; measure password-hashing latency in the deployed runtime.

## Legacy backend

The `backend/` directory contains the previous Express/MongoDB implementation for reference. It uses a hard-coded JWT secret and must not be deployed. The Cloudflare Worker in `worker/index.js` is the intended API entry point.

## Privacy and healthcare scope

Educational prototype only, not a certified healthcare product. No DPDP compliance or production-readiness claim is made. Use synthetic accounts and data only; never upload real patient or health information.
