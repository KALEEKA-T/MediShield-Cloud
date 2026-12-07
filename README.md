# MediShield Cloud

A Cloudflare-native educational prototype for account registration and authentication, built with React, Cloudflare Workers and Cloudflare D1.

<p align="center">
  <img alt="React" src="https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=111">
  <img alt="Cloudflare Workers" src="https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white">
  <img alt="Cloudflare D1" src="https://img.shields.io/badge/Database-D1-orange">
  <img alt="Status" src="https://img.shields.io/badge/Status-Educational%20prototype-orange">
</p>

## Architecture

```mermaid
flowchart TD
  U[Browser] --> P[Cloudflare Worker Static Assets]
  P --> W[Cloudflare Worker API]
  W --> D[(Cloudflare D1)]
  W --> A[Web Crypto: PBKDF2 + HMAC JWT]
```

The Worker serves the built React application and the `/api/*` endpoints from one origin.

## Implemented in this branch

- Responsive React sign-in and registration interface.
- Worker endpoints: `GET /api/health`, `POST /api/register`, `POST /api/login`, and authenticated `GET /api/me`.
- D1 user table with unique email addresses.
- Salted PBKDF2-SHA-256 password derivation using Web Crypto.
- HMAC-SHA-256 signed JWTs with one-hour expiry.
- Basic request validation and JSON errors.
- GitHub Actions workflow to build and, when Cloudflare secrets are configured, deploy.

## Free-tier target and limits

Cloudflare Workers Free currently includes up to 100,000 requests per day and a 10 ms CPU-time limit per invocation. D1 Free includes 10 databases and 500 MB maximum size per database; daily read/write quotas also apply. These are service limits, not an uptime SLA. Review the official [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) and [D1 limits](https://developers.cloudflare.com/d1/platform/limits/).

The target recurring hosting cost is ₹0 using Cloudflare's free allowances. Custom domains, usage beyond free quotas, or paid features can incur charges. No 24/7 availability guarantee is implied.

## Deploy from GitHub

1. Install Node.js 20+ and Wrangler: `npm install --global wrangler`.
2. Authenticate: `wrangler login`.
3. Create D1: `wrangler d1 create medishield-db`.
4. Put the returned database ID into `wrangler.toml`, replacing `REPLACE_WITH_D1_DATABASE_ID`.
5. Apply schema: `wrangler d1 migrations apply medishield-db --remote`.
6. Set a random JWT secret: `openssl rand -base64 48`, then `wrangler secret put JWT_SECRET`.
7. Build and deploy: `cd frontend && npm install && npm run build && cd .. && wrangler deploy`.

For GitHub Actions deployment, add repository Actions secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. The D1 ID and Worker secret must also be configured in Cloudflare. Pull requests build only; pushes deploy only when credentials are present.

## Database migration note

The former backend used MongoDB/Mongoose and bcryptjs. This branch defines a new D1 schema; it does not connect to or copy data from your private MongoDB instance. Existing bcrypt password hashes are not compatible with the new PBKDF2 format. Existing users must re-register or use a separately designed password-reset/import process. No existing account data is claimed to have been migrated.

## Current limitations

- D1 currently stores user accounts only.
- Document vault, upload/download/delete, audit trail, and AWS/Azure adapters are not implemented in this Cloudflare version.
- The frontend stores bearer tokens in sessionStorage; hardened production session handling is still required.
- Rate limiting, email verification, password reset, MFA, automated API tests, and independent security review remain outstanding.
- Educational prototype only; no DPDP compliance or production-readiness claim. Use synthetic data only.

## Local development

Run `cd frontend && npm install && npm run dev` for frontend iteration. For API testing, use `wrangler dev` after creating a local D1 database and applying migrations.

## Repository layout

```text
frontend/        React + Vite application
worker/          Cloudflare Worker API
migrations/      D1 SQL migrations
wrangler.toml    Worker and D1 configuration
.github/         CI and optional deployment workflow
backend/         Legacy Express/MongoDB reference (not deployed)
docs/            Security and interview documentation
```
