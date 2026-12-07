# MediShield Cloud

A Cloudflare-hosted educational prototype for secure identity and multi-cloud document workflows. The current implementation includes account registration/sign-in, a Cloud Vault UI, D1 metadata/audit storage, and server-side dual-provider object-storage adapters for AWS S3 and Azure Blob Storage.

## Architecture

```mermaid
flowchart TD
  U[Browser] --> W[Cloudflare Worker + React assets]
  W --> D[(Cloudflare D1: users, documents, audit)]
  W --> S3[(Amazon S3)]
  W --> AZ[(Azure Blob Storage)]
  W --> A[Authenticated API + audit events]
```

## Implemented routes

- `GET /api/health`
- `POST /api/register`, `POST /api/login`, authenticated `GET /api/me`
- `GET /api/storage/status`
- `GET /api/files`
- `POST /api/files/upload` — dual write to S3 and Azure, 20 MB maximum, PDF/PNG/JPG/TXT
- `GET /api/files/:id/download` — tries S3 first, then Azure
- `DELETE /api/files/:id` — deletes from both providers and retains partial state when one provider fails
- `GET /api/audit`

Every file query is scoped to the authenticated user. Document metadata and audit events are stored in D1. Provider credentials stay in Worker secrets; never put them in frontend code or commit them.

## Required Cloudflare Worker secrets

Already configured:
- `JWT_SECRET`

Add these when the storage accounts are ready:
- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `AWS_REGION` (the earlier project configuration used `ap-south-2`)
- `AWS_S3_BUCKET`
- `AZURE_STORAGE_ACCOUNT`
- `AZURE_STORAGE_KEY`
- `AZURE_STORAGE_CONTAINER`

The AWS identity should be limited to the one bucket and required object actions (PutObject, GetObject, DeleteObject). Azure should use a dedicated storage account/container credential with least privilege. Do not use root/admin cloud credentials. Do not send keys in chat.

## Database

The new migration `0002_documents_and_audit.sql` creates document metadata and per-user audit tables. GitHub Actions applies pending D1 migrations remotely before deploying the Worker.

## Deployment

GitHub Actions builds the React app, applies D1 migrations, and deploys the Worker on pushes to `main`. Repository Actions secrets required:
- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`

Worker secrets for storage are configured separately in Cloudflare. A successful code deployment does not mean AWS/Azure credentials are configured or that live replication has been verified.

## Current functional scope and limitations

- Login, registration and authenticated dashboard.
- Cloud Vault UI, document listing, upload, download, delete, replication status and audit events.
- Patients, Access Requests, Consent and Privacy Requests are visible as planned workspace modules but their data workflows are not implemented yet.
- Dual-provider upload requires both AWS and Azure credentials. A partial provider result is recorded as partial; successful dual write is labelled replicated.
- Existing MongoDB users/documents are not migrated. Existing users created in the old MongoDB system must register again.
- Use only synthetic test files. This is an educational prototype, not a certified healthcare product, not DPDP-certified and not approved for real patient information.
- No formal security review, malware scanning, MFA, email verification, account recovery, or production session hardening has been completed.
- The 20 MB Worker-proxied upload path is intended for prototype testing; measure runtime limits and provider behaviour before production use.

## Repository layout

```text
frontend/        React + Vite dashboard
worker/          Cloudflare Worker API and AWS/Azure adapters
migrations/      D1 SQL migrations
wrangler.toml    Worker and D1 configuration
.github/         CI and deployment workflow
backend/         Legacy Express/MongoDB reference; not deployed
docs/            Security and project documentation
```
