# MediShield 2.0 — Secure Healthcare Data Infrastructure

**MediShield** is an educational cybersecurity prototype for healthcare document protection, identity and access governance, patient consent, privacy workflows, security monitoring and multi-cloud resilience.

The product direction is a **Zero-Trust, DPDP-aligned healthcare data protection platform** for a synthetic hospital environment. It is a security and governance layer around healthcare documents, not an electronic health-record system or clinical decision-support product.

**Product and technical blueprint:** [docs/MEDISHIELD_2_0_BLUEPRINT.md](docs/MEDISHIELD_2_0_BLUEPRINT.md)  
**Product and business model:** [docs/PRODUCT_AND_BUSINESS_MODEL.md](docs/PRODUCT_AND_BUSINESS_MODEL.md)

## Product direction

The product strategy includes a free synthetic sandbox, a clinic package, a hospital package and an enterprise/MSSP tier as pricing hypotheses to validate with customer interviews. See the business model document; no commercial service or revenue is claimed yet.



The target experience models a hospital with departments, staff, patients, patient assignments and sensitive documents. Access should be purpose-bound and checked against role, workspace, assignment, consent, expiry and approval. Document copies in AWS S3 and Azure Blob Storage should be encrypted, checksum-verified and recoverable after a provider failure.

The target roles are hospital administrator, doctor, nurse, patient, medical records officer and security/compliance officer. The full role matrix, feature modules, architecture, delivery phases and acceptance criteria are documented in the blueprint.

## Implementation status

The primary landing page is a SOC-inspired Command Center built from authenticated workspace data: patient, document, replication, consent, privacy and audit indicators. It intentionally does not fabricate network traffic or threat scores. This repository remains an evolving prototype. Existing Cloudflare Worker, React, D1 and cloud-storage code is the starting point, not proof that every target capability is complete. The healthcare workflows and role controls are under active development. Live deployment, end-to-end role isolation, real-provider replication verification and independent security testing must be completed before describing the system as production-ready.

**Demo safety:** use synthetic data only. The project is not DPDP-certified and must not process real patient or health information.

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
- `POST /api/register`, `POST /api/login`, authenticated `GET /api/me`; login applies a five-failure / 15-minute temporary email lockout and clears the counter on successful authentication.
- `GET /api/storage/status`
- `GET /api/files`
- `POST /api/files/upload` — requires a patient record; dual write to S3 and Azure, 20 MB maximum, PDF/PNG/JPG/TXT
- `GET /api/files/:id/download` — patient identity or, for staff, active assignment plus valid consent and document ownership or an unexpired grant; tries S3 first, then Azure
- `DELETE /api/files/:id` — deletes from both providers and retains partial state when one provider fails
- `GET /api/audit`
- `POST /api/security/events` — staff-only allowlisted application telemetry ingestion.
- `GET /api/security/overview` — administrator-only workspace events, detection alerts and counts.
- `PATCH /api/security/alerts/:id` — administrator-only alert triage.
- `POST /api/access-grants/:id/revoke` — administrator-only, workspace-scoped grant revocation; records an audit event and immediately removes the grant from subsequent authorization checks.
- `GET /api/privacy-requests/:id/actions`, `POST /api/privacy-requests/:id/actions` — workspace-scoped case history; administrators can record identity-verification, evidence-review, owner-assignment, provider-check and case-note actions. These entries document triage only and do not execute data export, correction or deletion.
- `GET /api/departments`, `POST /api/departments`, `PATCH /api/users/:id/department` — workspace-scoped department directory and administrator-controlled staff department assignment. Department membership is metadata and does not replace patient assignment or document authorization.

Document listings are scoped by workspace and role: patients see matching patient records, staff see assigned-patient documents only when valid consent exists, and administrators can view workspace metadata. Staff downloads additionally require an active assignment, active unexpired consent and document ownership or a matching unexpired grant. Revoked or expired consent blocks staff downloads even if a grant remains active. Provider credentials stay in Worker secrets; never put them in frontend code or commit them.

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

D1 migrations create identity, document/audit, healthcare workflow, role/assignment and expiring document-grant tables. The latest migrations include `0006_document_access_grants.sql`, `0007_document_patient_scope.sql`, `0008_security_intelligence.sql`, `0009_auth_login_attempts.sql`, `0010_privacy_request_actions.sql` and `0011_departments_and_staff.sql` and `0012_document_integrity.sql` plus `0013_replication_jobs.sql`. GitHub Actions applies pending D1 migrations remotely before deploying the Worker.

## Deployment

GitHub Actions builds the React app, applies D1 migrations, and deploys the Worker on pushes to `main`. Repository Actions secrets required:
- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`

Worker secrets for storage are configured separately in Cloudflare. A successful code deployment does not mean AWS/Azure credentials are configured or that live replication has been verified.

## Healthcare workflow permissions

| Capability | Admin | Doctor | Nurse | Patient |
|---|---:|---:|---:|---:|
| View workspace patient directory | Yes | Assigned patients | Assigned patients | Matching email record |
| Create patient directory record | Yes | Yes | No | No |
| Edit patient record | Yes | Assigned patients | No | No |
| Archive patient record | Yes | No | No | No |
| Submit access request | Yes | Yes | Yes | Yes |
| Review access requests | Workspace | Assigned patients | Assigned patients (read-only) | Own requests |
| Approve/reject access request | Yes | Assigned patients | No | No |
| Create consent | Yes | No | No | No |
| View/revoke consent | Workspace | Assigned patients (view) | Assigned patients (view) | Own patient record |
| Submit privacy request | Yes | Yes | Yes | Yes |
| Resolve privacy request | Yes | No | No | No |
| View audit trail | Workspace | Own events | No | No |

The role matrix describes the current demo implementation, not a legally validated access-control policy.

## Security Intelligence

The prototype records selected application events and provides two deterministic detection rules: five denied actions by one account within 15 minutes, and twenty successful document downloads by one account within 15 minutes. Alerts are human-review signals, not proof of malicious activity. Telemetry is application-level only; there is no Wazuh/EDR agent, network IDS, external threat-intelligence feed, automated containment, alert delivery or tamper-evident evidence pipeline in this release. Thresholds require calibration and security review.

## Current functional scope and limitations

- Login, registration and authenticated dashboard.
- Cloud Vault UI, document listing, upload, download, delete, replication status and audit events.
- Patients: create, list, edit and archive administrative patient-directory records. Doctors and nurses see only assigned patients; patients see a matching contact-email record.
- Access Requests: users can submit and cancel their own pending requests. The resource field must contain an existing document ID. Administrators can approve workspace requests; doctors can approve only requests linked to patients assigned to them. Approval creates an 8-hour grant for the requester to that exact document, and the document must belong to the same patient linked to the request. Administrators can revoke an active grant from the request list; revocation is workspace-scoped, audited and enforced by the download API.
- Consent: administrators can record workspace consent grants with optional expiry. Patients can view consent linked to their patient record and revoke their own active consent; administrators can view and revoke workspace consent.
- Privacy Requests: users can submit and cancel their own open requests. Administrators can review, complete or reject workspace requests; staff queues are limited to assigned patients. Administrators can append case-history actions for identity verification, evidence review, owner assignment, provider checks and notes. The history is workspace-scoped and auditable; it does not perform the underlying access-copy, correction, deletion or portability operation.
- The admin demo-seed action prepares four demo role accounts, two synthetic patient records, doctor/nurse assignments and example consent entries. The Command Center and patient portal are populated from workspace API data. The role controls are enforced in Worker API handlers as well as reflected in the frontend. These are prototype workflows and still require end-to-end tests against a disposable D1 database before release.
- Dual-provider upload requires both AWS and Azure credentials. Each successful write is read back and compared with the upload SHA-256 checksum; only two matching provider copies are labelled replicated. A single verified copy is partial; failed or mismatched copies are not reported as replicated. Administrators can re-run object-level verification. Administrators can trigger synchronous checksum-guided repair, while failed uploads or integrity checks enqueue durable D1 retry jobs. A Cloudflare Cron Trigger runs every five minutes, retries due jobs with exponential backoff for up to six attempts, verifies the destination by read-back checksum, and marks exhausted jobs dead for administrator review. A job is queued by an upload or an administrator integrity check; the cron does not independently scan every stored object for corruption. Provider availability and scheduled execution are not guaranteed.
- Existing MongoDB users/documents are not migrated. Existing users created in the old MongoDB system must register again.
- Use only synthetic test files. This is an educational prototype, not a certified healthcare product, not DPDP-certified and not approved for real patient information.
- No formal security review, malware scanning, MFA, email verification, account recovery, or production session hardening has been completed.
- Document grants currently have a fixed 8-hour lifetime and can be revoked by administrators from Access Requests; department-policy enforcement is not implemented. Staff document downloads now check active patient assignment and active, unexpired consent; an approved grant must match the consent purpose. Patient access to their own linked documents remains available after staff consent revocation. Existing documents migrated before patient linkage have a null patient association and cannot be shared through the patient-scoped request flow until re-uploaded or safely backfilled. Privacy-request completion is an administrative status update, not an automated export, correction, or deletion of underlying data.
- The 20 MB Worker-proxied upload path is intended for prototype testing; measure runtime limits and provider behaviour before production use. SHA-256 read-back verification is implemented for newly uploaded documents; older documents without a checksum require re-upload to establish an integrity baseline. Verification and manual repair endpoints are administrator-only. Automated retry/recovery is implemented for queued provider failures, but there is no continuous inventory scan for silent corruption, no alert delivery, no version history, and no client-side encryption before upload.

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


### Department-aware patient access

Migration `0014_patient_departments.sql` adds an optional department to each patient record. Administrators can assign or clear a patient's department from the Patients directory. When a patient has a department, doctor/nurse patient listings, document listings, upload eligibility, document downloads, patient detail access and staff access-request visibility require an active assignment and matching staff department. Patients without a department retain the existing patient-assignment policy. Changing a staff member's department can therefore immediately remove access to patients in another department. This is an application-level authorization control, not a substitute for clinical policy review.


### Privacy-request fulfilment evidence

Migration `0015_privacy_fulfilment_evidence.sql` adds workspace-scoped evidence records for access-copy, correction, deletion and portability outcomes. Administrators record an internal evidence reference, outcome note and independent verification attestation through `POST /api/privacy-requests/:id/fulfilment`; owners can view the recorded evidence. A request cannot be marked completed until matching evidence is marked verified. This is an evidence-gated workflow, not an automated export, source-record correction, deletion, or provider-object erasure engine. Do not put patient data in evidence references or notes; use synthetic demo data only.


### Privacy access-copy / portability export

For open access-copy and portability requests, the request owner (or a workspace administrator) can download a workspace-scoped JSON export through `GET /api/privacy-requests/:id/export`. It includes the linked patient administrative record, consent metadata, access-request history and document metadata, and emits an audit event. It intentionally excludes provider object keys and binary file contents; document contents remain available only through the authenticated Cloud Vault download flow. This is a structured prototype export, not a certified statutory portability package.


### TOTP multi-factor authentication

Migration `0016_mfa_totp.sql` adds per-account TOTP enrolment state. Authenticator secrets are encrypted at rest using AES-GCM with a key derived from the Worker JWT secret; set a high-entropy JWT secret and rotate it only with a planned re-enrolment strategy. Users can enrol from Security settings; successful enrolment requires a current six-digit code. Login for enabled accounts returns a short-lived MFA-pending challenge token, which is accepted only by `POST /api/login/mfa`; normal API routes reject pending tokens. TOTP accepts a one-step clock window. MFA disable requires password and current TOTP code. Recovery codes, email verification, account recovery and login UI challenge handling are still outstanding; do not enable MFA on accounts that require self-service recovery until those are delivered.


### MFA recovery codes

On successful TOTP enrolment, the API issues ten one-time recovery codes. Only SHA-256 hashes are stored in D1; plaintext codes are returned once to the enrolling user. The login challenge accepts either a TOTP code or an unused recovery code; recovery-code consumption is atomic and a used code cannot be replayed. Disabling MFA clears remaining recovery-code hashes. Users must store the codes securely before leaving the enrolment screen. This does not provide email-based account recovery or support-assisted identity proofing.


### Email verification and account recovery

Migration `0017_account_recovery_email.sql` adds one-time action tokens and email verification state. New registrations require email verification before login; existing accounts remain verified during migration. Verification and password-reset tokens are stored only as SHA-256 hashes, expire after 30 minutes, and are single-use. Password reset requires a verified account, replaces the password hash/salt, clears login lockout state and records an audit event. Email delivery uses Resend when Worker secrets `RESEND_API_KEY` and `EMAIL_FROM` are configured; set `APP_BASE_URL` to the public application origin. Without those secrets, the API returns generic messaging and does not expose the token. Configure provider secrets with Wrangler secrets; never commit them. Provider delivery and domain verification must be tested before treating email verification or recovery as operational.


### Document version history

Every new Cloud Vault upload creates immutable version 1 metadata. Administrators and assigned doctors can upload a subsequent version through `POST /api/files/:id/versions`; both configured providers are written and read back, and the new version is promoted as current only if at least one provider returns a checksum-matching copy. Version metadata includes SHA-256 and independent provider status. `GET /api/files/:id/versions` returns the workspace-scoped history to authorized users. The version history preserves previous object keys and metadata; binary restore to an earlier version is not yet exposed as a separate action. Malware scanning is not enabled: no scanning provider or credentials are configured, so supported file extensions and MIME checks must not be described as malware protection.
