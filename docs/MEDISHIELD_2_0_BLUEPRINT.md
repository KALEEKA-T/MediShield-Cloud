# MediShield 2.0 — Product and Technical Blueprint

## 1. Product direction

**MediShield 2.0** is a Zero-Trust, DPDP-aligned healthcare data protection and governance platform prototype. It demonstrates how a hospital or clinic can securely manage the lifecycle of sensitive healthcare documents across two independent cloud-storage providers.

The project is a security and data-governance layer, not an electronic health-record (EHR) system, hospital management system, or clinical decision-support product.

### Core problem

Healthcare organisations need to know:
- who accessed a patient document;
- whether that person had a valid role, assignment, purpose and permission;
- whether the patient gave an applicable consent and whether it remains valid;
- where each document is stored and whether replicas are intact;
- what happens when access is revoked, a document is corrected or deleted, or a provider becomes unavailable;
- whether unusual access or data-handling activity requires investigation.

MediShield should make those controls visible and testable in one application.

## 2. Realistic operating scenario

Build a synthetic multi-department hospital workspace with:
- Administration
- Cardiology
- Orthopaedics
- Laboratory
- Radiology
- Medical Records
- Security and Compliance

Seed the demo with fictional staff, patients, departments, assignments, documents, access requests, consent records and audit events. Every record must be clearly marked as synthetic. Do not use real patient information.

## 3. User roles and responsibilities

| Role | Responsibilities | Key restrictions |
|---|---|---|
| Hospital administrator | Manage workspace, departments, staff and configuration | Cannot silently bypass audit or patient consent controls |
| Doctor | View assigned patients and request/receive purpose-bound document access | Cannot browse unassigned patients or administer users |
| Nurse | View the minimum records required for assigned care tasks | No broad export, user administration or access approval |
| Patient | View own document inventory, grant/revoke consent and submit privacy requests | Cannot access another patient's data |
| Medical records officer | Verify document classification, retention, correction and release workflows | No clinical role or unrestricted security administration |
| Security/compliance officer | Review audit events, investigate alerts and oversee policy exceptions | Read-only by default; privileged actions require separate approval |

Role checks must be enforced by the API, not only by hiding frontend controls. Add attribute-based checks for workspace, department, patient assignment, document classification, purpose, consent, expiry and request status.

## 4. Product modules

### A. Hospital workspace and identity
- Hospital/workspace setup with departments and staff directory.
- Invite and deactivate staff accounts.
- Role assignment and patient-to-care-team assignment.
- Session list, session revocation and sign-in history.
- MFA-ready authentication design; the demo must clearly label any simulated MFA.
- Remove administrator impersonation from normal operation. Keep a clearly marked demo-only role simulator isolated from production-style accounts.

### B. Patient directory
- Synthetic patient profile with a non-identifying demo ID.
- Assigned care team and department.
- Document inventory and access history.
- Patient portal view limited to the matching patient identity.
- Avoid collecting unnecessary demographic or clinical data.

### C. Secure document vault
- Upload, preview metadata, download, version and archive synthetic documents.
- Classify files (lab report, discharge summary, imaging report, referral, consent form).
- Record owner, patient, department, sensitivity, retention date and purpose.
- Validate MIME type and file signature, enforce size limits and quarantine suspicious files.
- Store document bytes in AWS S3 and Azure Blob Storage through server-side adapters.
- Encrypt before upload; store only ciphertext in object storage.
- Calculate SHA-256 checksums and verify both provider copies by reading them back.
- Show per-provider state, last verification, checksum match and recovery status.
- Support version history and safe restore.

### D. Purpose-bound access control
- Staff request access to a specific patient/document, with purpose and requested duration.
- Current prototype: approval of a request containing an existing document ID creates an exact-document grant for the requester, expiring after eight hours; download checks the active grant server-side.
- Target: configurable duration, grant revocation, consent and department policy enforcement, and comprehensive negative tests.
- Enforce patient assignment, role, department, consent and document sensitivity at download time.
- Revoke access immediately when assignment, consent or permission expires.
- Record denied attempts as security events.

### E. Consent management
- Record who granted consent, to whom, for what purpose, what data scope, when and until when.
- Patient can view, grant and revoke consent.
- Display active, expired, revoked and pending states.
- Require consent checks for applicable data-sharing workflows.
- Preserve a history of consent changes; never overwrite the historical grant.

### F. Privacy request and records lifecycle
- Patient submits access-copy, correction, deletion or portability request.
- Records officer triages, verifies identity, assigns owner and records each action.
- Track deadlines, evidence, approval and completion.
- Deletion workflow includes object-store deletion, replica verification, metadata tombstone and audit record.
- Legal hold prevents deletion where configured.
- The prototype demonstrates workflow and evidence; it must not claim to automatically satisfy every statutory obligation.

### G. Security operations centre
- Live event feed for sign-ins, downloads, denied access, consent changes, role changes and storage failures.
- Alerts for repeated denied access, unusual download volume, access outside assigned department, expired consent and replica mismatch.
- Alert lifecycle: open, acknowledged, investigating, resolved.
- Incident timeline with evidence and analyst notes.
- Security dashboard must use generated/synthetic events, not fabricated claims of real attacks.

### H. Multi-cloud resilience
- Provider health checks and object-level replication state.
- Idempotent retry queue for partial uploads and failed deletes.
- Backoff, retry count, dead-letter state and manual retry.
- Read failover to the healthy verified replica.
- Periodic integrity verification and mismatch alert.
- Clear distinction between uploaded, replicated, verified, degraded and deleted.
- Demonstrate provider outage using a controlled simulation switch; do not imply a real outage.

### I. Audit and governance
- Append-only application audit events for sensitive operations.
- Include actor, role, workspace, patient/document reference, action, purpose, outcome, timestamp and request correlation ID.
- Add hash-linked event integrity checks as tamper-evident evidence; do not call this immutable against privileged database administrators.
- Export a synthetic audit report for a selected patient/document and date range.
- Track privileged role changes and break-glass access separately.

### J. Emergency break-glass access
- Staff requests short-lived emergency access with a mandatory reason.
- Require an elevated confirmation step and notify the security/compliance role.
- Apply a short expiry, narrow scope and prominent warning.
- Automatically create a post-event review task.
- Log every read and download performed under emergency access.

## 5. Technical architecture

### Demo architecture
- Frontend: React + Vite.
- API and deployment: Cloudflare Workers.
- Metadata: Cloudflare D1.
- Object storage: AWS S3 and Azure Blob Storage.
- CI: GitHub Actions.
- Local development and automated tests: Node.js, Vitest or built-in Node test runner, and SQLite-compatible migration tests.

### Main data flow
1. User authenticates and receives a secure session.
2. API evaluates role and contextual attributes.
3. User requests access to a specific document for a stated purpose.
4. Policy engine checks assignment, consent, scope, expiry and approval.
5. Worker decrypts/streams only after authorization.
6. Object bytes are stored in encrypted form in both providers.
7. SHA-256 checksums are calculated and read-back verified.
8. D1 stores metadata, provider states, permissions and audit evidence.
9. Security rules evaluate events and create alerts where required.

### Key data entities
- workspaces, departments, users, roles, sessions
- patients, patient_assignments
- documents, document_versions, document_permissions
- access_requests, access_grants
- consents, consent_history
- privacy_requests, privacy_request_actions, legal_holds
- replication_jobs, provider_objects, integrity_checks
- audit_events, security_alerts, incidents
- break_glass_requests, break_glass_reviews

Use foreign keys, workspace-scoped uniqueness, indexes, explicit status constraints and migration tests. Every tenant-owned row must be scoped by workspace ID in API queries.

## 6. Security requirements

- Server-side authorization for every read, write, download, export and administrative action.
- No trust in role values supplied by the browser.
- Replace browser-readable long-lived bearer-token storage with hardened secure session handling before production-style deployment.
- Password hashing with a modern password KDF and per-user salts; add rate limiting and account lockout protections.
- MFA for privileged roles in the production design.
- Encrypt document content before cloud upload; keep encryption keys out of source control and frontend bundles.
- Use separate least-privilege AWS and Azure identities.
- Verify file signatures, not only filename extensions or browser MIME types.
- Protect against IDOR, cross-workspace access, CSRF, XSS, replay and privilege escalation.
- Add security tests for every role and negative-access case.
- Never put real patient or health data in the student demo.

## 7. Delivery phases

### Phase 0 — Baseline and safe foundation
- Keep current main branch intact.
- Reconcile existing migrations, route contracts and role assumptions.
- Add automated tests and a local disposable database.
- Fix critical dependency findings and remove unsafe demo-only shortcuts from the production path.
- Create a documented demo environment and synthetic seed data.

### Phase 1 — Hospital workspace and access policy
- Workspace, departments, staff and patient assignments.
- Role-based and attribute-based authorization.
- Session and audit foundations.
- Negative tests for cross-workspace and unassigned-patient access.

### Phase 2 — Secure document lifecycle
- Document metadata, classification, versions and encrypted uploads.
- S3/Azure adapters with checksums and read-back verification.
- Replication retries, partial failure recovery and deletion reconciliation.

### Phase 3 — Consent and privacy operations
- Purpose-bound access grants.
- Consent history and enforcement.
- Privacy request case management, evidence and retention/hold controls.

### Phase 4 — Security operations
- Event feed, alert rules, incidents and break-glass workflow.
- Tamper-evident audit verification and exportable reports.

### Phase 5 — Deployment and demonstration
- Deploy a demo using synthetic data only.
- Verify live authentication, role isolation, upload/download, replica integrity and recovery.
- Add architecture diagrams, threat model, test evidence and real screenshots to README.
- Publish a recruiter walkthrough and limitations statement.

## 8. Acceptance criteria

MediShield 2.0 is demo-ready only when:
1. Each role has a separate tested permission set.
2. Cross-workspace and unassigned-patient access attempts are denied by the API.
3. A patient can see only their own synthetic records and consent history.
4. An approved access request creates a scoped, expiring grant that is enforced during download.
5. Revoked or expired consent/permissions block applicable access.
6. A document upload is encrypted and stored in both providers.
7. Both copies pass checksum read-back verification.
8. A simulated provider failure triggers retry and recovery without silently reporting success.
9. Deletion and privacy workflows record provider outcomes and evidence.
10. Security events and break-glass actions are traceable in the audit trail.
11. CI runs build, migration, authorization, workflow and security regression tests.
12. README accurately distinguishes implemented, simulated and planned functionality.

## 9. Honest project claims

MediShield 2.0 is an educational cybersecurity prototype designed around DPDP principles. It is not DPDP-certified, is not a production healthcare service, and must not process real patient information. Legal interpretation, operational controls, cloud-provider configuration and independent security testing would be required before any real-world deployment.

## 10. Cost and deployment boundary

The development target is a ₹0 student demo where feasible. Cloudflare's free-tier limits and any AWS/Azure charges must be checked before enabling live resources. Use mocked provider adapters and local test doubles for CI. Never claim live multi-cloud replication unless uploads and checksum read-back have been verified against both real providers.
