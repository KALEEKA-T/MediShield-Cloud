# MediShield 2.0 — Interview Walkthrough

## 60-second project explanation

"MediShield 2.0 is an educational healthcare cybersecurity platform prototype focused on protecting sensitive healthcare documents throughout their lifecycle. It combines identity and access governance, patient consent and privacy workflows, audit visibility, and multi-cloud storage resilience. The architecture uses React, Cloudflare Workers and D1 for the application and metadata layer, with AWS S3 and Azure Blob Storage as independent object-storage providers. The design uses role-based and contextual authorization so access can be limited by workspace, patient assignment, document, purpose, consent and expiry. The project uses synthetic data only and is not a certified healthcare product."

## What problem does it solve?

Healthcare data protection is not only about storing files. An organisation must be able to determine who requested access, why it was needed, whether the person was assigned to the patient, whether consent and permissions were valid, whether document replicas are intact, and what evidence exists after a sensitive action.

MediShield aims to make those checks visible and testable.

## Architecture

1. React provides separate workspaces for hospital administration, care staff, patients, records operations and security review.
2. Cloudflare Workers expose authenticated APIs and enforce authorization server-side.
3. Cloudflare D1 stores application metadata, workflow state and audit events.
4. AWS S3 and Azure Blob Storage hold document objects through provider adapters.
5. A replication/integrity workflow tracks provider outcomes and verifies copies using checksums.
6. Security events and audit records provide evidence for review.

See [MEDISHIELD_2_0_BLUEPRINT.md](MEDISHIELD_2_0_BLUEPRINT.md) for the target architecture and delivery phases.

## Core engineering concepts to discuss

- **RBAC and ABAC:** role is only the first check; workspace, patient assignment, purpose, consent, document classification and expiry further constrain access.
- **Least privilege:** uploads are linked to a patient record; doctors can upload only for assigned patients. Approved requests create an exact-document grant for the same patient that expires after eight hours; the Worker checks it at download time.
- **Multi-cloud resilience:** replication state must be verified, not inferred from a successful upload request. Partial failures need retries and reconciliation.
- **Integrity:** SHA-256 checksums can detect whether provider copies differ.
- **Auditability:** sensitive actions should record actor, role, purpose, target, outcome and timestamp.
- **Privacy workflow:** patient requests should have an owner, status, evidence and traceable resolution.
- **Break-glass access:** emergency access should be narrow, short-lived, justified and reviewed after use.

## Current implementation versus target

The repository contains a React frontend, Cloudflare Worker API, D1 migrations, role-aware healthcare workflow routes and AWS/Azure storage adapters. The current work is an evolving prototype. The following target capabilities still require implementation and end-to-end proof:
- grant revocation UI and configurable permission duration;
- consent enforcement in the document authorization path;
- encrypted document payloads and key-management/rotation design;
- read-back checksum verification and resilient retry/reconciliation jobs;
- security alerting, incident management and break-glass review;
- hardened sessions, MFA and additional abuse protections;
- complete automated role-isolation and provider integration tests.

Do not describe planned or simulated capabilities as completed. Do not claim DPDP compliance or production readiness.

## Demo walkthrough

Use synthetic data:
1. Sign in as hospital administrator and create demo departments and staff.
2. Create a fictional patient and assign a doctor and nurse.
3. Sign in as the patient and show the patient-only document/consent view.
4. Upload a synthetic document linked to the patient and copy its document ID from Cloud Vault.
5. Submit an access request for that patient and exact document ID, then approve it as an administrator or assigned doctor.
6. Demonstrate that an unassigned doctor cannot approve a patient-linked request and that a user without a grant cannot download the document.
7. Sign in as the requester and verify that the approved grant permits download of that document for eight hours.
8. Show audit events; checksum verification and simulated provider-failure recovery remain future work.

## Limitations to disclose

- Educational prototype only; not DPDP-certified and not suitable for real patient data.
- No independent penetration test, formal privacy impact assessment or legal compliance review.
- Cloud provider costs and free-tier constraints must be checked before enabling live resources.
- A successful code build does not prove live deployment, correct cloud credentials or verified multi-cloud replication.
