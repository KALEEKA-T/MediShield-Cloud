# MediShield — Product and Business Model

## Product thesis

MediShield is a cloud-security and data-governance platform for healthcare organisations. It protects sensitive documents across cloud storage, governs who can access them and why, records consent and privacy workflows, and gives security operators a single view of operational risk.

It is a security and governance layer that can integrate with existing hospital information systems. It is not an electronic health record (EHR), diagnostic system or clinical decision-support product.

## Initial customer

Start with small and mid-sized hospitals, diagnostic laboratories, specialty clinics and healthcare SaaS providers that need a practical way to govern document access and cloud storage without building a security operations platform from scratch.

The first paid problem to validate is not "AI healthcare". It is: **who accessed a sensitive document, was that access justified, where is the document stored, and can the organisation prove what happened?**

## Product surfaces

1. **Security Command Center** — workspace posture, storage configuration, replication health, access/privacy queues and auditable security events.
2. **Patient workspace** — patient-linked documents, consent status, access requests and privacy requests.
3. **Staff workspace** — patient assignments, purpose-bound access and document workflows.
4. **Cloud Vault** — object storage across supported providers, document lifecycle and integrity status.
5. **Governance Center** — consent register, privacy request handling, audit evidence and policy status.
6. **Security Operations** — security event ingestion, alert triage, incident tracking and response evidence.
7. **Platform administration** — tenant onboarding, users, roles, integrations, quotas and subscription management.

## Commercial model to validate

Pricing below is a hypothesis for customer discovery, not a published offer or revenue forecast. Final pricing should follow interviews, cost modelling and a pilot.

| Package | Intended buyer | Candidate billing basis | Candidate scope |
|---|---|---|---|
| Sandbox | Students, developers, evaluators | Free | Synthetic demo tenant, capped storage, demo integrations |
| Clinic | Small clinics and diagnostic centres | Per organisation/month | Secure vault, staff roles, access requests, consent and audit |
| Hospital | Multi-department hospitals | Per organisation/month plus usage | Department policy, advanced audit, integrations, resilience and security operations |
| Enterprise / MSSP | Hospital groups and managed security providers | Annual contract / managed service | Multi-tenant controls, SSO, SIEM integration, support, custom retention and reporting |

Possible add-ons: additional encrypted storage, long-term retention, premium integrations, managed alert triage, compliance evidence exports, and onboarding/migration support.

Do not charge for a feature until its security, availability, support and data-handling obligations are understood.

## Distribution and first revenue path

1. Build a reliable synthetic demo tenant and a reproducible one-click walkthrough.
2. Interview 10–15 clinic administrators, hospital IT/security staff and healthcare SaaS teams. Validate document-sharing pain, audit needs, cloud setup, procurement and willingness to pay.
3. Offer a tightly scoped pilot using synthetic or properly de-identified test data. Do not ingest real patient data until the legal, security, privacy and contractual controls are independently reviewed.
4. Measure onboarding time, access-review time, document retrieval reliability, replication recovery, audit completeness and support effort.
5. Convert only validated pilot outcomes into a paid clinic package or implementation engagement.

## One-touch proof experience

The intended evaluator flow is:

1. Open the public demo.
2. Select a pre-created synthetic hospital workspace.
3. Switch between administrator, doctor, nurse and patient demo roles.
4. Upload a synthetic document (when real provider credentials are configured) and observe provider outcomes.
5. Submit and approve a patient-linked access request, then prove the download grant expires.
6. inspect consent, privacy requests and audit history.
7. Open the deployment and security-readiness report.

The demo must visibly distinguish real provider operations from simulated fixtures. Never display invented traffic, threat scores, provider health, encryption claims or compliance certifications as live facts.

## Technical and security gates before a commercial pilot

- Tenant isolation and role/attribute-based authorization verified with automated negative tests.
- Document encryption at rest and in transit, key management and rotation, secure backups and deletion semantics.
- Consent enforcement in document access decisions.
- Grant revocation and expiry tests.
- Malware scanning and file-type/content validation.
- Read-back checksum verification, replication retries, reconciliation and recovery tests.
- Centralized security event ingestion, alert rules, incident response and tamper-resistant audit retention.
- MFA, SSO where required, rate limits, session controls, secrets rotation and dependency scanning.
- Independent penetration test, threat model, privacy impact assessment, data processing agreements, retention schedule and legal review.
- Availability monitoring, backups, disaster recovery, support process and incident communications.
- Cloud cost controls, quotas, tenant metering and billing reconciliation.

## What must not be claimed yet

MediShield is currently an educational prototype under active development. It is not DPDP-certified, independently audited or approved for production patient information. A green CI build does not establish production security. A successful upload request does not establish read-back integrity or disaster recovery. A consent register does not prove consent is enforced by every data-access path.

## North-star outcomes

- Time to onboard a demo or customer tenant.
- Percentage of sensitive document downloads with valid, attributable authorization.
- Mean time to detect and resolve security incidents.
- Verified replication success and recovery time.
- Percentage of privacy requests resolved within the organisation's approved SLA.
- Audit evidence completeness.
- Cost per active tenant and gross margin by package.
- Pilot-to-paid conversion and customer retention.
