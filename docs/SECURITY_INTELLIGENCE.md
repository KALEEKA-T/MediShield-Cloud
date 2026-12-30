# MediShield Security Intelligence — Detection Rules

This increment introduces application-telemetry ingestion and deterministic first-line detection rules. It is not a network IDS, endpoint agent, threat-intelligence feed or autonomous response system.

## Event sources

The Worker records successful document uploads and downloads. Authenticated staff may also submit allowlisted security events through `POST /api/security/events`. Each event is attributed to the authenticated actor and workspace; callers cannot choose another actor or workspace. Submitted metadata is restricted to `replicationStatus`, `provider` and `reasonCode` string fields, each capped at 80 characters; unknown fields are discarded to reduce accidental sensitive-data capture.

## Initial detection rules

| Rule | Trigger | Severity |
|---|---|---|
| MS-ACCESS-001 | Five or more denied actions by one account in a 15-minute window | High |
| MS-DATA-002 | Twenty or more successful document downloads by one account in a 15-minute window | High |

Thresholds are initial heuristics for testing and must be calibrated against customer baselines before production use. A detection is a signal for human review, not proof of malicious activity.

## API

- `POST /api/security/events` — authenticated staff event ingestion with an allowlisted event type and outcome.
- `GET /api/security/overview` — administrator-only recent events, alerts and alert counts.
- `PATCH /api/security/alerts/:id` — administrator-only alert status changes: open, investigating, resolved or dismissed.

## Limitations and next work

- Telemetry is currently application-level only; no Wazuh, EDR, cloud audit log, network flow or threat-intelligence connector is included in this increment.
- Detection is synchronous and rule-based; production scale needs queue-backed processing, deduplication, rate limits and alert delivery.
- Audit/security-event retention, tamper resistance, export and evidence-chain controls still need design.
- Add tenant-isolation and API authorization integration tests using disposable D1.
- Add incident records, assignments, response playbooks and notification integrations.
- Calibrate thresholds with customer-approved test traffic; do not enable automated account blocking from these heuristics.
