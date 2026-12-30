# MediShield role and workflow matrix

This document describes the educational prototype's current intended API permissions. It is not a compliance certification or production access-control approval.

| Capability | Admin | Doctor | Nurse | Patient |
|---|---|---|---|---|
| View patient directory | Workspace | Assigned patients | Assigned patients | Record matching account email |
| Create patient directory record | Yes | Yes | No | No |
| Edit patient record | Yes | Assigned patients | No | No |
| Archive patient record | Yes | No | No | No |
| Assign doctor or nurse | Yes | No | No | No |
| Submit access request | Yes | Yes | Yes | Yes |
| View access requests | Workspace | Assigned patients / unlinked requests | Assigned patients / unlinked requests | Own requests |
| Approve or reject access request | Yes | Assigned patients / unlinked requests | No | No |
| Cancel own pending access request | Yes | Yes | Yes | Yes |
| Create consent record | Yes | No | No | No |
| View consent records | Workspace | Assigned patients | Assigned patients | Consent linked to own patient record |
| Revoke consent | Workspace | No | No | Own patient record |
| Submit privacy request | Yes | Yes | Yes | Yes |
| View privacy requests | Workspace | Assigned patients / unlinked requests | Assigned patients / unlinked requests | Own requests |
| Resolve privacy request | Yes | No | No | No |
| Cancel own open privacy request | Yes | Yes | Yes | Yes |
| View audit trail | Workspace | Own events | No | No |

## Manual verification checklist

Use synthetic records and a disposable test environment.

1. Sign in as admin and create the doctor, nurse, and patient demo accounts.
2. Create a synthetic patient record with the patient's demo email.
3. Assign that patient to the demo doctor and nurse.
4. Sign in as the patient and verify that only the matching patient record and linked consent are visible.
5. Submit an access request and a privacy request as the patient.
6. Sign in as admin and verify both requests appear in the workspace queues.
7. Sign in as the assigned doctor and verify assigned-patient requests are visible and can be decided where permitted.
8. Sign in as the nurse and verify the queues are read-only.
9. Verify that another patient's records are not returned to the patient or unassigned staff.
10. Verify audit events and check that unauthorized API calls return HTTP 403.

## Important limitations

- Approved access requests create an eight-hour document grant; the document download path checks the grant, patient assignment and active consent. Grant revocation UI and configurable duration remain outstanding.
- Consent purpose matching currently requires the approved grant purpose to exactly match an active consent purpose. This policy needs broader scenario tests and customer/legal review.
- Completing a privacy request updates its workflow status and note; it does not automatically export, correct, or delete underlying data.

- The demo role switcher is a prototype convenience, not a production impersonation feature.
- The application has not completed a formal security assessment, penetration test, privacy impact assessment, or legal compliance review.
- Do not enter real patient data. Use synthetic test data only.
