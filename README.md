# MediShield Cloud

**A security-focused healthcare document vault with dual-cloud storage workflows.**

MediShield Cloud is a full-stack portfolio project exploring authenticated document access, AWS S3 + Azure Blob Storage orchestration, integrity metadata, and application-level audit events.

> **Safety and scope:** Educational prototype only. It is not a certified healthcare product and no DPDP compliance determination is made. Never upload real patient records or sensitive personal data. Production use would require independent security testing, privacy/legal review, a formal threat model, and operational controls.

## Capabilities
- JWT authentication and bcrypt password hashing.
- Owner-scoped file metadata and protected API routes.
- Upload/delete orchestration across AWS S3 and Azure Blob Storage.
- Server-side SHA-256 digest metadata.
- Partial provider failures are surfaced instead of reported as success.
- Application audit events for storage operations.
- React dashboard with vault status and audit visibility.
- Secrets supplied through environment variables, never committed.

## Architecture
```mermaid
flowchart LR
 U[User] --> UI[React dashboard]
 UI -->|Bearer JWT| API[Express API]
 API --> DB[(MongoDB metadata)]
 API --> S3[(Private AWS S3)]
 API --> AZ[(Private Azure Blob)]
 API --> AUD[Audit events]
 AUD --> DB
```

## Repository
- `frontend/` — React + Vite dashboard
- `backend/` — Express API, MongoDB models, auth and storage services
- `docs/SECURITY.md` — controls, deployment requirements, limitations
- `.env.example` — configuration template with placeholders only

## Run locally
Requirements: Node.js 20+, MongoDB, and cloud storage credentials for live provider tests.

1. Copy `.env.example` to `backend/.env` and set a unique JWT secret (32+ characters), MongoDB URI, and provider credentials.
2. Start the API:
   ```bash
   cd backend && npm install && npm run dev
   ```
3. In another terminal, start the dashboard:
   ```bash
   cd frontend && npm install && npm run dev
   ```
4. Open `http://localhost:5173`. API health: `http://localhost:5000/api/health`.

## API
| Method | Route | Description |
|---|---|---|
| GET | `/api/health` | Health check |
| POST | `/api/auth/register` | Create account |
| POST | `/api/auth/login` | Issue JWT |
| GET | `/api/auth/me` | Current user |
| GET | `/api/files` | List own files |
| POST | `/api/files` | Upload (PDF/PNG/JPEG/TXT, 20 MB max) |
| DELETE | `/api/files/:id` | Delete own file |
| GET | `/api/audit` | Latest 100 own audit events |

Protected routes require `Authorization: Bearer <token>`.

## Security and limitations
Read [docs/SECURITY.md](docs/SECURITY.md). Important limitations include no MFA, SSO, JWT revocation, malware scanning, independent replication verification, or formal compliance certification. A stored SHA-256 metadata value is not proof that both cloud copies can be independently downloaded and verified. Run tests and provider acceptance checks before making stronger claims.

## Author
**Kaleeka Tiwari** · B.Tech, Computer Science & Engineering (Cyber Security)

Add screenshots from your own running instance after testing; do not use fabricated metrics or patient data.
