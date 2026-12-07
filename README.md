# MediShield Cloud — Secure Multi-Cloud Document Vault

<p align="center">
  <strong>Protect, organize and track documents across cloud storage providers.</strong><br/>
  A full-stack document management prototype built with React, Node.js, MongoDB, AWS S3 and Azure Blob Storage.
</p>

<p align="center">
  <a href="https://github.com/KALEEKA-T/MediShield-Cloud/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/KALEEKA-T/MediShield-Cloud/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <img alt="Node.js" src="https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=111">
  <img alt="MongoDB" src="https://img.shields.io/badge/MongoDB-Mongoose-47A248?logo=mongodb&logoColor=white">
  <img alt="Cloud" src="https://img.shields.io/badge/Cloud-AWS%20%7C%20Azure-232F3E?logo=icloud&logoColor=white">
</p>

<p align="center">
  <a href="#features"><strong>Explore Features</strong></a>
  &nbsp;·&nbsp;
  <a href="#getting-started">Run Locally</a>
  &nbsp;·&nbsp;
  <a href="docs/INTERVIEW_GUIDE.md">Interview Guide</a>
  &nbsp;·&nbsp;
  <a href="docs/SECURITY.md">Security Notes</a>
</p>

---

## Overview

MediShield Cloud is a full-stack project that explores secure document workflows and multi-cloud storage orchestration. Users can register and sign in, upload supported documents, view their stored-file records, delete owned files, and review application audit events.

The application combines a React dashboard with a Node.js/Express API, MongoDB metadata storage, and integrations for Amazon S3 and Microsoft Azure Blob Storage. The backend reports provider-specific outcomes so a partial cloud operation is not presented as a complete success.

> **Important scope notice:** This is an educational prototype, not a certified healthcare product. It has not undergone a formal DPDP compliance assessment, independent penetration test, or production security review. Use synthetic test files only. Do not upload real patient records or sensitive personal data.

## Features

| Area | Current capability |
|---|---|
| **Authentication** | Account registration, bcrypt password hashing and JWT-based sign-in |
| **Document vault** | Upload, list and delete supported documents |
| **Multi-cloud storage** | Storage operations for configured AWS S3 and Azure Blob Storage providers |
| **Operation status** | Provider-level success and partial-failure reporting |
| **Integrity metadata** | Server-computed SHA-256 digest stored with document metadata |
| **Access control** | File operations scoped to the authenticated user |
| **Audit trail** | Application-level events for storage actions |
| **Dashboard** | React interface for document status and recent audit activity |

## Application Architecture

```mermaid
flowchart TD
    USER[User] --> UI[React + Vite Dashboard]
    UI -->|REST API + JWT| API[Node.js + Express]
    API --> AUTH[JWT Authentication]
    AUTH --> ROUTES[Protected API Routes]
    ROUTES --> DB[(MongoDB)]
    ROUTES --> STORAGE[Storage Service]
    STORAGE --> S3[Amazon S3]
    STORAGE --> AZ[Azure Blob Storage]
    ROUTES --> AUDIT[Audit Event Service]
    AUDIT --> DB
```

### Request flow

1. A user registers or signs in through the React interface.
2. The API hashes passwords for registration and issues a signed JWT after successful login.
3. The frontend sends the JWT as a bearer token for protected requests.
4. The API checks ownership before returning, changing or deleting a user's file records.
5. The storage service attempts the requested operation against the configured cloud providers.
6. Provider outcomes and application audit events are recorded for the dashboard.

## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React 18, JavaScript, Vite, CSS |
| Backend | Node.js 20+, Express.js, REST APIs |
| Database | MongoDB, Mongoose |
| Cloud storage | AWS S3 SDK, Azure Blob Storage SDK |
| Security | JWT, bcrypt, owner-scoped authorization, SHA-256 metadata |
| Engineering | Git, GitHub Actions, environment-based configuration |

## Key Workflows

### 1. Authentication

- Register an account with a hashed password.
- Authenticate with email and password.
- Receive a signed JWT for protected API requests.
- Use authentication middleware to validate protected requests.

### 2. Multi-cloud document operations

- Upload supported PDF, PNG, JPEG and TXT files (up to the configured 20 MB limit).
- Generate object keys on the server.
- Attempt uploads to configured S3 and Azure Blob Storage providers.
- Report provider-specific outcomes, including partial failures.
- Delete the user's file record and corresponding configured provider objects.

### 3. Integrity metadata and audit events

- Compute a SHA-256 digest for uploaded content.
- Store the digest with document metadata.
- Record application-level events for storage operations.
- Display recent audit activity in the dashboard.

**Integrity limitation:** Saving a SHA-256 digest in MongoDB does not independently prove that the bytes stored by both cloud providers match. A future verification workflow should download each provider object and compare its computed digest with the original.

## Getting Started

### Prerequisites

- Node.js 20 or newer
- npm
- A MongoDB instance
- AWS S3 and/or Azure Blob Storage resources if you want to exercise cloud-provider operations

### 1. Clone the repository

```bash
git clone https://github.com/KALEEKA-T/MediShield-Cloud.git
cd MediShield-Cloud
```

### 2. Configure the backend

Copy the example environment file:

```bash
cp .env.example backend/.env
```

Configure the MongoDB connection and a unique JWT secret of at least 32 characters. Add cloud-provider credentials only to your local environment. Never commit `backend/.env` or paste cloud secrets into source files.

### 3. Install and run the backend

```bash
cd backend
npm install
npm run dev
```

The API defaults to `http://localhost:5000`.

### 4. Install and run the frontend

Open a second terminal from the repository root:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. The Vite development server proxies `/api` requests to the backend.

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | API health check |
| `POST` | `/api/auth/register` | Create an account |
| `POST` | `/api/auth/login` | Authenticate and receive a JWT |
| `GET` | `/api/auth/me` | Get the authenticated account |
| `GET` | `/api/files` | List the authenticated user's files |
| `POST` | `/api/files` | Upload a document |
| `DELETE` | `/api/files/:id` | Delete an owned document |
| `GET` | `/api/audit` | Get recent audit events for the account |

Protected endpoints require:

```http
Authorization: Bearer <token>
```

## Validation and CI

Run the backend syntax checks:

```bash
cd backend
npm run check
```

Build the frontend:

```bash
cd frontend
npm install
npm run build
```

The repository's GitHub Actions workflow is configured to run backend syntax checks and a frontend production build on pushes and pull requests to `main`. Check the Actions tab for the latest run result.

## Repository Structure

```text
MediShield-Cloud/
├── .github/
│   └── workflows/       # GitHub Actions CI workflow
├── backend/
│   ├── config/          # Database and service configuration
│   ├── middleware/      # Authentication and request middleware
│   ├── models/          # User, file and audit data models
│   ├── routes/          # Authentication, file and audit endpoints
│   ├── services/        # Cloud storage and application services
│   └── server.js        # Express application entry point
├── docs/
│   ├── INTERVIEW_GUIDE.md
│   └── SECURITY.md
├── frontend/            # React + Vite application
├── .env.example
├── .gitignore
└── README.md
```

## Security Scope and Known Limitations

The current implementation provides JWT authentication, password hashing, owner-scoped file access, and application-level audit events. These controls are a foundation for further development, not a claim of complete healthcare-grade security.

Current limitations include:

- No complete workspace-based RBAC model.
- No MFA, SSO, refresh-token rotation or JWT revocation.
- No malware scanning for uploaded files.
- No independent cloud-object read-back and digest verification.
- Application audit events are not tamper-proof.
- Cloud encryption, private bucket/container access and least-privilege IAM settings require explicit configuration and verification in the cloud accounts.
- No formal DPDP assessment or independent penetration test.

See [Security Notes](docs/SECURITY.md) for the implemented controls and limitations.

## Roadmap

- [ ] Implement workspace roles and permission-based authorization (RBAC).
- [ ] Add automated backend API and authorization tests.
- [ ] Add provider-mocked tests for cloud success and partial-failure scenarios.
- [ ] Verify uploaded objects by reading them back from each cloud provider and comparing SHA-256 digests.
- [ ] Add malware scanning and stronger authentication lifecycle controls.
- [ ] Add deployment hardening and cloud configuration verification.
- [ ] Capture genuine application screenshots and add a visual walkthrough.

## Documentation

- [Interview Guide](docs/INTERVIEW_GUIDE.md) — project explanation, architecture and engineering trade-offs.
- [Security Notes](docs/SECURITY.md) — implemented controls, limitations and security follow-ups.

## Project Scope

MediShield Cloud is maintained as an educational software engineering project. It is not intended for production healthcare workloads and makes no claim of DPDP certification, legal compliance, or independently verified cloud availability.
