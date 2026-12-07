# MediShield Cloud — Multi-Cloud Document Security Prototype

<p align="center">
  <strong>An evolving project exploring secure document workflows and multi-cloud storage.</strong><br/>
  Backend prototype built with Node.js, Express, MongoDB, bcrypt and JSON Web Tokens.
</p>

<p align="center">
  <img alt="Node.js" src="https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white">
  <img alt="Express" src="https://img.shields.io/badge/Express-5-black?logo=express">
  <img alt="MongoDB" src="https://img.shields.io/badge/MongoDB-Mongoose-47A248?logo=mongodb&logoColor=white">
  <img alt="Status" src="https://img.shields.io/badge/Status-Early%20prototype-orange">
</p>

<p align="center">
  <a href="#current-implementation"><strong>Implementation Status</strong></a>
  &nbsp;·&nbsp;
  <a href="#getting-started">Run Locally</a>
  &nbsp;·&nbsp;
  <a href="docs/INTERVIEW_GUIDE.md">Interview Guide</a>
  &nbsp;·&nbsp;
  <a href="docs/SECURITY.md">Security Notes</a>
</p>

---

## Live Demo

<details>
<summary><strong>Open the deployed application</strong></summary>

**Live website:** https://medishield-cloud.floot.app

The application is hosted on Floot. The deployment status was checked on 7 December 2026. The deployed app and the GitHub source are maintained separately; changes pushed to GitHub do not automatically update the live deployment.

</details>

## Screenshots

Application screenshots are not yet available in this repository. The screenshots shared during this update show the GitHub repository and commit history, not the running application. A genuine dashboard/login screenshot gallery will be added after capturing the deployed UI.

## Overview

MediShield Cloud is an early-stage software project exploring secure document-management workflows and the design considerations involved in multi-cloud storage. The current tracked backend contains a basic Express server, a MongoDB user model, password hashing with bcrypt, and registration/login endpoints that issue a JWT.

The broader project direction is to build a document vault with AWS S3 and Azure Blob Storage integrations, user-scoped access, integrity verification, and an audit trail. Those capabilities should be treated as planned work until their source code and tests are present in this repository.

> **Safety and scope:** This repository is not a certified healthcare product and has not undergone a formal DPDP compliance assessment or independent penetration test. Do not use real patient records, health information, or production credentials.

## Current Implementation

| Component | Status in the tracked repository |
|---|---|
| Express backend | Present |
| MongoDB connection | Present; requires `MONGO_URI` |
| User model | Present with name, email and password fields |
| Password hashing | bcryptjs is used during registration |
| Registration endpoint | `POST /register` |
| Login endpoint | `POST /login` |
| JWT issuance | Present in login flow |
| React frontend | Not currently available as regular tracked source in this repository |
| AWS S3 / Azure Blob integration | Not present in the inspected backend source |
| Document upload, listing and deletion | Not implemented in the inspected backend source |
| Audit trail and independent integrity verification | Not implemented in the inspected backend source |
| Automated test suite | Not configured; package script currently reports no tests |

## Architecture — Current Backend

```mermaid
flowchart TD
    CLIENT[HTTP Client] --> API[Express Server]
    API --> AUTH[Register / Login Routes]
    AUTH --> HASH[bcryptjs password hashing]
    AUTH --> DB[(MongoDB User Collection)]
    AUTH --> JWT[JWT token issuance]
```

This diagram represents the source currently tracked in the backend. It does not depict the planned cloud-storage architecture.

## Technology Stack

| Layer | Technology |
|---|---|
| Backend runtime | Node.js |
| HTTP framework | Express 5 |
| Database | MongoDB, Mongoose |
| Password hashing | bcryptjs |
| Authentication token | jsonwebtoken |
| Configuration | dotenv |
| Cross-origin requests | cors |

## API Endpoints

| Method | Endpoint | Current behavior |
|---|---|---|
| `POST` | `/register` | Checks for an existing email, hashes the password and creates a user |
| `POST` | `/login` | Checks credentials and returns a signed JWT |
| `GET` | `/` | Returns a basic backend-running message |

### Example registration request

```bash
curl -X POST http://localhost:5000/register \
  -H "Content-Type: application/json" \
  -d '{"name":"Demo User","email":"demo@example.com","password":"ChangeThisDemoPassword"}'
```

### Example login request

```bash
curl -X POST http://localhost:5000/login \
  -H "Content-Type: application/json" \
  -d '{"email":"demo@example.com","password":"ChangeThisDemoPassword"}'
```

Use synthetic credentials only. The current login implementation uses a hard-coded JWT signing secret; replace this with a strong environment-based secret before any further use.

## Getting Started

### Prerequisites

- Node.js and npm
- A MongoDB instance or MongoDB connection URI

### 1. Clone the repository

```bash
git clone https://github.com/KALEEKA-T/MediShield-Cloud.git
cd MediShield-Cloud
```

### 2. Install backend dependencies

```bash
cd backend
npm install
```

### 3. Configure the environment

Create `backend/.env` and add your MongoDB connection string:

```env
MONGO_URI=mongodb://127.0.0.1:27017/medishield
PORT=5000
```

Do not commit `.env` files or credentials. The JWT secret is currently hard-coded in the source and must be moved to an environment variable before the authentication flow is suitable for further deployment work.

### 4. Start the backend

```bash
node server.js
```

The server listens on port `5000` by default.

## Repository Structure

```text
MediShield-Cloud/
├── backend/
│   ├── package.json
│   ├── package-lock.json
│   └── server.js
├── docs/
│   ├── INTERVIEW_GUIDE.md
│   └── SECURITY.md
├── .gitignore
└── README.md
```

The root repository currently contains a frontend submodule reference rather than regular frontend source files. The submodule needs to be restored/configured or replaced with tracked frontend source before the project can be run as a complete full-stack application.

## Roadmap

- [ ] Move JWT signing secrets into environment configuration and validate required settings.
- [ ] Add input validation, consistent HTTP status codes and safe error responses.
- [ ] Add authentication middleware and protected user-specific routes.
- [ ] Add automated unit and API integration tests.
- [ ] Restore or implement the React frontend and document its setup.
- [ ] Implement document metadata and upload/download/delete workflows.
- [ ] Add AWS S3 and Azure Blob Storage adapters with provider-specific failure handling.
- [ ] Add read-back SHA-256 verification for stored objects.
- [ ] Add owner-scoped authorization and a properly tested role model if multi-user workspaces are introduced.
- [ ] Add application audit events and security monitoring.
- [ ] Complete cloud configuration hardening and independent security review.

## Security Notes

The current source is an early prototype. The login flow presently signs JWTs with a hard-coded secret, and the API does not yet implement protected routes, document authorization, cloud storage, or audit logging. Review [Security Notes](docs/SECURITY.md) before running the application.

## Project Scope

MediShield Cloud is an educational project under development. It is not intended for production healthcare workloads and makes no claim of DPDP certification, legal compliance, or production readiness.
