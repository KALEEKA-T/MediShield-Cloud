# MediShield Cloud — Secure Document Workflow Prototype

<p align="center">
  <strong>A responsive React interface connected to a Node.js authentication API.</strong><br/>
  React · Vite · Express · MongoDB · bcryptjs · JWT
</p>

<p align="center">
  <img alt="React" src="https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=111">
  <img alt="Vite" src="https://img.shields.io/badge/Vite-5-646CFF?logo=vite&logoColor=white">
  <img alt="Node.js" src="https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white">
  <img alt="Status" src="https://img.shields.io/badge/Status-Educational%20prototype-orange">
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#run-locally">Run locally</a> ·
  <a href="docs/INTERVIEW_GUIDE.md">Interview guide</a> ·
  <a href="docs/SECURITY.md">Security notes</a>
</p>

---

## Overview

MediShield Cloud is an educational project exploring secure identity and document-workflow experiences. The repository now contains a regular, tracked React/Vite frontend rather than a Git submodule pointer. The frontend provides responsive sign-in and account-registration screens and connects to the existing Express API.

The current backend supports registration, bcrypt password hashing, login and JWT issuance. A document vault, cloud object storage and audit workflows are not implemented in the current backend and remain future development work.

> **Safety notice:** This is not a certified healthcare product and has not undergone a formal DPDP assessment or independent penetration test. Use synthetic test accounts only. Never upload real patient records or sensitive personal data.

## Features

- Responsive React interface for desktop and mobile.
- Sign-in and account-registration forms.
- API requests to the existing `POST /login` and `POST /register` endpoints.
- User-facing loading and error states.
- Post-login confirmation screen.
- Vite development proxy for local backend requests.

## Application preview

The frontend source is included in this repository. No public website URL is published yet; a live deployment requires a hosting target and its build configuration.

Screenshots of the running application have not yet been captured. Add genuine screenshots to `docs/images/` after running the app locally; do not use repository or commit-history screenshots as product screenshots.

## Architecture

```mermaid
flowchart LR
  USER[User] --> UI[React + Vite frontend]
  UI -->|POST /login or /register| API[Express API]
  API --> HASH[bcryptjs]
  API --> DB[(MongoDB)]
  API --> TOKEN[JWT issuance]
```

## Technology stack

| Layer | Technology |
|---|---|
| Frontend | React 18, Vite 5, CSS |
| Backend | Node.js, Express 5 |
| Database | MongoDB, Mongoose |
| Password hashing | bcryptjs |
| Authentication token | jsonwebtoken |
| Configuration | dotenv |

## Run locally

### Prerequisites

- Node.js 20 or newer and npm
- MongoDB instance / connection URI

### 1. Clone the repository

```bash
git clone https://github.com/KALEEKA-T/MediShield-Cloud.git
cd MediShield-Cloud
```

### 2. Configure and start the backend

```bash
cd backend
npm install
```

Create `backend/.env`:

```env
MONGO_URI=mongodb://127.0.0.1:27017/medishield
PORT=5000
```

Start the API:

```bash
node server.js
```

The backend listens on port `5000` by default. The current backend source uses a hard-coded JWT signing secret; replace it with a strong environment-based secret before deployment.

### 3. Start the frontend

Open a second terminal from the repository root:

```bash
cd frontend
npm install
npm run dev
```

Open the Vite URL shown in the terminal (normally `http://localhost:5173`). The Vite development server proxies `/login` and `/register` to `http://localhost:5000`.

Build the frontend:

```bash
npm run build
```

## Current API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/register` | Create a user with a bcrypt-hashed password |
| POST | `/login` | Verify credentials and issue a JWT |
| GET | `/` | Basic backend status response |

## Repository structure

```text
MediShield-Cloud/
├── backend/
│   ├── package.json
│   └── server.js
├── frontend/
│   ├── index.html
│   ├── package.json
│   ├── vite.config.js
│   └── src/
│       ├── App.jsx
│       ├── main.jsx
│       └── styles.css
├── docs/
│   ├── INTERVIEW_GUIDE.md
│   └── SECURITY.md
└── README.md
```

## Known limitations and roadmap

- [ ] Move JWT signing secret to environment configuration and validate it at startup.
- [ ] Add input validation, safe error responses and consistent HTTP status codes.
- [ ] Add JWT middleware and protected API routes.
- [ ] Add automated authentication and API tests.
- [ ] Implement document metadata and upload/download/delete workflows.
- [ ] Add AWS S3 and Azure Blob Storage adapters.
- [ ] Add owner-scoped authorization and audit events.
- [ ] Add independent cloud-object integrity verification.
- [ ] Configure and verify private storage, encryption and least-privilege cloud access.
- [ ] Deploy the frontend and add genuine application screenshots.

## Security and project scope

The current backend does not yet implement protected routes, a document vault, cloud storage, or audit logging. Its JWT signing secret is hard-coded. Review [Security Notes](docs/SECURITY.md) before extending or deploying the application.

MediShield Cloud is an educational prototype, not a production healthcare system. It makes no claim of DPDP certification, legal compliance, or production readiness.
