# MediShield Cloud

**Secure multi-cloud healthcare document protection | React · Node.js · MongoDB · AWS · Azure**

[![Build and validate](https://github.com/KALEEKA-T/MediShield-Cloud/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/KALEEKA-T/MediShield-Cloud/actions/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/Node.js-20+-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=111)](https://react.dev/)
[![License](https://img.shields.io/badge/License-Educational-lightgrey)](#project-scope)

MediShield Cloud is a full-stack engineering project focused on secure document workflows and multi-cloud storage orchestration. It brings together a React dashboard, a Node.js/Express API, MongoDB metadata, and storage integrations for AWS S3 and Microsoft Azure Blob Storage.

> **Portfolio / safety notice:** This is an educational prototype, not a certified healthcare product. It has not undergone a formal DPDP compliance assessment or independent penetration test. Use synthetic test files only. Do not upload real patient records or sensitive personal data.

## Why this project

Healthcare documents need controlled access, reliable storage workflows, and traceable operations. This project explores those engineering concerns through:
- Authenticated API access and password hashing.
- User-owned document records and authorization checks.
- Dual-provider upload and delete workflows.
- SHA-256 integrity metadata.
- Partial-failure reporting and application audit events.
- A dashboard for document and audit visibility.
- Automated repository checks through GitHub Actions.

## Architecture

```mermaid
flowchart LR
  U[User] --> W[React + Vite dashboard]
  W -->|JWT bearer token| API[Node.js + Express API]
  API --> AUTH[Authentication middleware]
  API --> DB[(MongoDB)]
  API --> S3[(AWS S3)]
  API --> AZ[(Azure Blob Storage)]
  API --> AUD[Audit events]
  AUD --> DB
```

### Technology stack

| Area | Technologies |
|---|---|
| Frontend | React 18, JavaScript, Vite, CSS |
| Backend | Node.js, Express.js, REST APIs |
| Database | MongoDB, Mongoose |
| Cloud | AWS S3, Microsoft Azure Blob Storage |
| Security | JWT, bcrypt password hashing, owner-scoped authorization, SHA-256 metadata |
| Engineering | Git, GitHub Actions, environment-based configuration |

## Key engineering workflows

### 1. Authentication
- Account registration with password hashing.
- Login issues a signed JWT.
- Protected routes validate bearer tokens.
- Password and authentication endpoints have basic input validation and rate limiting.

### 2. Multi-cloud document storage
- Accepts PDF, PNG, JPEG, and TXT uploads up to 20 MB.
- Generates object keys on the server.
- Attempts storage in configured AWS S3 and Azure Blob providers.
- Records which providers succeeded and surfaces partial failures.
- Stores a server-computed SHA-256 digest with document metadata.

### 3. Authorization and auditability
- File list, upload, and delete operations are scoped to the authenticated owner.
- Storage actions create application-level audit events.
- The dashboard surfaces document status and recent events.

**Integrity note:** Storing a SHA-256 digest as metadata is not, by itself, proof that two cloud copies contain identical bytes. Independent download-and-hash verification is a required next step.

## Run locally

### Prerequisites
- Node.js 20 or newer
- MongoDB instance
- AWS S3 bucket and/or Azure Blob Storage container for provider integration tests

### 1. Configure the backend

```bash
cp .env.example backend/.env
```

Set the required MongoDB URI and a unique JWT secret of at least 32 characters. Add cloud credentials only in your local environment; never commit `backend/.env`.

### 2. Start the API

```bash
cd backend
npm install
npm run dev
```

The API defaults to `http://localhost:5000`.

### 3. Start the frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` requests to the backend.

### 4. Validate the code

```bash
# Backend JavaScript syntax checks
cd backend && npm run check

# Frontend production build
cd frontend && npm install && npm run build
```

GitHub Actions runs the backend syntax checks and frontend production build on pushes and pull requests to `main`.

## API overview

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | API health |
| POST | `/api/auth/register` | Register an account |
| POST | `/api/auth/login` | Authenticate and receive a JWT |
| GET | `/api/auth/me` | Retrieve the authenticated account |
| GET | `/api/files` | List the authenticated user's files |
| POST | `/api/files` | Upload a supported document |
| DELETE | `/api/files/:id` | Delete an owned document from configured providers |
| GET | `/api/audit` | Retrieve the latest 100 audit events for the account |

Protected endpoints require `Authorization: Bearer <token>`.

## Security scope and next engineering milestones

Implemented controls and known limitations are documented in [Security Notes](docs/SECURITY.md). Current owner-scoped authorization should not be described as a full role-based access-control (RBAC) system.

Prioritized next steps:
1. Add explicit workspace roles and permission tests (RBAC).
2. Add independent AWS/Azure read-back verification against the SHA-256 digest.
3. Add automated API integration tests and provider-mocked failure tests.
4. Add malware scanning, MFA, token revocation/rotation, and stronger audit integrity.
5. Enforce and verify encryption, private bucket/container policies, and least-privilege cloud IAM.
6. Complete threat modelling, vulnerability assessment, and independent security review.

## Other cybersecurity projects

These projects are also part of my software engineering and cybersecurity portfolio. Their source code should be linked from their own repositories when published; they are not implemented inside this MediShield repository.

**HoneyTrap — Distributed Honeypot Platform for Threat Intelligence**
- Stack: Docker, GCP, Linux, Python, SSH, networking, threat intelligence, log analysis.
- Resume-reported results: monitored 10+ concurrent attack sessions; threat-intelligence pipeline reported 80% detection accuracy and 70% precision; automated log aggregation and alerting reduced forensic investigation effort by 60%.

**Log Analysis Engine for Anomaly Detection**
- Stack: Python, regular expressions, log analysis, SIEM, threat detection, data processing.
- Resume-reported results: processed 100+ security logs and achieved approximately 90% detection in the project's rule-based evaluation; generated SIEM-compatible alerts.

## Technical profile

- **Programming:** Python, C, C++
- **Computer science:** Data structures and algorithms, OOP, debugging, algorithm analysis, system design fundamentals
- **Cybersecurity:** Nmap, Burp Suite, Metasploit, Cowrie honeypot, threat detection, secure coding
- **Cloud and engineering:** AWS, Microsoft Azure, GCP, Docker, CI/CD, distributed systems
- **Tools:** Git, GitHub, VS Code, Jupyter Notebook, Cisco Packet Tracer

## Certifications and leadership

- Microsoft Certified: Security, Compliance, and Identity Fundamentals (SC-900)
- Oracle Cloud Infrastructure Networking Professional
- NPTEL — Introduction to Machine Learning
- CyberPeace Foundation — First Responders Training
- Deputy Chief, Hack Club, Alliance University — organized cybersecurity workshops, coding events, and technical sessions for 100+ students; mentored peers in data structures, secure coding, and CTF activities.

## Project scope

**Author:** Kaleeka Tiwari  
**Education:** B.Tech, Computer Science Engineering (Cyber Security), Alliance University  
**Expected graduation:** May 2027  
**GitHub:** [KALEEKA-T](https://github.com/KALEEKA-T)  
**LinkedIn:** [kaleeka-tiwari](https://www.linkedin.com/in/kaleeka-tiwari-206933300)

This repository is presented as a learning and portfolio project. No claim of production readiness, legal compliance, or independently verified cloud availability is made.
