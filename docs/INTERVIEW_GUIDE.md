# MediShield Cloud — Interview Walkthrough

Use this guide to explain the project accurately. Distinguish code that exists today from the planned multi-cloud document-vault features.

## 60-second project explanation

"MediShield Cloud is an early-stage project exploring secure document-management workflows and multi-cloud storage. The currently tracked backend is built with Node.js, Express and MongoDB. It includes user registration with bcrypt password hashing and a login endpoint that issues a JWT. The next development phase is to add protected routes, a React dashboard, document operations, and AWS S3/Azure Blob Storage integrations. I treat those as planned features rather than claiming they are already implemented."

## Current backend flow

1. Express receives a registration or login request.
2. The backend connects to MongoDB using the configured `MONGO_URI`.
3. During registration, bcryptjs hashes the password before the user record is saved.
4. During login, bcryptjs compares the submitted password with the stored hash.
5. On successful login, the backend issues a JWT.

## Current API

- `POST /register` — create a user record.
- `POST /login` — verify credentials and issue a JWT.
- `GET /` — basic server status response.

## Engineering decisions to discuss

- **Why hash passwords?** The database should store a password hash rather than the original password. The current implementation uses bcryptjs.
- **Why JWT?** A signed token is a common mechanism for representing an authenticated session in API-based applications. The current code issues a token, but protected-route validation still needs to be implemented.
- **Why MongoDB?** The project uses a document database to persist user records through Mongoose.
- **Why multi-cloud?** The project direction is to explore storage-provider abstraction, resilience and cloud portability. AWS/Azure integration is planned and should not be described as complete based on the current tracked backend.

## Limitations to disclose

- JWT signing secret is hard-coded and must be moved to environment configuration.
- No JWT middleware or protected API routes yet.
- No automated tests are configured.
- No React frontend source is currently tracked as a normal directory in this repository.
- No document upload, AWS S3/Azure Blob operations, audit trail, or integrity read-back verification is implemented in the inspected backend.
- No formal DPDP assessment or independent penetration test has been performed.

## Next development milestones

1. Externalize and validate secrets.
2. Add input validation and automated tests.
3. Implement JWT middleware and authorization.
4. Restore the frontend source and integrate it with the API.
5. Add document metadata and storage workflows.
6. Implement AWS S3 and Azure Blob Storage adapters.
7. Add provider read-back verification and application audit events.
