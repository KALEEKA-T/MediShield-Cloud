# D1 migrations

Run the initial schema after creating the D1 database:

```bash
npx wrangler d1 create medishield-db
# Copy the returned database_id into wrangler.toml
npx wrangler d1 migrations apply medishield-db --remote
```

The old MongoDB collection is not automatically imported. The former Express app stored bcryptjs password hashes; the Workers implementation uses PBKDF2 via Web Crypto. Existing users must re-register or complete a separately designed password-reset migration. Do not copy plaintext passwords or weaken the new password hashing to preserve legacy hashes.
