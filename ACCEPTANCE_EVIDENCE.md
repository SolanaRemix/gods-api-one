# Acceptance evidence

| Feature | Implementation | Test command | Result | External verification | Limitations |
| --- | --- | --- | --- | --- | --- |
| API process health response | `src/server.js` | `npm test` | Pass, 4 HTTP tests in the suite (2026-12-16) | None | Does not probe dependencies |
| Unknown route and method handling | `src/server.js` | `npm test` | Pass, 4 HTTP tests in the suite (2026-12-16) | None | Other product routes are listed below |
| Identity and tenant schema migration | `migrations/001_identity_tenant_core.sql`, `src/migrations.js` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, migration tests (2026-12-16); migration CLI also succeeded twice | Temporary local PostgreSQL 17 container only | No production database configured |
| Registration, login, and session lifecycle | `src/auth.js`, `src/server.js` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, PostgreSQL-backed auth tests (2026-12-16) | Temporary local PostgreSQL 17 container only | No email verification/recovery or distributed abuse controls |
| Organization-scoped project RBAC and audit | `src/projects.js`, `src/server.js` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, role/member boundary and audit tests (2026-12-16) | Temporary local PostgreSQL 17 container only | No production database or deployment |
| Authentication transport policy | `src/server.js`, `test/server.test.js` | `npm test` | Pass, 2 transport-policy tests (2026-12-16) | Local unit tests only | No production ingress or TLS deployment verified |
| Project virtual API key lifecycle | `migrations/002_project_api_keys.sql`, `migrations/003_api_key_scopes.sql`, `src/api-keys.js`, `src/server.js` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, issuance/hash-only storage/listing/validation/expiry/revocation/scopes/RBAC/audit tests (2026-12-16) | Temporary local PostgreSQL 17 container only | Gateway has not yet been implemented to consume these keys |
| CI validation workflow | `.github/workflows/validate.yml` | `npm ci`; `npm run check`; `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test`; `npm audit --omit=dev` | Workflow configured; equivalent commands passed locally (2026-12-16) | GitHub-hosted workflow run pending | No deployment workflow or production environment configured |

Update this table with the actual command, result, date, and any external
evidence when implementing additional features. Do not mark an external
provider, production domain, or deployment verified based only on mocks or local
tests.
