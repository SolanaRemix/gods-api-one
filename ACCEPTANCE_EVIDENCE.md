# Acceptance evidence

| Feature | Implementation | Test command | Result | External verification | Limitations |
| --- | --- | --- | --- | --- | --- |
| API process health response | `src/server.js` | `npm test` | Pass, 4 HTTP tests in the suite (2026-12-16) | None | Does not probe dependencies |
| Unknown route and method handling | `src/server.js` | `npm test` | Pass, 4 HTTP tests in the suite (2026-12-16) | None | Other product routes are listed below |
| Identity and tenant schema migration | `migrations/001_identity_tenant_core.sql`, `src/migrations.js` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, migration tests (2026-12-16); migration CLI also succeeded twice | Temporary local PostgreSQL 17 container only | No production database configured |
| Registration, login, and session lifecycle | `src/auth.js`, `src/server.js` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, PostgreSQL-backed auth tests (2026-12-16) | Temporary local PostgreSQL 17 container only | No email verification/recovery or distributed abuse controls |
| Organization-scoped project RBAC and audit | `src/projects.js`, `src/server.js` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, role/member boundary and audit tests (2026-12-16) | Temporary local PostgreSQL 17 container only | No production database or deployment |
| Project environment management | `src/environments.js`, `migrations/004_api_key_environment_fk.sql`, `migrations/005_deferred_api_key_environment_fk.sql` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, fresh PostgreSQL 17 database run 20/20 tests includes membership, owner/admin role, uniqueness, audit, key-reference integrity, and project-delete cascades (2026-12-16) | Temporary local PostgreSQL 17 container only | No production deployment |
| Authentication transport policy | `src/server.js`, `test/server.test.js` | `npm test` | Pass, 2 transport-policy tests (2026-12-16) | Local unit tests only | No production ingress or TLS deployment verified |
| Project virtual API key lifecycle | `migrations/002_project_api_keys.sql`, `migrations/003_api_key_scopes.sql`, `migrations/004_api_key_environment_fk.sql`, `migrations/005_deferred_api_key_environment_fk.sql`, `src/api-keys.js`, `src/server.js` | `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test` | Pass, fresh PostgreSQL 17 database run 20/20 tests includes issuance/hash-only storage/listing/validation/expiry/revocation/scopes/RBAC/audit and project-delete cascades (2026-12-16) | Temporary local PostgreSQL 17 container only | Gateway has not yet been implemented to consume these keys |
| CI validation workflow | `.github/workflows/validate.yml` | `npm ci`; `npm run check`; `TEST_DATABASE_URL=<disposable PostgreSQL URL> npm test`; `npm audit --omit=dev` | Local equivalents passed with 20 tests (2026-12-16); first hosted run failed because the service did not create the configured `gods_api_test` database; workflow now explicitly provisions it | GitHub push run failed (2026-12-16); later push/PR events returned `action_required` without jobs, so the fix has not yet been verified on GitHub | No deployment workflow or production environment configured; repository approval is required for the hosted rerun |

Update this table with the actual command, result, date, and any external
evidence when implementing additional features. Do not mark an external
provider, production domain, or deployment verified based only on mocks or local
tests.
