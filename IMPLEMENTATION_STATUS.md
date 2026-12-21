# Implementation status

Statuses are evidence-based: `PLANNED`, `IMPLEMENTED`, `INTEGRATED`, `TESTED`,
`VERIFIED`, or `BLOCKED`. Passing a local test does not establish a live
integration or production deployment.

| Area | Status | Evidence / limitation |
| --- | --- | --- |
| Node.js service foundation | TESTED | `src/server.js`; `npm test`; health, auth, and project routes |
| Health and readiness endpoints | TESTED | Local HTTP and PostgreSQL tests verify process liveness, a two-second readiness deadline covering acquisition and query, and late-client release; no production probes configured |
| Database availability error responses | TESTED | `src/server.js` maps PostgreSQL connection/server-unavailable and recognized Node transport errors, including the driver's uncoded unexpected-termination error, to generic 503 responses; unrelated errors remain generic 500. Idle pool errors are logged without diagnostics |
| Shared API request throttling | TESTED | `src/api-rate-limit.js`, migration 008; PostgreSQL-backed 600-per-15-minute source-address limit across implemented data routes, health/readiness exempt; HTTP integration verifies shared limit, hashed bucket storage, 429/Retry-After |
| Identity and tenant schema | TESTED | `migrations/001_identity_tenant_core.sql`; constraints tested on temporary PostgreSQL 17 |
| Database migration runner | TESTED | `npm run db:migrate`; advisory lock, per-migration transaction, checksum drift checks, and PostgreSQL 17 tests; no production database configured |
| Authentication and sessions | TESTED | `src/auth.js`; registration, login, current-user, logout, active-session listing and user-scoped revocation, authenticated password change, scrypt passwords, hashed revocable 30-day sessions, session/logout/password audit events, transport guard including trusted loopback proxies, PostgreSQL-backed login and registration throttles; email workflows and tenant/plan-specific quotas absent |
| Organization/project RBAC | TESTED | `src/projects.js`; membership-checked reads, role-checked create/delete, default development environment, transactional create/delete audit events, cascade deletion of project resources; PostgreSQL-backed tests |
| Audit event retrieval | TESTED | `src/audit-events.js`; owner/admin-only organization-scoped reads with bounded cursor pagination and PostgreSQL-backed role/tenant tests |
| Project environment management | TESTED | `src/environments.js`; member-only listing, owner/admin creation, audit, and deferred key-bound foreign key blocking environment deletion but preserving project cascades |
| Project virtual API key lifecycle | TESTED | `src/api-keys.js`; project/environment/scope-bound one-time issuance, hash-only storage, metadata listing, expiry, revocation, last-used validation, audit; invocation boundary consumes issued keys |
| Provider credential vault | PLANNED | No provider secret storage or KMS envelope encryption |
| Gateway invocation authorization and source-address throttling | TESTED | `POST /v1/gateway/invoke` enforces a PostgreSQL-backed 120-per-15-minute source-address limit before API-key validation, then verifies the project API key and `gateway:invoke` scope and explicitly returns 501; PostgreSQL and HTTP tests pass, no forwarding attempted |
| AI gateway and provider adapters | PLANNED | No upstream provider invocation, provider adapter, or credential vault; authorization boundary does not forward requests |
| Google Cloud integrations | PLANNED | No OAuth or Google API integration |
| Plugin metadata manifest validator | TESTED | `src/plugin-registry.js`; strict version-1 metadata validation and duplicate-safe, immutable in-memory catalog; seven local tests pass; no endpoint, persisted catalog, installation, plugin execution, provider validation, or activation |
| Billing and usage | PLANNED | No billing, metering, or ledger |
| Node.js client SDK | TESTED | `sdk/node/client.js`; wraps implemented `/v1` routes, enforces HTTPS except loopback, keeps session token in memory, and normalizes API errors; local transport tests pass; not published |
| Dashboard and documentation portal | PLANNED | No frontend or hosted documentation portal |
| CI validation | IMPLEMENTED | `.github/workflows/validate.yml` provisions PostgreSQL 17 and runs install, syntax check, full tests, and dependency audit; hosted run `49792558637` for `ddb79f5` concluded `action_required` with zero jobs, so hosted verification awaits repository approval |
| Hosting and production domains | PLANNED | No deployment configuration; domains unverified |

No external integrations are marked `VERIFIED`. The health route reports
process liveness only; readiness is a separate PostgreSQL dependency probe.
