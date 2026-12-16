# Changelog

## Unreleased

- Implement registration, login, revocable hashed sessions, authenticated
  profile reads, and membership/role-protected project APIs with transactional
  audit events.
- Add project/environment-scoped virtual API key issuance, metadata listing,
  permission scopes, expiry, revocation, hash-based validation, last-used
  tracking, and audit.
- Add a project API-key and scope-gated gateway invocation boundary that
  explicitly returns `provider_not_configured` without forwarding requests.
- Add a dependency-free, repository-local Node.js client for implemented API
  routes with HTTPS base-URL validation and normalized errors.
- Add strict validation for versioned plugin metadata and an empty-by-default,
  immutable in-memory catalog; no plugin code is loaded or activated.
- Return generic 503 responses for recognized database connection and transport
  failures across authentication and tenant data routes.
- Limit gateway invocation attempts to 120 per client address per 15 minutes
  with shared PostgreSQL-backed buckets and `Retry-After` responses.
- Add a shared PostgreSQL-backed 600-per-15-minute source-address request limit
  for implemented data routes, excluding health and readiness probes.
- Add owner/admin project environment management and enforce foreign-key
  integrity for environment-bound API keys while preserving project deletion
  cascades.
- Bind the API to loopback by default and require explicitly trusted
  TLS-terminating proxies for non-loopback authentication and project traffic.
- Add PostgreSQL-backed login throttling with trusted-proxy client address
  handling and expiring hashed throttle buckets.
- Add owner/admin organization-scoped audit event retrieval with cursor
  pagination.
- Add authenticated password changes with old-password verification,
  revocation of other sessions, and audit events.
- Add active login-session listing, self-service revocation, and transactional
  audit events for session revocations and logout.
- Rate-limit account registration by trusted client address before password
  hashing, using shared expiring PostgreSQL throttle records.
- Add pull-request and push validation with PostgreSQL-backed tests and
  dependency auditing.
- Add a PostgreSQL identity/tenant schema and transactional, checksum-guarded
  migration runner, verified against temporary PostgreSQL 17.
- Initialize a dependency-free Node.js service with a tested process health
  endpoint.
- Add truthful baseline architecture, security, database, API, plugin,
  deployment, implementation-status, and acceptance-evidence documentation.
