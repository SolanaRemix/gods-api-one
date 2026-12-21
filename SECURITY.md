# Security

## Implemented controls

- Passwords use salted Node.js `scrypt` hashes; plaintext passwords are never
  stored or returned.
- Sessions use 32-byte cryptographically random tokens. Only SHA-256 token
  digests are stored; sessions expire after 30 days and can be individually
  revoked. Users can list their active sessions and revoke any of their own;
  session lists never expose tokens or hashes, and revocation/logout
  actions create organization-scoped audit events. Authenticated password
  changes verify the existing password, use a fresh scrypt hash, revoke other
  active sessions, and audit the change.
- Login failures do not distinguish unknown accounts from incorrect
  passwords. PostgreSQL-backed login throttles allow 5 requests per 15 minutes
  for a source-address/email pair and 120 per 15 minutes per source address,
  with bounded expiry cleanup. Client addresses from `X-Forwarded-For` are
  used only for configured proxy peers and a single validated address; proxy
  requests without that address are rejected rather than sharing a bucket.
- Registration is limited to 20 attempts per source address per 15 minutes
  before password hashing; registration and login share PostgreSQL-backed
  hashed throttle storage.
  Implemented authentication, project, environment, key, audit, and gateway
  data routes additionally share a 600-per-15-minute source-address limit
  backed by hashed PostgreSQL buckets; health and readiness probes are exempt.
  Gateway invocation attempts are limited to 120 per source address per
  15 minutes using separate PostgreSQL-backed hashed buckets. The limit is
  applied before API-key validation, so invalid requests are bounded as well.
  Request JSON is limited to 16 KiB, and error responses do not include
  database diagnostics.
- Project reads require organization membership. Project creation requires the
  `OWNER`, `ADMIN`, or `DEVELOPER` role. Membership checks happen server-side;
  cross-tenant access is not authorized by caller-supplied IDs alone.
- Project creation and its audit event are committed in the same transaction.
- Organization audit events can be read only by owners and administrators;
  reads are organization-scoped and use bounded pagination.
- Project API keys are generated with cryptographic randomness, shown only at
  issuance, and stored as SHA-256 hashes. Listing exposes only a short prefix.
  Keys are restricted to a project/environment and a constrained permission
  scope, support expiry and revocation, update last-used time on validation,
  and create audit events on issuance and revocation.
- The gateway invocation route validates project API keys and requires the
  `gateway:invoke` scope. Until provider adapters are configured, it returns an
  explicit unavailable/not-implemented response and never forwards request data
  or reports simulated success.
- Authentication and project routes return unavailable when no PostgreSQL
  connection is configured; recognized database connection, server
  unavailable, and network transport failures also return generic 503
  responses without diagnostics. Other internal errors remain generic 500s.
- The server binds to loopback by default. Authentication and project routes
  reject non-loopback plaintext requests; forwarded HTTPS is accepted only from
  exact peer addresses in `TRUSTED_PROXY_ADDRESSES`. Configured proxies,
  including loopback proxies, must supply the HTTPS forwarded protocol header.

## Limitations before production

Email verification, password recovery, tenant/plan-specific quotas,
trusted ingress configuration, and production database operations have not
been implemented or verified. API, login, and gateway throttling are
database-backed but have only local PostgreSQL test coverage; they are not a
substitute for edge-level abuse controls. The HTTP server does not terminate
TLS. Do not expose the service publicly until HTTPS
termination, correct proxy header overwriting/trust, and production abuse
controls are configured. The service has not received a production security
audit.

Encrypted provider credential vault, provider integrations, actual gateway
request forwarding, and webhook verification are not implemented. The current
gateway route is only an API-key/scope authorization boundary and returns 501
without forwarding. Future secret-bearing operations must use envelope
encryption and must not log secrets or include them in errors.

This document is not a security attestation.
